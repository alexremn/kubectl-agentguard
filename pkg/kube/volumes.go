package kube

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// Volumes is what the audit knows about the data in PersistentVolumeClaims.
type Volumes struct {
	Claims   []Claim // sorted and unique by namespace and name; of a cluster only those that have a volume
	Warnings []string
}

// Claim is a PersistentVolumeClaim with what becomes of its data.
type Claim struct {
	Namespace, Name string
	Volumes         []string                             // the name of its PersistentVolume, if it is known; more than one if files define the claim more than once
	Reclaim         corev1.PersistentVolumeReclaimPolicy // "" when not known
	Backups         []Backup

	disks []stored // of its volumes, if they are CSI volumes
}

// Backup is a snapshot that is ready to bring the data of a claim back. Only a cluster can tell.
type Backup struct {
	Namespace, Name string // of the VolumeSnapshot
	Content         string // the VolumeSnapshotContent
	IsKept          bool   // the stored snapshot stays when these objects are deleted

	stored stored
}

// stored is a disk or a snapshot as its CSI driver knows it. More than one object can name it.
type stored struct{ driver, handle string }

// Mount says how the pods of a workload use a claim.
type Mount struct {
	IsWritten       bool // a running container can write to it
	IsWrittenByInit bool // a container can that is over once the others run
	IsReadOnly      bool // for the pod as a whole, so a container that is added cannot write to it either
}

// maxReplicaClaims bounds the claims that are made up for a StatefulSet in a manifest.
const (
	maxReplicaClaims = 100
	maxMadeClaims    = 10_000 // for all of them

	// MaxNameLength is that of the API server.
	MaxNameLength = 253
)

var snapshotContents = schema.GroupVersionResource{Group: "snapshot.storage.k8s.io", Version: "v1", Resource: "volumesnapshotcontents"}

// volumeCollector has the objects that Volumes are made of.
type volumeCollector struct {
	claims   []corev1.PersistentVolumeClaim
	made     []corev1.PersistentVolumeClaim // those that a StatefulSet in a file would have
	volumes  []corev1.PersistentVolume
	classes  []storagev1.StorageClass
	contents []snapshotContent
	warnings []string
	isFull   bool // there are maxMadeClaims in made
}

type snapshotContent struct {
	Metadata struct {
		Name              string  `json:"name"`
		DeletionTimestamp *string `json:"deletionTimestamp"`
	} `json:"metadata"`
	Spec struct {
		DeletionPolicy string `json:"deletionPolicy"`
		Driver         string `json:"driver"`
		Source         struct {
			VolumeHandle   string `json:"volumeHandle"`
			SnapshotHandle string `json:"snapshotHandle"` // of one that is there already
		} `json:"source"`
		VolumeSnapshotRef struct {
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
		} `json:"volumeSnapshotRef"`
	} `json:"spec"`
	Status struct {
		ReadyToUse     bool   `json:"readyToUse"`
		SnapshotHandle string `json:"snapshotHandle"`
	} `json:"status"`
}

// addVolumeManifest is for files, and reports whether the audit reads the kind for the volumes. An object that does not
// decode is no error: only the question about data loss needs it.
func (l *loader) addVolumeManifest(gk schema.GroupKind, raw []byte, source Source) bool {
	var err error
	switch gk {
	case schema.GroupKind{Kind: "PersistentVolumeClaim"}:
		var claim corev1.PersistentVolumeClaim
		if err = utiljson.Unmarshal(raw, &claim); err == nil && claim.Name == "" {
			err = errors.New("it is without a name")
		}
		if err == nil {
			claim.Namespace = cmp.Or(claim.Namespace, l.defaultNamespace, corev1.NamespaceDefault)
			l.data.claims = append(l.data.claims, claim)
		}
	case schema.GroupKind{Kind: "PersistentVolume"}:
		var volume corev1.PersistentVolume
		if err = utiljson.Unmarshal(raw, &volume); err == nil {
			l.data.volumes = append(l.data.volumes, volume)
		}
	case schema.GroupKind{Group: storagev1.GroupName, Kind: "StorageClass"}:
		var class storagev1.StorageClass
		if err = utiljson.Unmarshal(raw, &class); err == nil {
			l.data.classes = append(l.data.classes, class)
		}
	case schema.GroupKind{Group: snapshotContents.Group, Kind: "VolumeSnapshotContent"}:
		var content snapshotContent
		if err = utiljson.Unmarshal(raw, &content); err == nil {
			l.data.contents = append(l.data.contents, content)
		}
	default:
		return false
	}
	if err != nil {
		l.data.warnings = append(l.data.warnings, fmt.Sprintf("%s:%d: a %s that cannot be read is left out: %v", source.File, source.Line, gk.Kind, err))
	}
	return true
}

// addClaimsOf adds the claims that the controller makes for the pods of a StatefulSet in a manifest.
func (c *collector) addClaimsOf(set *appsv1.StatefulSet) {
	if c.data.isFull {
		return
	}
	replicas, start := 1, 0
	if set.Spec.Replicas != nil {
		replicas = int(*set.Spec.Replicas)
	}
	if set.Spec.Ordinals != nil {
		start = int(set.Spec.Ordinals.Start)
	}
	if replicas > maxReplicaClaims && len(set.Spec.VolumeClaimTemplates) > 0 {
		c.data.warnings = append(c.data.warnings, fmt.Sprintf("StatefulSet/%s/%s: only the claims of the first %d replicas are looked at", set.Namespace, set.Name, maxReplicaClaims))
		replicas = maxReplicaClaims
	}
	for i := range set.Spec.VolumeClaimTemplates {
		if len(set.Spec.VolumeClaimTemplates[i].Name)+len(set.Name)+len("--00") > MaxNameLength { // also keeps a long name from being copied for each claim
			c.data.warnings = append(c.data.warnings, fmt.Sprintf("a StatefulSet has claims with a name longer than the %d characters that the API server accepts: they are not looked at", MaxNameLength))
			return
		}
		for n := range max(replicas, 0) {
			if len(c.data.made) == maxMadeClaims {
				c.data.warnings = append(c.data.warnings, fmt.Sprintf("only the first %d claims of the StatefulSets are looked at: name fewer files", maxMadeClaims))
				c.data.isFull = true
				return
			}
			claim := set.Spec.VolumeClaimTemplates[i]
			claim.Namespace, claim.Name = set.Namespace, fmt.Sprintf("%s-%s-%d", claim.Name, set.Name, start+n)
			c.data.made = append(c.data.made, claim)
		}
	}
}

func volumeListings(client kubernetes.Interface) []listing {
	core := client.CoreV1()
	return []listing{
		{"persistentvolumeclaims", page(core.PersistentVolumeClaims(metav1.NamespaceAll).List)},
		{"persistentvolumes", page(core.PersistentVolumes().List)},
	}
}

// listVolumes reads the claims, volumes and snapshots of a cluster. Without the snapshots, more counts as lost.
func (c *collector) listVolumes(ctx context.Context, client kubernetes.Interface, snapshots dynamic.Interface) error {
	for _, l := range volumeListings(client) {
		if err := c.list(ctx, l); err != nil {
			return fmt.Errorf("cannot list %s (the question about data loss needs \"list\" on it): %w", l.resource, err)
		}
	}
	err := c.list(ctx, listing{snapshotContents.Resource, page(snapshots.Resource(snapshotContents).List)})
	switch {
	case apierrors.IsNotFound(err): // the cluster has no snapshots
	case apierrors.IsForbidden(err):
		c.data.warnings = append(c.data.warnings, "cannot list volumesnapshotcontents.snapshot.storage.k8s.io: snapshots that would save a volume are not known")
	case err != nil:
		return fmt.Errorf("cannot list volumesnapshotcontents: %w", err)
	}
	return nil
}

func (c *collector) addSnapshotContent(o *unstructured.Unstructured) {
	var content snapshotContent
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o.Object, &content); err != nil {
		c.data.warnings = append(c.data.warnings, fmt.Sprintf("VolumeSnapshotContent/%s cannot be read and does not count as a backup: %v", o.GetName(), err))
		return
	}
	c.data.contents = append(c.data.contents, content)
}

// resolve makes the Volumes once everything is read.
func (d *volumeCollector) resolve(isOffline bool) *Volumes {
	out := &Volumes{Warnings: d.warnings}
	byName, byClaim := map[string][]*corev1.PersistentVolume{}, map[[2]string][]*corev1.PersistentVolume{}
	for i := range d.volumes {
		v := &d.volumes[i]
		byName[v.Name] = append(byName[v.Name], v)
		if ref := v.Spec.ClaimRef; ref != nil {
			key := [2]string{cmp.Or(ref.Namespace, corev1.NamespaceDefault), ref.Name}
			byClaim[key] = append(byClaim[key], v)
		}
	}
	backups := map[[2]string][]Backup{} // by driver and volume
	for i := range d.contents {
		content := &d.contents[i]
		if s := &content.Spec; !isOffline && content.Status.ReadyToUse && content.Metadata.DeletionTimestamp == nil && s.Source.VolumeHandle != "" {
			key := [2]string{s.Driver, s.Source.VolumeHandle}
			backups[key] = append(backups[key], Backup{
				Namespace: s.VolumeSnapshotRef.Namespace, Name: s.VolumeSnapshotRef.Name, Content: content.Metadata.Name, IsKept: s.DeletionPolicy == "Retain",
				stored: stored{s.Driver, content.Status.SnapshotHandle},
			})
		}
	}
	add := func(c *corev1.PersistentVolumeClaim) {
		claim, volumes := Claim{Namespace: c.Namespace, Name: c.Name}, byName[c.Spec.VolumeName]
		if c.Spec.VolumeName != "" {
			claim.Volumes = []string{c.Spec.VolumeName}
		} else if volumes = byClaim[[2]string{c.Namespace, c.Name}]; len(volumes) > 0 {
			claim.Volumes = []string{volumes[0].Name}
		}
		for i, v := range volumes { // files can define it twice
			if i == 0 {
				claim.Reclaim = policyOf(v)
			}
			claim.Reclaim = worseOf(claim.Reclaim, policyOf(v))
			if csi := v.Spec.CSI; csi != nil {
				claim.disks = append(claim.disks, stored{csi.Driver, csi.VolumeHandle})
			}
		}
		if len(volumes) > 0 && volumes[0].Spec.CSI != nil {
			claim.Backups = backups[[2]string{volumes[0].Spec.CSI.Driver, volumes[0].Spec.CSI.VolumeHandle}]
		}
		if len(claim.Volumes) == 0 {
			claim.Reclaim = d.policyOfClass(c.Spec.StorageClassName)
		}
		out.Claims = append(out.Claims, claim)
	}
	isDefined := map[[2]string]bool{}
	for i := range d.claims {
		c := &d.claims[i]
		isDefined[[2]string{c.Namespace, c.Name}] = true
		if isOffline || c.Spec.VolumeName != "" { // else it has no data yet
			add(c)
		}
	}
	for i := range d.made {
		if c := &d.made[i]; !isDefined[[2]string{c.Namespace, c.Name}] { // the controller takes the one that is there
			add(c)
		}
	}
	slices.SortStableFunc(out.Claims, compareClaims)
	merged := out.Claims[:0]
	for _, claim := range out.Claims {
		last := len(merged) - 1
		if last < 0 || compareClaims(merged[last], claim) != 0 {
			merged = append(merged, claim)
			continue
		}
		merged[last].Reclaim = worseOf(merged[last].Reclaim, claim.Reclaim)
		merged[last].disks = append(merged[last].disks, claim.disks...)
		for _, volume := range claim.Volumes {
			if !slices.Contains(merged[last].Volumes, volume) {
				merged[last].Volumes = append(merged[last].Volumes, volume)
			}
		}
	}
	out.Claims = merged
	return out
}

func compareClaims(a, b Claim) int {
	return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
}

// policyOf returns what the API server takes for a PersistentVolume: one that somebody writes by hand is kept by default.
func policyOf(v *corev1.PersistentVolume) corev1.PersistentVolumeReclaimPolicy {
	return cmp.Or(v.Spec.PersistentVolumeReclaimPolicy, corev1.PersistentVolumeReclaimRetain)
}

// policyOfClass returns that of the volumes of a StorageClass in the files, or of the default one if name is nil. If there are
// several, the worst one counts.
func (d *volumeCollector) policyOfClass(name *string) corev1.PersistentVolumeReclaimPolicy {
	var policy corev1.PersistentVolumeReclaimPolicy
	isKnown := false
	for i := range d.classes {
		c := &d.classes[i]
		if name != nil && c.Name != *name || name == nil && c.Annotations["storageclass.kubernetes.io/is-default-class"] != "true" {
			continue
		}
		own := corev1.PersistentVolumeReclaimDelete
		if c.ReclaimPolicy != nil {
			own = *c.ReclaimPolicy
		}
		if isKnown {
			own = worseOf(policy, own)
		}
		policy, isKnown = own, true
	}
	return policy
}

// worseOf returns the policy that loses more. One that is not known may lose the data.
func worseOf(a, b corev1.PersistentVolumeReclaimPolicy) corev1.PersistentVolumeReclaimPolicy {
	for _, policy := range []corev1.PersistentVolumeReclaimPolicy{a, b} {
		if policy != corev1.PersistentVolumeReclaimRetain && policy != "" {
			return policy
		}
	}
	if a == "" || b == "" {
		return ""
	}
	return a
}

// with returns v with the policies of the volumes and snapshots in a change. A new claim has no data to lose, a snapshot is
// none before the cluster says so, and what a claim is bound to does not change. But a new object that deletes the same disk
// or stored snapshot as an old one puts that at risk. isBoth keeps the worse one of the old and
// the new policy.
func (v *Volumes) with(change *volumeCollector, isBoth bool) *Volumes {
	if v == nil {
		return nil
	}
	reclaim, isKept := map[string]corev1.PersistentVolumeReclaimPolicy{}, map[string]bool{}
	deletes, drops := map[stored]string{}, map[stored]string{} // the objects of the change that take a disk or a snapshot along
	for i := range change.volumes {
		changed := &change.volumes[i]
		policy := changed.Spec.PersistentVolumeReclaimPolicy
		if policy == "" { // kubectl apply leaves what a manifest does not say
			continue
		}
		if other, isTwice := reclaim[changed.Name]; isTwice {
			policy = worseOf(other, policy)
		}
		reclaim[changed.Name] = policy
		if csi := changed.Spec.CSI; csi != nil && policy != corev1.PersistentVolumeReclaimRetain {
			deletes[stored{csi.Driver, csi.VolumeHandle}] = changed.Name
		}
	}
	for i := range change.contents {
		if c := &change.contents[i]; c.Spec.DeletionPolicy != "" {
			other, isTwice := isKept[c.Metadata.Name]
			isKept[c.Metadata.Name] = c.Spec.DeletionPolicy == "Retain" && (other || !isTwice)
			if handle := c.Spec.Source.SnapshotHandle; handle != "" && c.Spec.DeletionPolicy != "Retain" {
				drops[stored{c.Spec.Driver, handle}] = c.Metadata.Name
			}
		}
	}
	out := &Volumes{Claims: slices.Clone(v.Claims), Warnings: slices.Concat(v.Warnings, change.warnings)}
	isWarned := map[[2]string]bool{}
	warn := func(kind, name, what string) {
		if !isWarned[[2]string{kind, name}] {
			isWarned[[2]string{kind, name}] = true
			out.Warnings = append(out.Warnings, fmt.Sprintf("%s/%s of the change is for the %s as well and does not keep it: when it goes, the data goes too", kind, name, what))
		}
	}
	for i := range out.Claims {
		claim := &out.Claims[i]
		for _, volume := range claim.Volumes {
			if policy, isChanged := reclaim[volume]; isChanged {
				if isBoth || len(claim.Volumes) > 1 {
					policy = worseOf(claim.Reclaim, policy)
				}
				claim.Reclaim = policy
			}
		}
		for _, disk := range claim.disks {
			if name, isDeleted := deletes[disk]; isDeleted && !slices.Contains(claim.Volumes, name) {
				claim.Reclaim = worseOf(claim.Reclaim, corev1.PersistentVolumeReclaimDelete)
				warn("PersistentVolume", name, "disk of the claim "+claim.Namespace+"/"+claim.Name)
			}
		}
		claim.Backups = slices.Clone(claim.Backups)
		for j := range claim.Backups {
			b := &claim.Backups[j]
			if kept, isChanged := isKept[b.Content]; isChanged {
				b.IsKept = kept && (b.IsKept || !isBoth)
			}
			if name, isDropped := drops[b.stored]; isDropped && name != b.Content {
				b.IsKept = false
				warn("VolumeSnapshotContent", name, "stored snapshot "+b.Namespace+"/"+b.Name)
			}
		}
	}
	return out
}

// claimMounts returns how a pod uses its volumes that are claims, by the name of the volume, and the names of the claims.
// templates are the volumes that a StatefulSet makes claims for.
func claimMounts(spec *corev1.PodSpec, templates []corev1.PersistentVolumeClaim) (claims, ofTemplates map[string]Mount) {
	writtenBy := func(containers []corev1.Container) map[string]bool { // by volume
		isWritten := map[string]bool{}
		for i := range containers {
			for _, mount := range containers[i].VolumeMounts {
				isWritten[mount.Name] = isWritten[mount.Name] || !mount.ReadOnly
			}
			for _, device := range containers[i].VolumeDevices {
				isWritten[device.Name] = true
			}
		}
		return isWritten
	}
	isWritten, byInit := writtenBy(runningContainers(spec)), writtenBy(slices.DeleteFunc(slices.Clone(spec.InitContainers), func(c corev1.Container) bool { return isSidecar(&c) }))
	for i := range templates {
		if ofTemplates == nil {
			ofTemplates = map[string]Mount{}
		}
		ofTemplates[templates[i].Name] = Mount{IsWritten: isWritten[templates[i].Name], IsWrittenByInit: byInit[templates[i].Name]}
	}
	for i := range spec.Volumes {
		v := &spec.Volumes[i]
		if v.PersistentVolumeClaim == nil {
			continue
		}
		if claims == nil {
			claims = map[string]Mount{}
		}
		isReadOnly := v.PersistentVolumeClaim.ReadOnly
		mount := Mount{IsWritten: isWritten[v.Name] && !isReadOnly, IsWrittenByInit: byInit[v.Name] && !isReadOnly, IsReadOnly: isReadOnly}
		if other, isTwice := claims[v.PersistentVolumeClaim.ClaimName]; isTwice {
			mount = mount.or(other)
		}
		claims[v.PersistentVolumeClaim.ClaimName] = mount
	}
	return claims, ofTemplates
}

func (m Mount) or(other Mount) Mount {
	return Mount{IsWritten: m.IsWritten || other.IsWritten, IsWrittenByInit: m.IsWrittenByInit || other.IsWrittenByInit, IsReadOnly: m.IsReadOnly && other.IsReadOnly}
}

// addClaims adds those that a pod of w has and its template has not, or no longer. The own claims of a StatefulSet are left
// out, unless the pod does more with one than the template says.
func (w *Workload) addClaims(ofPods map[string]Mount) {
	claims := map[string]Mount{}
	maps.Copy(claims, w.Claims)
	for name, mount := range ofPods {
		other, isKnown := w.MountOf(name)
		if isKnown {
			mount = mount.or(other)
		}
		if !w.IsOwnerOf(name) || mount != other {
			claims[name] = mount
		}
	}
	w.Claims = claims
}

// MountOf reports how the pods of w use the claim with that name in their namespace, if they do.
func (w *Workload) MountOf(claim string) (Mount, bool) {
	if mount, ok := w.Claims[claim]; ok {
		return mount, true
	}
	if template, _, ok := w.templateOf(claim); ok {
		return w.ClaimTemplates[template], true
	}
	return Mount{}, false
}

// IsOwnerOf reports whether w is a StatefulSet that made the claim for one of its pods.
func (w *Workload) IsOwnerOf(claim string) bool {
	_, _, ok := w.templateOf(claim)
	return ok
}

// PodOf returns the name of the only pod of a StatefulSet that the claim is for, or "".
func (w *Workload) PodOf(claim string) string {
	_, pod, _ := w.templateOf(claim)
	return pod
}

// templateOf takes the name of a claim apart: "<template>-<StatefulSet>-<number>".
func (w *Workload) templateOf(claim string) (template, pod string, ok bool) {
	cut := strings.LastIndex(claim, "-")
	if cut < 0 || len(w.ClaimTemplates) == 0 {
		return "", "", false
	}
	n, err := strconv.Atoi(claim[cut+1:])
	template, isOfSet := strings.CutSuffix(claim[:cut], "-"+w.Ref.Name)
	if _, isKnown := w.ClaimTemplates[template]; err != nil || n < 0 || strconv.Itoa(n) != claim[cut+1:] || !isOfSet || !isKnown {
		return "", "", false
	}
	return template, w.Ref.Name + claim[cut:], true
}
