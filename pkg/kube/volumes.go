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
	"time"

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
	Claims []Claim // sorted and unique by namespace and name; of a cluster only those that have a volume
	Others []Claim // those of a change, or without a volume: no data of their own is lost, but they can get the disk of one of Claims
	// Released has the volumes that were retained when their claim was deleted, and whose disk no claim has now. Each is a
	// Claim without a namespace, with the name of the volume. Only a cluster can tell.
	Released []Claim
	Warnings []string

	data      volumeCollector
	isOffline bool
	tooMany   map[stored]bool // the disks with more than maxSharing objects
}

// Claim is a PersistentVolumeClaim with what becomes of its data.
type Claim struct {
	Namespace, Name string
	Volumes         []string                             // the names of its PersistentVolume, if it is known, and of the others for the same disk
	Reclaim         corev1.PersistentVolumeReclaimPolicy // "" when not known
	Backups         []Backup
	Copies          []Copy      // the newest first
	SameDisk        [][2]string // the namespaces and names of the other claims on the same disk
	Owners          []Owner     // the owner of a claim that has one, if its resource is known

	disks []stored // of its volumes, if they are CSI volumes
}

// Backup is a snapshot that is ready to bring the data of a claim back. Only a cluster can tell.
type Backup struct {
	Namespace, Name string   // of the VolumeSnapshot
	Content         string   // the VolumeSnapshotContent
	IsKept          bool     // the stored snapshot stays when these objects are deleted
	GoesWithContent bool     // else it takes more than to delete the content: the controller waits for the VolumeSnapshot to go
	Aliases         []Backup // the other objects for the same stored snapshot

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
	maxSharing       = 100    // volumes or claims for the same disk

	// MaxNameLength is that of the API server.
	MaxNameLength = 253
)

var snapshotContents = schema.GroupVersionResource{Group: "snapshot.storage.k8s.io", Version: "v1", Resource: "volumesnapshotcontents"}

// volumeCollector has the objects that Volumes are made of.
type volumeCollector struct {
	claims      []corev1.PersistentVolumeClaim
	made        []corev1.PersistentVolumeClaim // those that a StatefulSet in a file would have
	others      []corev1.PersistentVolumeClaim // those of a change
	isBound     map[[2]string]bool             // the claims that had a volume before the change: they keep it
	volumes     []corev1.PersistentVolume
	classes     []storagev1.StorageClass
	contents    []snapshotContent
	velero      []veleroObject
	kinds       map[schema.GroupKind]ownerKind // of the owners of claims: from the CustomResourceDefinitions in files, or from the cluster
	moreSecrets map[[2]string][]string         // those that a change gives to a BackupStorageLocation, besides its own
	// veleroNamespace is the namespace whose backups count, and now the time that says which of them have expired.
	veleroNamespace string
	now             time.Time
	warnings        []string
	isFull          bool // there are maxMadeClaims in made
}

// beingDeleted is the annotation of a content whose VolumeSnapshot is being deleted, or was.
const beingDeleted = "snapshot.storage.kubernetes.io/volumesnapshot-being-deleted"

type snapshotContent struct {
	Metadata struct {
		Name              string            `json:"name"`
		DeletionTimestamp *string           `json:"deletionTimestamp"`
		Annotations       map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		DeletionPolicy string `json:"deletionPolicy"`
		Driver         string `json:"driver"`
		Source         struct {
			VolumeHandle   string `json:"volumeHandle"`
			SnapshotHandle string `json:"snapshotHandle"` // of one that is there already
		} `json:"source"`
		VolumeSnapshotRef struct {
			Namespace string  `json:"namespace"`
			Name      string  `json:"name"`
			UID       *string `json:"uid"` // only if they are bound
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
	case schema.GroupKind{Group: crdGroup, Kind: "CustomResourceDefinition"}:
		err = l.data.addOwnerKind(raw)
	case schema.GroupKind{Group: snapshotContents.Group, Kind: "VolumeSnapshotContent"}:
		var content snapshotContent
		if err = utiljson.Unmarshal(raw, &content); err == nil {
			l.data.contents = append(l.data.contents, content)
		}
	default:
		if gk.Group != veleroGroup {
			return false
		}
		err = l.addVeleroManifest(gk.Kind, raw)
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

// listVolumes reads the claims, volumes, snapshots and Velero backups of a cluster. Without the last two, more counts as lost.
func (c *collector) listVolumes(ctx context.Context, core kubernetes.Interface, client dynamic.Interface) error {
	for _, l := range volumeListings(core) {
		if err := c.list(ctx, l); err != nil {
			return fmt.Errorf("cannot list %s (the question about data loss needs \"list\" on it): %w", l.resource, err)
		}
	}
	c.data.askOwnerKinds(core.Discovery())
	err := c.list(ctx, listing{snapshotContents.Resource, page(client.Resource(snapshotContents).List)})
	switch {
	case apierrors.IsNotFound(err): // the cluster has no snapshots
	case apierrors.IsForbidden(err):
		c.data.warnings = append(c.data.warnings, "cannot list volumesnapshotcontents.snapshot.storage.k8s.io: snapshots that would save a volume are not known")
	case err != nil:
		return fmt.Errorf("cannot list volumesnapshotcontents: %w", err)
	}
	return c.listVelero(ctx, core, client)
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
	if d.now.IsZero() { // once: a backup must not expire between the cluster and the same cluster with a change
		d.now = time.Now()
	}
	out := &Volumes{Warnings: slices.Clone(d.warnings), data: *d, isOffline: isOffline}
	byName, byClaim := map[string][]*corev1.PersistentVolume{}, map[[2]string][]*corev1.PersistentVolume{}
	for i := range d.volumes {
		v := &d.volumes[i]
		byName[v.Name] = append(byName[v.Name], v)
		if ref := v.Spec.ClaimRef; ref != nil {
			key := [2]string{cmp.Or(ref.Namespace, corev1.NamespaceDefault), ref.Name}
			byClaim[key] = append(byClaim[key], v)
		}
	}
	backups := d.backups(isOffline)
	copies, warnings := d.copies(isOffline, d.now)
	owners := map[[2]string][]metav1.OwnerReference{} // of a claim, whichever of its definitions names them
	// volumesOf returns the volumes that c has or can get. One that names another claim by its UID is not among them: the
	// cluster binds it to no other, also not to a new claim of the same name.
	volumesOf := func(c *corev1.PersistentVolumeClaim) []*corev1.PersistentVolume {
		volumes := byName[c.Spec.VolumeName]
		if c.Spec.VolumeName == "" {
			volumes = byClaim[[2]string{c.Namespace, c.Name}]
		}
		return slices.DeleteFunc(slices.Clone(volumes), func(v *corev1.PersistentVolume) bool {
			ref := v.Spec.ClaimRef
			switch {
			case ref == nil || ref.UID == "":
				return false
			case c.UID != "":
				return ref.UID != c.UID
			}
			// A claim of a file has no UID yet. A released volume names a claim that is gone, and none that comes.
			isSame := cmp.Or(ref.Namespace, corev1.NamespaceDefault) == c.Namespace && ref.Name == c.Name
			return !isSame || !isOffline && v.Status.Phase == corev1.VolumeReleased
		})
	}
	add := func(to *[]Claim, c *corev1.PersistentVolumeClaim) {
		owners[[2]string{c.Namespace, c.Name}] = addOwners(owners[[2]string{c.Namespace, c.Name}], c)
		claim, volumes := Claim{Namespace: c.Namespace, Name: c.Name, Copies: copies[string(c.UID)]}, volumesOf(c)
		if c.Spec.VolumeName != "" && len(byName[c.Spec.VolumeName]) == 0 { // a volume that is not known still has its name
			claim.Volumes = []string{c.Spec.VolumeName}
		}
		for i, v := range volumes { // files can define it twice
			if i == 0 {
				claim.Reclaim = policyOf(v)
			}
			claim.Reclaim = worseOf(claim.Reclaim, policyOf(v))
			claim.Volumes = appendNew(claim.Volumes, v.Name)
			if csi := v.Spec.CSI; csi != nil {
				claim.disks = appendNew(claim.disks, stored{csi.Driver, csi.VolumeHandle})
			}
		}
		if len(volumes) > 0 && volumes[0].Spec.CSI != nil {
			claim.Backups = backups[claim.disks[0]]
		}
		if len(claim.Volumes) == 0 {
			claim.Reclaim = d.policyOfClass(c.Spec.StorageClassName)
		}
		*to = append(*to, claim)
	}
	isDefined := map[[2]string]bool{}
	for i := range d.claims {
		c := &d.claims[i]
		isOfAnother := len(byName[c.Spec.VolumeName]) > 0 && len(volumesOf(c)) == 0
		if !isOffline && (c.Spec.VolumeName == "" || isOfAnother) { // it has no data yet
			add(&out.Others, c)
			continue
		}
		isDefined[[2]string{c.Namespace, c.Name}] = true
		add(&out.Claims, c)
	}
	for i := range d.made {
		if c := &d.made[i]; !isDefined[[2]string{c.Namespace, c.Name}] { // the controller takes the one that is there
			isDefined[[2]string{c.Namespace, c.Name}] = true
			add(&out.Claims, c)
		}
	}
	for i := range d.others {
		c := &d.others[i]
		switch key := [2]string{c.Namespace, c.Name}; {
		case d.isBound[key]: // it keeps its volume, and has the owners that the change gives it besides
			owners[key] = addOwners(owners[key], c)
		case isDefined[key]:
			add(&out.Claims, c)
		default:
			add(&out.Others, c)
		}
	}
	out.Claims, out.Others = mergeClaims(out.Claims), mergeClaims(out.Others)
	// The garbage collector deletes a claim only when all its owners are gone, so of several owners none alone decides.
	unknown, several := map[schema.GroupKind]bool{}, 0
	for _, claims := range [][]Claim{out.Claims, out.Others} {
		for i := range claims {
			switch refs := owners[[2]string{claims[i].Namespace, claims[i].Name}]; len(refs) {
			case 0:
			case 1:
				claims[i].Owners = d.ownerOf(&refs[0], unknown)
			default:
				several++
			}
		}
	}
	for i := range d.volumes {
		v := &d.volumes[i]
		// A phase in a file says nothing about a cluster. A released volume with another policy is being deleted already.
		if isOffline || v.Status.Phase != corev1.VolumeReleased || policyOf(v) != corev1.PersistentVolumeReclaimRetain {
			continue
		}
		left := Claim{Name: v.Name, Volumes: []string{v.Name}, Reclaim: corev1.PersistentVolumeReclaimRetain}
		if csi := v.Spec.CSI; csi != nil {
			left.disks = []stored{{csi.Driver, csi.VolumeHandle}}
			left.Backups = backups[left.disks[0]]
		}
		if ref := v.Spec.ClaimRef; ref != nil { // Velero made its copies of the claim, which the volume still names
			left.Copies = copies[string(ref.UID)]
		}
		out.Released = append(out.Released, left)
	}
	out.Released = mergeClaims(out.Released) // with a change there can be two of a name
	out.findSharedDisks()
	out.Warnings = append(append(out.Warnings, warnings...), ownerWarnings(unknown, several)...)
	return out
}

func appendNew[T comparable](list []T, more ...T) []T {
	for _, e := range more {
		if !slices.Contains(list, e) {
			list = append(list, e)
		}
	}
	return list
}

// mergeClaims sorts the claims and makes one of those with the same name.
func mergeClaims(claims []Claim) []Claim {
	slices.SortStableFunc(claims, compareClaims)
	merged := claims[:0]
	for i := range claims {
		claim := &claims[i]
		last := len(merged) - 1
		if last < 0 || compareClaims(merged[last], *claim) != 0 {
			merged = append(merged, *claim)
			continue
		}
		m := &merged[last]
		m.Reclaim = worseOf(m.Reclaim, claim.Reclaim)
		m.disks, m.Volumes = appendNew(m.disks, claim.disks...), appendNew(m.Volumes, claim.Volumes...)
	}
	return merged
}

// findSharedDisks completes the claims with the other volumes and claims for the same disk: what happens to the data through
// one of them happens to that of all.
func (v *Volumes) findSharedDisks() {
	volumes, claims := map[stored][]string{}, map[stored][][2]string{}
	v.tooMany = map[stored]bool{}
	for i := range slices.Backward(v.data.volumes) { // those of a change first: they must not fall behind the limit
		if csi := v.data.volumes[i].Spec.CSI; csi != nil {
			disk := stored{csi.Driver, csi.VolumeHandle}
			if len(volumes[disk]) >= maxSharing {
				v.tooMany[disk] = true
				continue
			}
			volumes[disk] = appendNew(volumes[disk], v.data.volumes[i].Name)
		}
	}
	all := func(visit func(*Claim)) {
		for _, list := range [][]Claim{v.Others, v.Claims} {
			for i := range list {
				visit(&list[i])
			}
		}
	}
	all(func(c *Claim) {
		for _, disk := range c.disks {
			if len(claims[disk]) >= maxSharing {
				v.tooMany[disk] = true
				continue
			}
			claims[disk] = append(claims[disk], [2]string{c.Namespace, c.Name})
		}
	})
	all(func(c *Claim) {
		for _, disk := range c.disks {
			c.Volumes = appendNew(c.Volumes, volumes[disk]...)
			c.SameDisk = appendNew(c.SameDisk, claims[disk]...)
		}
		c.SameDisk = slices.DeleteFunc(c.SameDisk, func(other [2]string) bool { return other == [2]string{c.Namespace, c.Name} })
	})
	isClaimed := map[stored]bool{}
	for i := range v.Claims {
		for _, disk := range v.Claims[i].disks {
			isClaimed[disk] = true
		}
	}
	// What happens to a volume for the disk of a claim counts for that claim, which names the volume.
	v.Released = slices.DeleteFunc(v.Released, func(c Claim) bool { return len(c.disks) > 0 && isClaimed[c.disks[0]] })
	for i := range v.Released { // a claim of a change can get the disk: then what happens through that claim counts
		for _, disk := range v.Released[i].disks {
			v.Released[i].Volumes = appendNew(v.Released[i].Volumes, volumes[disk]...)
			v.Released[i].SameDisk = appendNew(v.Released[i].SameDisk, claims[disk]...)
		}
	}
	if len(v.tooMany) > 0 {
		v.Warnings = append(v.Warnings, fmt.Sprintf("more than %d volumes or claims are for the same disk: only the first %d are looked at", maxSharing, maxSharing))
	}
}

// backups returns the snapshots that are ready, by the disk that they are of.
func (d *volumeCollector) backups(isOffline bool) map[stored][]Backup {
	if isOffline { // a status in a file says nothing about a cluster
		return nil
	}
	backupOf := func(c *snapshotContent) Backup {
		_, isMarked := c.Metadata.Annotations[beingDeleted]
		return Backup{
			Namespace: c.Spec.VolumeSnapshotRef.Namespace, Name: c.Spec.VolumeSnapshotRef.Name, Content: c.Metadata.Name, IsKept: c.Spec.DeletionPolicy == "Retain",
			GoesWithContent: isMarked || c.Spec.VolumeSnapshotRef.UID == nil || *c.Spec.VolumeSnapshotRef.UID == "",
			stored:          stored{c.Spec.Driver, cmp.Or(c.Status.SnapshotHandle, c.Spec.Source.SnapshotHandle)},
		}
	}
	same := map[stored][]Backup{}
	for i := range d.contents {
		if b := backupOf(&d.contents[i]); b.stored.handle != "" {
			same[b.stored] = append(same[b.stored], b)
		}
	}
	out := map[stored][]Backup{}
	for i := range d.contents {
		content := &d.contents[i]
		if s := &content.Spec; content.Status.ReadyToUse && content.Metadata.DeletionTimestamp == nil && s.Source.VolumeHandle != "" {
			b, disk := backupOf(content), stored{s.Driver, s.Source.VolumeHandle}
			if b.stored.handle != "" && slices.ContainsFunc(out[disk], func(other Backup) bool { return other.stored == b.stored }) {
				continue // it is among the aliases
			}
			for _, other := range same[b.stored] {
				if other.Content != b.Content || other.Namespace != b.Namespace || other.Name != b.Name || other.GoesWithContent != b.GoesWithContent {
					b.Aliases = append(b.Aliases, other)
				}
			}
			out[disk] = append(out[disk], b)
		}
	}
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

// with returns v with the volumes and snapshots of a change. A new claim has no data to lose, and a snapshot is none before
// the cluster says so. But both can be for a disk, or a stored snapshot, that is there already. isBoth keeps the old volumes
// beside the new ones, and the worse one of the old and the new policy of a snapshot.
func (v *Volumes) with(change *volumeCollector, isBoth bool) (*Volumes, error) {
	if v == nil {
		return nil, nil
	}
	d := v.data
	d.kinds = maps.Clone(v.data.kinds) // the change can say what more kinds are, and v keeps its own
	for gk, kind := range change.kinds {
		if _, isThere := d.kinds[gk]; !isThere { // a cluster takes no second type for a kind, so a change cannot make a kind unknown
			d.setOwnerKind(gk, kind)
		}
	}
	d.warnings, d.others = slices.Concat(v.data.warnings, change.warnings, v.aliasWarnings(change)), slices.Concat(change.claims, change.made)
	for i := range d.others { // a saved manifest can have a UID, but the cluster gives a claim that it makes one of its own
		d.others[i].UID = ""
	}
	var warnings []string
	d.velero, d.moreSecrets, warnings = v.data.withVelero(change.velero)
	d.warnings = append(d.warnings, warnings...)
	for i := range change.volumes {
		if ref := change.volumes[i].Spec.ClaimRef; ref != nil { // it can be a claim that nothing here has, such as one of many replicas
			d.others = append(d.others, corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: cmp.Or(ref.Namespace, corev1.NamespaceDefault), Name: ref.Name}})
		}
	}

	d.isBound = map[[2]string]bool{}
	for i := range v.Claims {
		c := &v.Claims[i]
		d.isBound[[2]string{c.Namespace, c.Name}] = len(c.Volumes) > 0
	}

	old, isChanged := map[string]*corev1.PersistentVolume{}, map[string]bool{}
	for i := range v.data.volumes {
		old[v.data.volumes[i].Name] = &v.data.volumes[i]
	}
	var changed []corev1.PersistentVolume
	for i := range change.volumes {
		n := change.volumes[i]
		isChanged[n.Name] = true
		n.Status = corev1.PersistentVolumeStatus{} // a file does not say it
		if o := old[n.Name]; o != nil {            // kubectl apply leaves what a manifest does not say
			n.Status = o.Status
			n.Spec.PersistentVolumeReclaimPolicy = cmp.Or(n.Spec.PersistentVolumeReclaimPolicy, o.Spec.PersistentVolumeReclaimPolicy)
			if n.Spec.PersistentVolumeSource == (corev1.PersistentVolumeSource{}) {
				n.Spec.PersistentVolumeSource = o.Spec.PersistentVolumeSource
			}
			if ref := n.Spec.ClaimRef; ref != nil && ref.UID == "" && o.Spec.ClaimRef != nil { // the copies of a claim are found by it
				n.Spec.ClaimRef = ref.DeepCopy()
				n.Spec.ClaimRef.UID = o.Spec.ClaimRef.UID
			}
			n.Spec.ClaimRef = cmp.Or(n.Spec.ClaimRef, o.Spec.ClaimRef)
			if o.Status.Phase == corev1.VolumeReleased && policyOf(o) == corev1.PersistentVolumeReclaimRetain && policyOf(&n) != corev1.PersistentVolumeReclaimRetain {
				d.warnings = append(d.warnings, fmt.Sprintf("the change gives the released PersistentVolume %s the reclaim policy %s: the cluster then destroys its data", n.Name, policyOf(&n)))
				n.Spec.PersistentVolumeReclaimPolicy = corev1.PersistentVolumeReclaimRetain // until then it is there to lose, and stays a goal
			}
		}
		changed = append(changed, n)
	}
	d.volumes = nil // the old ones first: they say which snapshots a claim has
	for i := range v.data.volumes {
		if o := &v.data.volumes[i]; isBoth || !isChanged[o.Name] {
			d.volumes = append(d.volumes, *o)
		}
	}
	d.volumes = append(d.volumes, changed...)

	d.contents = slices.Clone(v.data.contents)
	at := map[string]int{}
	for i := range d.contents {
		at[d.contents[i].Metadata.Name] = i
	}
	isSeen := map[string]bool{}
	for j := range change.contents {
		n := change.contents[j]
		name := n.Metadata.Name
		i, isKnown := at[name]
		if !isKnown {
			n.Status.ReadyToUse, n.Status.SnapshotHandle = false, ""
			n.Spec.VolumeSnapshotRef.UID = nil // only the controller binds them
			at[name], isSeen[name] = len(d.contents), true
			d.contents = append(d.contents, n)
			continue
		}
		if _, isMarked := n.Metadata.Annotations[beingDeleted]; isMarked {
			d.contents[i].Metadata.Annotations = n.Metadata.Annotations
		}
		if o := &d.contents[i]; n.Spec.DeletionPolicy != "" && (o.Spec.DeletionPolicy == "Retain" || !isBoth && !isSeen[name]) {
			o.Spec.DeletionPolicy = n.Spec.DeletionPolicy
		}
		isSeen[name] = true
	}
	for j := range change.contents { // one that gets another VolumeSnapshot counts with both
		again, ref := d.contents[at[change.contents[j].Metadata.Name]], change.contents[j].Spec.VolumeSnapshotRef
		old := again.Spec.VolumeSnapshotRef
		ref.Namespace, ref.Name = cmp.Or(ref.Namespace, old.Namespace), cmp.Or(ref.Name, old.Name)
		if ref.Namespace != old.Namespace || ref.Name != old.Name || ref.UID != nil && old.UID != nil && *ref.UID != *old.UID {
			ref.UID = nil
			again.Spec.VolumeSnapshotRef, again.Status.ReadyToUse = ref, false
			d.contents = append(d.contents, again)
		}
	}
	out := d.resolve(v.isOffline)
	if err := out.checkSharing(change); err != nil {
		return nil, err
	}
	return out, nil
}

// checkSharing returns an error if a change has more objects for the disk of a claim than are looked at: one of them could
// hide behind the others.
func (v *Volumes) checkSharing(change *volumeCollector) error {
	isTouched := map[stored]bool{}
	for i := range change.volumes {
		if csi := change.volumes[i].Spec.CSI; csi != nil {
			isTouched[stored{csi.Driver, csi.VolumeHandle}] = true
		}
	}
	for i := range v.Others {
		for _, disk := range v.Others[i].disks {
			isTouched[disk] = true
		}
	}
	for _, c := range v.withData() {
		if slices.ContainsFunc(c.disks, func(disk stored) bool { return isTouched[disk] && v.tooMany[disk] }) {
			return fmt.Errorf("the change has a volume or claim for the same disk as %s, and more than %d are for that one: too many to look at", nameOf(c), maxSharing)
		}
	}
	return nil
}

// withData returns the claims that have a volume, and the volumes that are left without a claim.
func (v *Volumes) withData() []*Claim {
	out := make([]*Claim, 0, len(v.Claims)+len(v.Released))
	for _, list := range [][]Claim{v.Claims, v.Released} {
		for i := range list {
			out = append(out, &list[i])
		}
	}
	return out
}

// nameOf says in a message which claim c is, or which volume without a claim.
func nameOf(c *Claim) string {
	if c.Namespace == "" {
		return "the released volume " + c.Name
	}
	return "the claim " + c.Namespace + "/" + c.Name
}

// aliasWarnings names the new objects of a change for a disk or a stored snapshot that is there already. Who gets at them is
// not always known, and to apply them can be enough to lose the data.
func (v *Volumes) aliasWarnings(change *volumeCollector) []string {
	claimOf, isOld := map[stored]string{}, map[string]bool{}
	for _, c := range v.withData() {
		for _, disk := range c.disks {
			claimOf[disk] = cmp.Or(claimOf[disk], nameOf(c))
		}
		for _, b := range c.Backups {
			claimOf[b.stored] = cmp.Or(claimOf[b.stored], nameOf(c))
			isOld["content "+b.Content] = true
		}
	}
	for i := range v.data.volumes {
		isOld["volume "+v.data.volumes[i].Name] = true
	}
	var out []string
	warn := func(object string, of stored, what string) {
		if claim, isTaken := claimOf[of]; isTaken {
			out = append(out, fmt.Sprintf("%s of the change is for %s of %s: whoever gets at it, or makes it go, gets at that data too", object, what, claim))
		}
	}
	for i := range change.volumes {
		switch v := &change.volumes[i]; {
		case isOld["volume "+v.Name]:
		case v.Spec.CSI != nil:
			warn("PersistentVolume/"+v.Name, stored{v.Spec.CSI.Driver, v.Spec.CSI.VolumeHandle}, "the disk")
		case policyOf(v) != corev1.PersistentVolumeReclaimRetain:
			out = append(out, fmt.Sprintf("PersistentVolume/%s of the change does not keep its disk, and is no CSI volume: whether a claim has the same disk is not known", v.Name))
		}
	}
	for i := range change.contents {
		if c := &change.contents[i]; !isOld["content "+c.Metadata.Name] && c.Spec.Source.SnapshotHandle != "" {
			warn("VolumeSnapshotContent/"+c.Metadata.Name, stored{c.Spec.Driver, c.Spec.Source.SnapshotHandle}, "a stored snapshot")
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
