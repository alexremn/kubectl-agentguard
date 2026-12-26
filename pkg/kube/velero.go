package kube

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	kjson "sigs.k8s.io/json"
)

// Copy is a copy of a claim in a Velero backup that can bring the data back. Only a cluster can tell.
type Copy struct {
	Namespace, Name string   // of the Backup
	Taken           string   // the day, "" when not known
	Location        string   // the BackupStorageLocation
	IsReadOnly      bool     // Velero deletes nothing there
	Secrets         []string // that the location names for its storage; without one Velero uses its own
}

const veleroGroup = "velero.io"

// DefaultVeleroNamespace is where Velero is unless it is installed in another way.
const DefaultVeleroNamespace = "velero"

// The kinds that say what a backup has of a claim.
const (
	veleroBackupKind   = "Backup"
	veleroLocationKind = "BackupStorageLocation"
)

var veleroResources = []schema.GroupVersionResource{
	{Group: veleroGroup, Version: "v1", Resource: "backups"},
	{Group: veleroGroup, Version: "v1", Resource: "backupstoragelocations"},
	{Group: veleroGroup, Version: "v2alpha1", Resource: "datauploads"},
	{Group: veleroGroup, Version: "v1", Resource: "podvolumebackups"},
}

// veleroObject has the fields of all of these kinds that matter here.
type veleroObject struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Namespace string            `json:"namespace"`
		Name      string            `json:"name"`
		UID       string            `json:"uid"`
		Labels    map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		StorageLocation  string            `json:"storageLocation"`  // of a Backup
		SnapshotMoveData bool              `json:"snapshotMoveData"` // of a Backup
		AccessMode       string            `json:"accessMode"`       // of a BackupStorageLocation, as the next ones
		Config           map[string]string `json:"config"`
		Credential       struct {
			Name string `json:"name"`
		} `json:"credential"`
	} `json:"spec"`
	Status struct {
		Phase          string       `json:"phase"`
		SnapshotID     string       `json:"snapshotID"` // of a PodVolumeBackup or DataUpload; "" if the volume was empty
		StartTimestamp *metav1.Time `json:"startTimestamp"`
		Expiration     *metav1.Time `json:"expiration"`
		CSISnapshots   int64        `json:"csiVolumeSnapshotsCompleted"`
		Snapshots      int64        `json:"volumeSnapshotsCompleted"`
	} `json:"status"`
}

func (o *veleroObject) isReadOnly() bool { return o.Spec.AccessMode == "ReadOnly" }

// listVelero reads what Velero says about its backups. Without it, more counts as lost.
func (c *collector) listVelero(ctx context.Context, core kubernetes.Interface, client dynamic.Interface) error {
	// The API server tells everybody which groups it has, but to somebody who may not list it does not say that a type is not
	// there. So a cluster without Velero needs no permission for it, and gives no warning.
	if groups, err := core.Discovery().ServerGroups(); err == nil && !slices.ContainsFunc(groups.Groups, func(g metav1.APIGroup) bool { return g.Name == veleroGroup }) {
		return nil
	}
	var forbidden []string
	for _, of := range veleroResources {
		name := of.Resource + "." + of.Group
		err := c.list(ctx, listing{name, page(client.Resource(of).List)})
		switch {
		case apierrors.IsNotFound(err): // the cluster has no Velero, or one without this type
		case apierrors.IsForbidden(err):
			forbidden = append(forbidden, name)
		case err != nil:
			return fmt.Errorf("cannot list %s: %w", name, err)
		}
	}
	if len(forbidden) > 0 {
		c.data.warnings = append(c.data.warnings, fmt.Sprintf("cannot list %s: Velero backups that would save a volume are not known", strings.Join(forbidden, ", ")))
	}
	return nil
}

func (c *collector) addVelero(o *unstructured.Unstructured) {
	var object veleroObject
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o.Object, &object); err != nil {
		c.data.warnings = append(c.data.warnings, fmt.Sprintf("%s/%s/%s of Velero cannot be read and does not count: %v", o.GetKind(), o.GetNamespace(), o.GetName(), err))
		return
	}
	c.data.velero = append(c.data.velero, object)
}

// addVeleroManifest is for files, where only what a change does to the backups of a cluster matters.
func (l *loader) addVeleroManifest(kind string, raw []byte) error {
	// As the API server reads it: with the case of the names, so that "accessmode" is not what says that it is read-only.
	var fields struct {
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
		Spec json.RawMessage `json:"spec"`
	}
	err := kjson.UnmarshalCaseSensitivePreserveInts(raw, &fields)
	if err == nil && fields.Metadata.Name == "" && kind == veleroLocationKind {
		err = errors.New("it is without a name")
	}
	if err != nil {
		return err
	}
	object := veleroObject{Kind: kind}
	object.Metadata.Name, object.Metadata.Namespace = fields.Metadata.Name, cmp.Or(fields.Metadata.Namespace, l.defaultNamespace, corev1.NamespaceDefault)
	// Only this much of it matters in a change. If it cannot be read, the location does not count as read-only: the API server
	// may still take it.
	var spec struct {
		AccessMode string `json:"accessMode"`
		Credential struct {
			Name string `json:"name"`
		} `json:"credential"`
	}
	if kjson.UnmarshalCaseSensitivePreserveInts(fields.Spec, &spec) == nil {
		object.Spec.AccessMode, object.Spec.Credential.Name = spec.AccessMode, spec.Credential.Name
	}
	l.data.velero = append(l.data.velero, object)
	return nil
}

// addOtherOfVelero keeps a ConfigMap that names copies for Velero to delete, and the Secret with the password of the copies,
// for the warning about a change.
func (l *loader) addOtherOfVelero(kind string, metadata json.RawMessage) {
	var meta, labels map[string]json.RawMessage
	_ = json.Unmarshal(metadata, &meta) // without a name or labels it is another one
	_ = json.Unmarshal(meta["labels"], &labels)
	if kind == "ConfigMap" && labels["velero.io/data-upload-snapshot-info"] == nil || kind == "Secret" && stringField(meta["name"]) != "velero-repo-credentials" {
		return
	}
	o := veleroObject{Kind: kind}
	o.Metadata.Name, o.Metadata.Namespace = stringField(meta["name"]), cmp.Or(stringField(meta["namespace"]), l.defaultNamespace, corev1.NamespaceDefault)
	l.data.velero = append(l.data.velero, o)
}

// copies returns the copies that Velero has, by the UID of the claim and with the newest first, and what it does not say.
func (d *volumeCollector) copies(isOffline bool, now time.Time) (byClaim map[string][]Copy, warnings []string) {
	if isOffline { // a status in a file says nothing about a cluster
		return nil, nil
	}
	locations, backups := map[[2]string]*veleroObject{}, map[[2]string]*Copy{}
	for i := range d.velero {
		if o := &d.velero[i]; o.Kind == veleroLocationKind {
			locations[[2]string{o.Metadata.Namespace, o.Metadata.Name}] = o
		}
	}
	taken := func(o *veleroObject) time.Time {
		if o.Status.StartTimestamp == nil {
			return time.Time{}
		}
		return o.Status.StartTimestamp.UTC()
	}
	sorted := slices.Clone(d.velero)
	slices.SortStableFunc(sorted, func(a, b veleroObject) int { return taken(&b).Compare(taken(&a)) })
	order, onlySnapshots, away, elsewhere, inside := map[*Copy]int{}, []string{}, []string{}, []string{}, []string{}
	home := cmp.Or(d.veleroNamespace, DefaultVeleroNamespace)
	for i := range sorted {
		o := &sorted[i]
		// Anybody with a namespace can write the objects of a Velero there, and their status too.
		if o.Kind == veleroBackupKind && o.Metadata.Namespace != home {
			elsewhere = appendNew(elsewhere, o.Metadata.Namespace)
			continue
		}
		// One in another phase is not finished, or Velero is deleting it.
		if o.Kind != veleroBackupKind || o.Status.Phase != "Completed" && o.Status.Phase != "PartiallyFailed" || o.Status.Expiration != nil && !o.Status.Expiration.After(now) {
			continue
		}
		where := locations[[2]string{o.Metadata.Namespace, o.Spec.StorageLocation}]
		if where == nil {
			continue
		}
		if where.Status.Phase != "Available" {
			away = appendNew(away, where.Metadata.Namespace+"/"+where.Metadata.Name)
			continue
		}
		if o.Status.Snapshots > 0 || o.Status.CSISnapshots > 0 && !o.Spec.SnapshotMoveData { // the data mover is for those of CSI
			onlySnapshots = append(onlySnapshots, o.Metadata.Namespace+"/"+o.Metadata.Name)
		}
		// An address is for a storage that is not the cloud of the provider. That can be a pod with a claim of its own.
		if at := where.Spec.Config["s3Url"]; at != "" {
			host := at
			if u, err := url.Parse(at); err == nil && u.Hostname() != "" {
				host = u.Hostname()
			}
			inside = appendNew(inside, fmt.Sprintf("the Velero location %s/%s stores its backups at %s: if that is in the cluster, who can destroy them there is not looked at",
				where.Metadata.Namespace, where.Metadata.Name, host))
		}
		b := &Copy{Namespace: o.Metadata.Namespace, Name: o.Metadata.Name, Location: where.Metadata.Name, IsReadOnly: where.isReadOnly()}
		if t := taken(o); !t.IsZero() {
			b.Taken = t.Format(time.DateOnly)
		}
		if name := where.Spec.Credential.Name; name != "" {
			b.Secrets = appendNew(b.Secrets, name)
		}
		b.Secrets = appendNew(b.Secrets, d.moreSecrets[[2]string{where.Metadata.Namespace, where.Metadata.Name}]...)
		backups[[2]string{b.Namespace, o.Metadata.UID}], order[b] = b, len(order)
	}

	found := map[string][]*Copy{}
	for i := range d.velero {
		o := &d.velero[i]
		claim, backup := o.Metadata.Labels["velero.io/pvc-uid"], backups[[2]string{o.Metadata.Namespace, o.Metadata.Labels["velero.io/backup-uid"]}]
		// Velero finds the copies of a backup by the label with its name, and deletes them with the backup of that name.
		if backup == nil || o.Metadata.Labels["velero.io/backup-name"] != labelOf(backup.Name) {
			continue
		}
		if o.Status.Phase == "Completed" && o.Status.SnapshotID != "" && claim != "" {
			found[claim] = appendNew(found[claim], backup)
		}
	}
	byClaim = map[string][]Copy{}
	for claim, list := range found {
		slices.SortFunc(list, func(a, b *Copy) int { return cmp.Compare(order[a], order[b]) })
		for _, b := range list {
			byClaim[claim] = append(byClaim[claim], *b)
		}
	}

	for _, name := range away {
		warnings = append(warnings, fmt.Sprintf("the Velero location %s is not available: the backups there do not count", name))
	}
	warnings = append(warnings, inside...)
	slices.Sort(elsewhere)
	if len(elsewhere) > 0 {
		warnings = append(warnings, fmt.Sprintf("Velero backups in namespace %s do not count: Velero is taken to be in namespace %s", oneAndMore(elsewhere, "", ""), home))
	}
	if len(onlySnapshots) > 0 {
		warnings = append(warnings, fmt.Sprintf("the Velero backup %s of volumes, but the cluster does not say of which: these do not count", oneAndMore(onlySnapshots, " has snapshots", " have snapshots")))
	}
	return byClaim, warnings
}

// oneAndMore names the first of names, with the count of the others.
func oneAndMore(names []string, one, several string) string {
	if more := len(names) - 1; more > 0 {
		return fmt.Sprintf("%s and %d more%s", names[0], more, several)
	}
	return names[0] + one
}

// labelOf returns the value that Velero gives a label for a name, which can be longer than a label.
func labelOf(name string) string {
	const longest = 63
	if len(name) <= longest {
		return name
	}
	hash := sha256.Sum256([]byte(name))
	return name[:longest-6] + hex.EncodeToString(hash[:])[:6]
}

// withVelero returns the objects of Velero after a change. That can only take protection from a backup: a location that the
// change does not call read-only counts as open, and the Secret of the old one can still get at the storage. What else an
// object of the change does to the backups is not looked at, so each of them gives a warning.
func (d *volumeCollector) withVelero(change []veleroObject) (after []veleroObject, secrets map[[2]string][]string, warnings []string) {
	after, secrets = slices.Clone(d.velero), map[[2]string][]string{}
	others := make([]string, 0, len(change))
	for i := range change {
		n := &change[i]
		others = append(others, n.Kind+"/"+n.Metadata.Namespace+"/"+n.Metadata.Name)
		for j := range after {
			o := &after[j]
			if n.Kind != veleroLocationKind || o.Kind != veleroLocationKind || o.Metadata.Namespace != n.Metadata.Namespace || o.Metadata.Name != n.Metadata.Name {
				continue
			}
			if !n.isReadOnly() {
				o.Spec.AccessMode = ""
			}
			if name := n.Spec.Credential.Name; name != "" {
				key := [2]string{o.Metadata.Namespace, o.Metadata.Name}
				secrets[key] = appendNew(secrets[key], name)
			}
		}
	}
	if len(others) > 0 {
		warnings = append(warnings, oneAndMore(others, " of the change is for Velero: what that does to the backups is not looked at",
			" objects of the change are for Velero: what they do to the backups is not looked at"))
	}
	return after, secrets, warnings
}
