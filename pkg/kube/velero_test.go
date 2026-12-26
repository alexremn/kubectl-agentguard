package kube

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// veleroCluster has the claims of volumeCluster. The UID of shop/db is uid-db.
func veleroCluster(t *testing.T) *fake.Clientset {
	t.Helper()
	client := volumeCluster()
	claims := client.CoreV1().PersistentVolumeClaims("shop")
	claim, err := claims.Get(context.Background(), "db", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	claim.UID = "uid-db"
	if _, err := claims.Update(context.Background(), claim, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	client.ClearActions()
	client.Resources = []*metav1.APIResourceList{{GroupVersion: "velero.io/v1"}} // it has Velero
	return client
}

type edit func(metadata, spec, status map[string]any)

func veleroThing(version, kind, name string, spec, status map[string]any, edits ...edit) *unstructured.Unstructured {
	metadata := map[string]any{"name": name, "namespace": "velero"}
	for _, change := range edits {
		change(metadata, spec, status)
	}
	return &unstructured.Unstructured{Object: map[string]any{"apiVersion": "velero.io/" + version, "kind": kind, "metadata": metadata, "spec": spec, "status": status}}
}

func location(edits ...edit) *unstructured.Unstructured {
	return veleroThing("v1", "BackupStorageLocation", "default", map[string]any{"provider": "aws"}, map[string]any{"phase": "Available"}, edits...)
}

func veleroBackup(name string, edits ...edit) *unstructured.Unstructured {
	uid := func(metadata, _, _ map[string]any) { metadata["uid"] = "uid-" + name }
	return veleroThing("v1", "Backup", name, map[string]any{"storageLocation": "default"},
		map[string]any{"phase": "Completed", "startTimestamp": "2026-12-20T01:00:00Z", "expiration": "2999-01-01T00:00:00Z"}, slices.Concat([]edit{uid}, edits)...)
}

// podCopy is the copy of shop/db in a backup, made in a pod. upload is one that the data mover made of a snapshot.
func podCopy(backup string, edits ...edit) *unstructured.Unstructured {
	return veleroThing("v1", "PodVolumeBackup", "pvb-"+backup, map[string]any{"volume": "data"}, map[string]any{"phase": "Completed", "snapshotID": "s1"}, slices.Concat([]edit{copyLabels(backup)}, edits)...)
}

func upload(backup string, edits ...edit) *unstructured.Unstructured {
	return veleroThing("v2alpha1", "DataUpload", "du-"+backup, map[string]any{"sourcePVC": "db"}, map[string]any{"phase": "Completed", "snapshotID": "s2"}, slices.Concat([]edit{copyLabels(backup)}, edits)...)
}

func copyLabels(backup string) edit {
	return func(metadata, _, _ map[string]any) {
		metadata["labels"] = map[string]any{"velero.io/backup-name": backup, "velero.io/backup-uid": "uid-" + backup, "velero.io/pvc-uid": "uid-db"}
	}
}

func veleroClient(objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := map[schema.GroupVersionResource]string{snapshotContents: "VolumeSnapshotContentList"}
	for _, of := range veleroResources {
		kinds[of] = map[string]string{"backups": "BackupList", "backupstoragelocations": "BackupStorageLocationList", "podvolumebackups": "PodVolumeBackupList", "datauploads": "DataUploadList"}[of.Resource]
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds, objects...)
}

func loadVelero(t *testing.T, client dynamic.Interface) *Snapshot {
	t.Helper()
	snap, err := LoadLive(context.Background(), veleroCluster(t), LiveOptions{Volumes: client})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

// copiesOf shows the copies of the claims: "shop/db: velero/nightly 2026-12-20 in default".
func copiesOf(snap *Snapshot) []string {
	var out []string
	for i := range snap.Volumes.Claims {
		c := &snap.Volumes.Claims[i]
		for _, b := range c.Copies {
			text := fmt.Sprintf("%s/%s: %s/%s %s in %s", c.Namespace, c.Name, b.Namespace, b.Name, b.Taken, b.Location)
			if b.IsReadOnly {
				text += " read-only"
			}
			if len(b.Secrets) > 0 {
				text += " with " + strings.Join(b.Secrets, ",")
			}
			out = append(out, text)
		}
	}
	return out
}

// longName is longer than a label can be. Velero then takes its start and a part of its hash.
var longName = strings.Repeat("backup-", 10)

func label(key, value string) edit {
	return func(metadata, _, _ map[string]any) { metadata["labels"].(map[string]any)[key] = value }
}

func set(part, field string, value any) edit {
	return func(metadata, spec, status map[string]any) {
		map[string]map[string]any{"metadata": metadata, "spec": spec, "status": status}[part][field] = value
	}
}

// elsewhere puts an object where anybody with a namespace of their own can write it.
var elsewhere = set("metadata", "namespace", "evil")

func TestLoadLive_CountsTheVeleroOfTheNamespaceThatIsNamed(t *testing.T) {
	objects := []runtime.Object{location(elsewhere), veleroBackup("nightly", elsewhere), podCopy("nightly", elsewhere), veleroBackup("weekly")}
	snap, err := LoadLive(context.Background(), veleroCluster(t), LiveOptions{Volumes: veleroClient(objects...), VeleroNamespace: "evil"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := copiesOf(snap), []string{"shop/db: evil/nightly 2026-12-20 in default"}; !slices.Equal(got, want) {
		t.Errorf("copies = %q, want %q", got, want)
	}
	if got, want := strings.Join(snap.Volumes.Warnings, "\n"), "Velero backups in namespace velero do not count: Velero is taken to be in namespace evil"; got != want {
		t.Errorf("warnings = %q, want %q", got, want)
	}
}

func TestLoadLive_CountsOnlyAVeleroCopyThatBringsTheClaimBack(t *testing.T) {
	const counts = "shop/db: velero/nightly 2026-12-20 in default"
	for name, tt := range map[string]struct {
		objects []runtime.Object
		want    []string
	}{
		"a copy from a pod":              {[]runtime.Object{location(), veleroBackup("nightly"), podCopy("nightly")}, []string{counts}},
		"a copy of the data mover":       {[]runtime.Object{location(), veleroBackup("nightly"), upload("nightly")}, []string{counts}},
		"both in one backup":             {[]runtime.Object{location(), veleroBackup("nightly"), podCopy("nightly"), upload("nightly")}, []string{counts}},
		"other parts of the backup fail": {[]runtime.Object{location(), veleroBackup("nightly", set("status", "phase", "PartiallyFailed")), podCopy("nightly")}, []string{counts}},
		"a backup that never expires":    {[]runtime.Object{location(), veleroBackup("nightly", set("status", "expiration", nil)), podCopy("nightly")}, []string{counts}},
		"the newest first": {[]runtime.Object{location(), veleroBackup("old", set("status", "startTimestamp", "2026-12-01T01:00:00Z")), podCopy("old"), veleroBackup("nightly"), podCopy("nightly")},
			[]string{counts, "shop/db: velero/old 2026-12-01 in default"}},
		"a location that is read-only": {[]runtime.Object{location(set("spec", "accessMode", "ReadOnly")), veleroBackup("nightly"), podCopy("nightly")}, []string{counts + " read-only"}},
		"a location with a Secret": {[]runtime.Object{location(set("spec", "credential", map[string]any{"name": "bucket", "key": "cloud"})), veleroBackup("nightly"), podCopy("nightly")},
			[]string{counts + " with bucket"}},

		"only the backup":           {[]runtime.Object{location(), veleroBackup("nightly")}, nil},
		"the copy of another claim": {[]runtime.Object{location(), veleroBackup("nightly"), podCopy("nightly", label("velero.io/pvc-uid", "uid-old-db"))}, nil},
		"a volume that is no claim": {[]runtime.Object{location(), veleroBackup("nightly"), podCopy("nightly", label("velero.io/pvc-uid", ""))}, nil},
		// Velero finds the copies of a backup by this label, and deletes them with the backup that it names.
		"a copy that another backup has now":     {[]runtime.Object{location(), veleroBackup("nightly"), veleroBackup("old"), podCopy("nightly", label("velero.io/backup-name", "old"))}, nil},
		"a copy of an older backup of that name": {[]runtime.Object{location(), veleroBackup("nightly"), podCopy("nightly", label("velero.io/backup-uid", "uid-before"))}, nil},
		"a backup with a long name": {[]runtime.Object{location(), veleroBackup(longName), podCopy(longName, label("velero.io/backup-name", longName[:57]+"4db445"))},
			[]string{"shop/db: velero/" + longName + " 2026-12-20 in default"}},
		"a long name that is cut off":   {[]runtime.Object{location(), veleroBackup(longName), podCopy(longName, label("velero.io/backup-name", longName[:63]))}, nil},
		"a copy that failed":            {[]runtime.Object{location(), veleroBackup("nightly"), podCopy("nightly", set("status", "phase", "Failed"))}, nil},
		"a copy under way":              {[]runtime.Object{location(), veleroBackup("nightly"), upload("nightly", set("status", "phase", "InProgress"))}, nil},
		"a volume that was empty":       {[]runtime.Object{location(), veleroBackup("nightly"), podCopy("nightly", set("status", "snapshotID", ""))}, nil},
		"a backup that is gone":         {[]runtime.Object{location(), podCopy("nightly")}, nil},
		"a backup that is being made":   {[]runtime.Object{location(), veleroBackup("nightly", set("status", "phase", "Finalizing")), podCopy("nightly")}, nil},
		"a backup that failed":          {[]runtime.Object{location(), veleroBackup("nightly", set("status", "phase", "Failed")), podCopy("nightly")}, nil},
		"a backup that Velero deletes":  {[]runtime.Object{location(), veleroBackup("nightly", set("status", "phase", "Deleting")), podCopy("nightly")}, nil},
		"a backup that has expired":     {[]runtime.Object{location(), veleroBackup("nightly", set("status", "expiration", "2026-01-01T00:00:00Z")), podCopy("nightly")}, nil},
		"a location that is gone":       {[]runtime.Object{veleroBackup("nightly"), podCopy("nightly")}, nil},
		"a Velero in another namespace": {[]runtime.Object{location(elsewhere), veleroBackup("nightly", elsewhere), podCopy("nightly", elsewhere)}, nil},
		"a copy in another namespace":   {[]runtime.Object{location(), veleroBackup("nightly"), podCopy("nightly", set("metadata", "namespace", "shop"))}, nil},
	} {
		if got := copiesOf(loadVelero(t, veleroClient(tt.objects...))); !slices.Equal(got, tt.want) {
			t.Errorf("%s: copies = %q, want %q", name, got, tt.want)
		}
	}
}

func TestLoadLive_SaysWhichVeleroBackupsDoNotCount(t *testing.T) {
	withSnapshots := func(name, start string) *unstructured.Unstructured {
		return veleroBackup(name, set("status", "csiVolumeSnapshotsCompleted", int64(3)), set("status", "startTimestamp", start))
	}
	for name, tt := range map[string]struct {
		objects []runtime.Object
		want    string // "" for no warning
	}{
		"nothing": {nil, ""},
		"copies":  {[]runtime.Object{location(), veleroBackup("nightly"), podCopy("nightly")}, ""},
		"snapshots of volumes that it does not name": {[]runtime.Object{location(), withSnapshots("a", "2026-12-01T00:00:00Z"), withSnapshots("b", "2026-12-02T00:00:00Z")},
			"the Velero backup velero/b and 1 more have snapshots of volumes, but the cluster does not say of which: these do not count"},
		"snapshots of a cloud": {[]runtime.Object{location(), veleroBackup("a", set("status", "volumeSnapshotsCompleted", int64(1)))}, "the Velero backup velero/a has snapshots of volumes, but the cluster does not say of which: these do not count"},
		"snapshots of a cloud beside uploads": {[]runtime.Object{location(), veleroBackup("nightly", set("status", "volumeSnapshotsCompleted", int64(1)), set("spec", "snapshotMoveData", true)), upload("nightly")},
			"the Velero backup velero/nightly has snapshots of volumes, but the cluster does not say of which: these do not count"},
		"snapshots that were uploaded": {[]runtime.Object{location(), veleroBackup("nightly", set("status", "csiVolumeSnapshotsCompleted", int64(3)), set("spec", "snapshotMoveData", true)), upload("nightly")}, ""},
		"a Velero that is not the one": {[]runtime.Object{location(elsewhere), veleroBackup("nightly", elsewhere), podCopy("nightly", elsewhere), veleroBackup("x", set("metadata", "namespace", "another"))},
			"Velero backups in namespace another and 1 more do not count: Velero is taken to be in namespace velero"},
		// Then whoever can delete the claim of that storage has the backups too.
		"a storage that can be in the cluster": {[]runtime.Object{location(set("spec", "config", map[string]any{"region": "minio", "s3Url": "http://minio.storage.svc:9000/x"})), veleroBackup("nightly"), podCopy("nightly")},
			"the Velero location velero/default stores its backups at minio.storage.svc: if that is in the cluster, who can destroy them there is not looked at"},
		"a storage of a cloud": {[]runtime.Object{location(set("spec", "config", map[string]any{"region": "eu-west-1"})), veleroBackup("nightly"), podCopy("nightly")}, ""},
		"a location that Velero does not get to": {[]runtime.Object{location(set("status", "phase", "Unavailable")), veleroBackup("nightly"), podCopy("nightly")},
			"the Velero location velero/default is not available: the backups there do not count"},
	} {
		got := strings.Join(loadVelero(t, veleroClient(tt.objects...)).Volumes.Warnings, "\n")
		if got != tt.want {
			t.Errorf("%s: warnings = %q, want %q", name, got, tt.want)
		}
	}
}

func TestLoadLive_VeleroIsOptional(t *testing.T) {
	for reason, want := range map[metav1.StatusReason]string{
		metav1.StatusReasonNotFound:  "",
		metav1.StatusReasonForbidden: "cannot list backups.velero.io, backupstoragelocations.velero.io, datauploads.velero.io, podvolumebackups.velero.io: Velero backups that would save a volume are not known",
	} {
		client := veleroClient(location(), veleroBackup("nightly"), podCopy("nightly"))
		client.PrependReactor("list", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
			return a.GetResource().Group == "velero.io", nil, status(reason)
		})
		snap := loadVelero(t, client)
		if got := strings.Join(snap.Volumes.Warnings, "\n"); got != want || len(copiesOf(snap)) > 0 {
			t.Errorf("%s: warnings = %q, want %q, copies = %q", reason, got, want, copiesOf(snap))
		}
	}
	// A cluster without Velero says so to everybody, so the missing permission is nothing to warn about there. If it does not
	// say which groups it has, the permission decides.
	forbidden := veleroClient()
	forbidden.PrependReactor("list", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
		return a.GetResource().Group == "velero.io", nil, status(metav1.StatusReasonForbidden)
	})
	for name, tt := range map[string]struct {
		cluster     func(*fake.Clientset)
		wantWarning bool
	}{
		"no Velero": {func(c *fake.Clientset) { c.Resources = []*metav1.APIResourceList{{GroupVersion: "apps/v1"}} }, false},
		"no answer about the groups": {func(c *fake.Clientset) {
			c.PrependReactor("get", "group", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, status(metav1.StatusReasonForbidden)
			})
		}, true},
	} {
		cluster := veleroCluster(t)
		tt.cluster(cluster)
		snap, err := LoadLive(context.Background(), cluster, LiveOptions{Volumes: forbidden})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(snap.Volumes.Warnings, "\n"); strings.Contains(got, "velero.io") != tt.wantWarning {
			t.Errorf("%s, and no permission to list: warnings = %q, want one: %t", name, got, tt.wantWarning)
		}
	}
	client := veleroClient(location(), veleroBackup("nightly"), podCopy("nightly"))
	client.PrependReactor("list", "datauploads", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, status(metav1.StatusReasonNotFound) // an old Velero has none
	})
	if got := copiesOf(loadVelero(t, client)); len(got) != 1 {
		t.Errorf("without DataUploads: copies = %q", got)
	}
	for _, action := range client.Actions() {
		if action.GetVerb() != "list" {
			t.Errorf("sent %s %s", action.GetVerb(), action.GetResource())
		}
	}
	client.PrependReactor("list", "backups", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, status(metav1.StatusReasonInternalError)
	})
	_, err := LoadLive(context.Background(), veleroCluster(t), LiveOptions{Volumes: client})
	wantError(t, err, "cannot list backups.velero.io")
}

func TestLoadFiles_AVeleroBackupInAFileDoesNotCount(t *testing.T) {
	snap := mustLoadStdin(t, volumeManifests+`{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: db, namespace: shop, uid: uid-db}, spec: {volumeName: disk}}
---
{apiVersion: velero.io/v1, kind: BackupStorageLocation, metadata: {name: default, namespace: velero}, status: {phase: Available}}
---
{apiVersion: velero.io/v1, kind: Backup, metadata: {name: nightly, namespace: velero, uid: b}, spec: {storageLocation: default}, status: {phase: Completed}}
---
{apiVersion: velero.io/v1, kind: PodVolumeBackup, metadata: {name: p, namespace: velero, labels: {velero.io/backup-name: nightly, velero.io/backup-uid: b, velero.io/pvc-uid: uid-db}}, status: {phase: Completed, snapshotID: s}}`)
	if got := copiesOf(snap); len(got) > 0 || len(snap.Volumes.Claims) != 1 {
		t.Errorf("claims = %q, copies = %q", claimTexts(snap), got)
	}
}

// What a change makes of the location can only take protection away.
func TestWith_AChangeOfTheVeleroLocation(t *testing.T) {
	before := loadVelero(t, veleroClient(location(set("spec", "accessMode", "ReadOnly")), veleroBackup("nightly"), podCopy("nightly")))
	const copied, account = "shop/db: velero/nightly 2026-12-20 in default", "\n---\n{apiVersion: v1, kind: ServiceAccount, metadata: {name: a, namespace: shop}}"
	object := func(kind, rest string) string { return "{apiVersion: velero.io/v1, kind: " + kind + ", " + rest + "}" }
	for name, tt := range map[string]struct {
		change  string
		want    string
		warning string
	}{
		"no longer read-only":    {object("BackupStorageLocation", "metadata: {name: default, namespace: velero}, spec: {accessMode: ReadWrite}"), copied, "BackupStorageLocation/velero/default of the change is for Velero: what that does to the backups is not looked at"},
		"it does not say":        {object("BackupStorageLocation", "metadata: {name: default, namespace: velero}, spec: {}"), copied, "BackupStorageLocation/velero/default of the change is for Velero: what that does to the backups is not looked at"},
		"it says so in two ways": {object("BackupStorageLocation", "metadata: {name: default, namespace: velero}, spec: {accessMode: ReadWrite, accessmode: ReadOnly}"), copied, "BackupStorageLocation/velero/default of the change is for Velero: what that does to the backups is not looked at"},
		"a list of copies to delete": {"{apiVersion: v1, kind: ConfigMap, metadata: {name: x, namespace: velero, labels: {velero.io/data-upload-snapshot-info: \"true\"}}}", copied + " read-only",
			"ConfigMap/velero/x of the change is for Velero: what that does to the backups is not looked at"},
		"the password of the copies": {"{apiVersion: v1, kind: Secret, metadata: {name: velero-repo-credentials, namespace: velero}}", copied + " read-only",
			"Secret/velero/velero-repo-credentials of the change is for Velero: what that does to the backups is not looked at"},
		"another Secret of Velero": {"{apiVersion: v1, kind: Secret, metadata: {name: cloud-credentials, namespace: velero}}" + account, copied + " read-only", ""},
		"another ConfigMap":        {"{apiVersion: v1, kind: ConfigMap, metadata: {name: x, namespace: velero}}" + account, copied + " read-only", ""},
		// What the tool cannot read of a location, the API server may still take: then it counts as open.
		"a status that cannot be read": {object("BackupStorageLocation", "metadata: {name: default, namespace: velero}, spec: {accessMode: ReadWrite}, status: {phase: 5, startTimestamp: never}"), copied,
			"BackupStorageLocation/velero/default of the change is for Velero"},
		"a spec that cannot be read": {object("BackupStorageLocation", "metadata: {name: default, namespace: velero}, spec: {accessMode: [ReadOnly]}"), copied, "BackupStorageLocation/velero/default of the change is for Velero"},
		"a spec that can be read in part": {object("BackupStorageLocation", "metadata: {name: default, namespace: velero}, spec: {accessMode: ReadOnly, credential: 5}"), copied,
			"BackupStorageLocation/velero/default of the change is for Velero"},
		"more in the spec": {object("BackupStorageLocation", "metadata: {name: default, namespace: velero, labels: {a: 1}}, spec: {accessMode: ReadOnly, config: {a: 1}}"), copied + " read-only",
			"BackupStorageLocation/velero/default of the change is for Velero"},
		"still read-only":          {object("BackupStorageLocation", "metadata: {name: default, namespace: velero}, spec: {accessMode: ReadOnly}"), copied + " read-only", "BackupStorageLocation/velero/default of the change is for Velero: what that does to the backups is not looked at"},
		"another Secret":           {object("BackupStorageLocation", "metadata: {name: default, namespace: velero}, spec: {accessMode: ReadOnly, credential: {name: new}}"), copied + " read-only with new", "BackupStorageLocation/velero/default of the change is for Velero: what that does to the backups is not looked at"},
		"another location":         {object("BackupStorageLocation", "metadata: {name: other, namespace: velero}, spec: {}"), copied + " read-only", "BackupStorageLocation/velero/other of the change is for Velero"},
		"that name elsewhere":      {object("BackupStorageLocation", "metadata: {name: default, namespace: shop}, spec: {}"), copied + " read-only", "BackupStorageLocation/shop/default of the change is for Velero"},
		"a Backup with its name":   {object("Backup", "metadata: {name: default, namespace: velero}, spec: {}"), copied + " read-only", "Backup/velero/default of the change is for Velero"},
		"nothing of Velero":        {account, copied + " read-only", ""},
		"a request to delete":      {object("DeleteBackupRequest", "metadata: {name: x, namespace: velero}, spec: {backupName: nightly}"), copied + " read-only", "DeleteBackupRequest/velero/x of the change is for Velero: what that does to the backups is not looked at"},
		"another copy of the data": {object("PodVolumeBackup", "metadata: {name: x, namespace: velero}"), copied + " read-only", "PodVolumeBackup/velero/x of the change is for Velero"},
		"a whole installation": {object("Schedule", "metadata: {name: a, namespace: velero}") + "\n---\n" + object("Schedule", "metadata: {name: b, namespace: velero}") + "\n---\n" + object("Backup", "metadata: {name: c, namespace: velero}"),
			copied + " read-only", "Schedule/velero/a and 2 more objects of the change are for Velero: what they do to the backups is not looked at"},
	} {
		after, both, err := before.With([]string{"-"}, strings.NewReader(tt.change), "")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, s := range []*Snapshot{after, both} {
			if got := strings.Join(copiesOf(s), "\n"); got != tt.want {
				t.Errorf("%s: copies = %q, want %q", name, got, tt.want)
			}
			if got := strings.Join(s.Volumes.Warnings, "\n"); (got == "") != (tt.warning == "") || !strings.Contains(got, tt.warning) {
				t.Errorf("%s: warnings = %q, want %q", name, got, tt.warning)
			}
		}
	}
}

// Another claim of a change cannot borrow the copies of one that is there.
func TestWith_AChangeCannotSayWhichCopyIsOfAClaim(t *testing.T) {
	before := loadVelero(t, veleroClient(location(), veleroBackup("nightly"), podCopy("nightly")))
	after, _, err := before.With([]string{"-"}, strings.NewReader(`{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: lost, namespace: shop, uid: uid-db}, spec: {volumeName: gone}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: a, namespace: shop}}`), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := copiesOf(after); len(got) != 1 || !strings.HasPrefix(got[0], "shop/db:") {
		t.Errorf("copies = %q", got)
	}
}
