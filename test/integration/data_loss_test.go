//go:build integration

package integration

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

const volumeListers = "agentguard-volume-listers"

const shopVolumes = `
{apiVersion: v1, kind: Namespace, metadata: {name: volumes}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: cleaner, namespace: volumes}}
---
{apiVersion: v1, kind: PersistentVolume, metadata: {name: volumes-db}, spec: {capacity: {storage: 1Gi}, accessModes: [ReadWriteOnce], persistentVolumeReclaimPolicy: Delete, csi: {driver: test.csi, volumeHandle: handle-1}}}
---
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: db, namespace: volumes}, spec: {volumeName: volumes-db, accessModes: [ReadWriteOnce], storageClassName: "", resources: {requests: {storage: 1Gi}}}}
---
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: pending, namespace: volumes}, spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: cleaner, namespace: volumes}, rules: [{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [delete]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: volumes-contents}, rules: [{apiGroups: [snapshot.storage.k8s.io], resources: [volumesnapshotcontents], verbs: [delete]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: volumes-contents}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: volumes-contents}, subjects: [{kind: ServiceAccount, name: cleaner, namespace: volumes}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: cleaner, namespace: volumes}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: cleaner}, subjects: [{kind: ServiceAccount, name: cleaner, namespace: volumes}]}
`

const snapshotType = `
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: volumesnapshotcontents.snapshot.storage.k8s.io, annotations: {api-approved.kubernetes.io: "unapproved, for a test"}}
spec:
  group: snapshot.storage.k8s.io
  scope: Cluster
  names: {plural: volumesnapshotcontents, singular: volumesnapshotcontent, kind: VolumeSnapshotContent}
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
`

const readySnapshot = `
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshotContent
metadata: {name: content-1}
spec: {driver: test.csi, deletionPolicy: Delete, source: {volumeHandle: handle-1}, volumeSnapshotRef: {namespace: volumes, name: nightly, uid: "1"}}
status: {readyToUse: true}
`

// The test goes from a cluster that does not know snapshots to one that has one of the volume.
func TestPaths_LosingDataInARealCluster(t *testing.T) {
	createForThisTest(t, shopVolumes)
	if r := runAs(t, listers, "paths", "--to", "data-loss"); r.code != 1 || !strings.Contains(fmt.Sprint(r.err), "cannot list persistentvolumeclaims") {
		t.Errorf("without the permission: exit code %d, error %v", r.code, r.err)
	}
	if r := runAs(t, listers, "paths", "--to", "cluster-admin"); r.code != 0 {
		t.Errorf("another goal needs no permission for volumes: exit code %d, error %v", r.code, r.err)
	}
	losers := func() []string {
		t.Helper()
		report := decode[audit.PathReport](t, runAs(t, volumeListers, "paths", "volumes/cleaner", "--to", "data-loss", "-o", "json"))
		if slices.Contains(report.Goals, "pvc:volumes/pending") || !slices.Contains(report.Goals, "pvc:volumes/db") {
			t.Errorf("goals = %q, want the claim that has a volume", report.Goals)
		}
		return senders(report.Paths)
	}
	if got := losers(); len(got) != 1 {
		t.Errorf("without snapshots: %q, want the cleaner", got)
	}
	createForThisTest(t, snapshotType)
	served := &unstructured.UnstructuredList{}
	served.SetAPIVersion("snapshot.storage.k8s.io/v1")
	served.SetKind("VolumeSnapshotContentList")
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		err := admin.List(context.Background(), served)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	createForThisTest(t, readySnapshot)
	if got := losers(); len(got) != 0 {
		t.Errorf("with a snapshot of which it can only delete the content: %q, want nobody", got)
	}
}

const ownedVolumes = `
{apiVersion: v1, kind: Namespace, metadata: {name: owned}}
---
{apiVersion: v1, kind: PersistentVolume, metadata: {name: owned-db}, spec: {capacity: {storage: 1Gi}, accessModes: [ReadWriteOnce], persistentVolumeReclaimPolicy: Delete, csi: {driver: test.csi, volumeHandle: handle-owned}}}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: db, namespace: owned, ownerReferences: [{apiVersion: owners.agentguard.test/v1, kind: Store, name: orders, uid: 6f1f1c0a-0000-4000-8000-000000000001}]}
spec: {volumeName: owned-db, accessModes: [ReadWriteOnce], storageClassName: "", resources: {requests: {storage: 1Gi}}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: deleter, namespace: owned}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: patcher, namespace: owned}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: reader, namespace: owned}}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: deleter, namespace: owned}, rules: [{apiGroups: [owners.agentguard.test], resources: [stores], verbs: [delete]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: patcher, namespace: owned}, rules: [{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [patch]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: reader, namespace: owned}, rules: [{apiGroups: [owners.agentguard.test], resources: [stores], verbs: [get, list]}, {apiGroups: [""], resources: [persistentvolumeclaims], verbs: [get, list]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: deleter, namespace: owned}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: deleter}, subjects: [{kind: ServiceAccount, name: deleter, namespace: owned}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: patcher, namespace: owned}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: patcher}, subjects: [{kind: ServiceAccount, name: patcher, namespace: owned}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: reader, namespace: owned}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: reader}, subjects: [{kind: ServiceAccount, name: reader, namespace: owned}]}
`

const ownerType = `
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: stores.owners.agentguard.test}
spec:
  group: owners.agentguard.test
  scope: Namespaced
  names: {plural: stores, singular: store, kind: Store}
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
`

// The claim names a Store as its owner. The test goes from a cluster that does not know that kind to one that does. The role
// of the tool has no rule for it: every user may ask the API server which resource a kind is.
func TestPaths_TheOwnerOfAClaimInARealCluster(t *testing.T) {
	createForThisTest(t, ownedVolumes)
	ask := func(account string) (kinds []string, note, warnings string) {
		t.Helper()
		report := decode[audit.PathReport](t, runAs(t, volumeListers, "paths", "owned/"+account, "--to", "pvc:owned/db", "-o", "json"))
		for i := range report.Paths {
			last := report.Paths[i].Steps[len(report.Paths[i].Steps)-1]
			kinds, note = append(kinds, last.Kind), last.Note
		}
		return kinds, note, strings.Join(report.Warnings, "\n")
	}
	const unknown = "the resource of the kind Store (API group owners.agentguard.test), which owns a PersistentVolumeClaim, is not known"
	if kinds, _, warnings := ask("deleter"); len(kinds) != 0 || !strings.Contains(warnings, unknown) {
		t.Errorf("without the kind: steps = %q, warnings = %q", kinds, warnings)
	}
	if kinds, note, _ := ask("patcher"); !slices.Equal(kinds, []string{"delete-volume"}) || !strings.Contains(note, "can be given an owner that does not exist") {
		t.Errorf("whoever may change the claim, without the kind: steps = %q, note = %q", kinds, note)
	}

	createForThisTest(t, ownerType)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		kinds, note, warnings := ask("deleter")
		if slices.Equal(kinds, []string{"delete-volume"}) {
			if !strings.Contains(note, "the garbage collector deletes the claims that this object owns") || strings.Contains(warnings, unknown) {
				t.Errorf("with the kind: note = %q, warnings = %q", note, warnings)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("with the kind: steps = %q, warnings = %q", kinds, warnings)
		}
	}
	if kinds, _, _ := ask("reader"); len(kinds) != 0 {
		t.Errorf("whoever may only read the owner and the claim: steps = %q, want none", kinds)
	}
}

const leftVolumes = `
{apiVersion: v1, kind: Namespace, metadata: {name: left}}
---
{apiVersion: v1, kind: PersistentVolume, metadata: {name: left-db}, spec: {capacity: {storage: 1Gi}, accessModes: [ReadWriteOnce], persistentVolumeReclaimPolicy: Retain, csi: {driver: test.csi, volumeHandle: handle-left}, claimRef: {namespace: left, name: db, uid: 6f1f1c0a-0000-4000-8000-000000000002}}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: changer, namespace: left}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: deleter, namespace: left}}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: left-changer}, rules: [{apiGroups: [""], resources: [persistentvolumes], verbs: [patch]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: left-deleter}, rules: [{apiGroups: [""], resources: [persistentvolumes], verbs: [delete]}, {apiGroups: [""], resources: [persistentvolumeclaims, namespaces], verbs: [delete]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: left-changer}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: left-changer}, subjects: [{kind: ServiceAccount, name: changer, namespace: left}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: left-deleter}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: left-deleter}, subjects: [{kind: ServiceAccount, name: deleter, namespace: left}]}
`

// A volume that is retained stays when its claim is deleted, and the cluster says that it is released.
func TestPaths_AVolumeWhoseClaimIsGoneInARealCluster(t *testing.T) {
	createForThisTest(t, leftVolumes)
	const goal = "pv:left-db"
	if r := runAs(t, volumeListers, "paths", "--to", goal); r.code != 1 || !strings.Contains(fmt.Sprint(r.err), "no released PersistentVolume left-db") {
		t.Errorf("before the volume is released: exit code %d, error %v", r.code, r.err)
	}

	volume := &corev1.PersistentVolume{}
	if err := admin.Get(context.Background(), client.ObjectKey{Name: "left-db"}, volume); err != nil {
		t.Fatal(err)
	}
	volume.Status.Phase = corev1.VolumeReleased // no controller runs here that says so
	if err := admin.Status().Update(context.Background(), volume); err != nil {
		t.Fatal(err)
	}

	ask := func(account string) (kinds []string, note string) {
		t.Helper()
		report := decode[audit.PathReport](t, runAs(t, volumeListers, "paths", "left/"+account, "--to", goal, "-o", "json"))
		for i := range report.Paths {
			last := report.Paths[i].Steps[len(report.Paths[i].Steps)-1]
			kinds, note = append(kinds, last.Kind), last.Note
		}
		return kinds, note
	}
	if kinds, note := ask("changer"); !slices.Equal(kinds, []string{"change-volume"}) || !strings.Contains(note, "its claim is gone") {
		t.Errorf("whoever may change volumes: steps = %q, note = %q", kinds, note)
	}
	if kinds, _ := ask("deleter"); len(kinds) != 0 {
		t.Errorf("whoever may only delete volumes, claims and namespaces: steps = %q, want none", kinds)
	}
	all := decode[audit.PathReport](t, runAs(t, volumeListers, "paths", "--to", "data-loss", "-o", "json"))
	if !slices.Contains(all.Goals, goal) {
		t.Errorf("--to data-loss: goals = %q, want the volume among them", all.Goals)
	}

	// A change that makes the cluster delete the disk takes no way to it away, and the tool says what the change does.
	const deleting = "{apiVersion: v1, kind: PersistentVolume, metadata: {name: left-db}, spec: {persistentVolumeReclaimPolicy: Delete}}"
	for _, to := range []string{goal, "data-loss"} {
		r := runAs(t, volumeListers, "paths", "--to", to, "--with", writeManifest(t, deleting), "-o", "json")
		c := decode[audit.PathChanges](t, r)
		if r.code != 0 || len(c.Added)+len(c.Removed) != 0 || !strings.Contains(strings.Join(c.Warnings, "\n"), "gives the released PersistentVolume left-db the reclaim policy Delete") {
			t.Errorf("--to %s with a change that deletes it: exit code %d, error %v, added %q, removed %q, warnings %q", to, r.code, r.err, senders(c.Added), senders(c.Removed), c.Warnings)
		}
	}
}
