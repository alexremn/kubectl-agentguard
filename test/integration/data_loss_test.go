//go:build integration

package integration

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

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
