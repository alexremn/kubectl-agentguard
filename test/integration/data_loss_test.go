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
