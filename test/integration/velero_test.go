//go:build integration

package integration

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

const withoutVelero = "agentguard-without-velero"

const copiedVolumes = `
{apiVersion: v1, kind: Namespace, metadata: {name: copies}}
---
{apiVersion: v1, kind: Namespace, metadata: {name: copies-velero}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: cleaner, namespace: copies}}
---
{apiVersion: v1, kind: PersistentVolume, metadata: {name: copies-db}, spec: {capacity: {storage: 1Gi}, accessModes: [ReadWriteOnce], persistentVolumeReclaimPolicy: Delete, csi: {driver: test.csi, volumeHandle: handle-2}}}
---
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: db, namespace: copies}, spec: {volumeName: copies-db, accessModes: [ReadWriteOnce], storageClassName: "", resources: {requests: {storage: 1Gi}}}}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: cleaner, namespace: copies}, rules: [{apiGroups: [""], resources: [persistentvolumeclaims], verbs: [delete]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: cleaner, namespace: copies}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: cleaner}, subjects: [{kind: ServiceAccount, name: cleaner, namespace: copies}]}
`

// veleroType is a type as Velero defines it: its status is a part of the object.
const veleroType = `
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: %[1]s.velero.io}
spec:
  group: velero.io
  scope: Namespaced
  names: {plural: %[1]s, singular: %[2]s, kind: %[3]s}
  versions: [{name: %[4]s, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
`

const veleroBackup = `
{apiVersion: velero.io/v1, kind: BackupStorageLocation, metadata: {name: default, namespace: copies-velero}, spec: {provider: aws}, status: {phase: Available}}
---
{apiVersion: velero.io/v1, kind: Backup, metadata: {name: nightly, namespace: copies-velero}, spec: {storageLocation: default}, status: {phase: Completed, startTimestamp: "2026-12-20T01:00:00Z"}}
`

const veleroCopy = `
apiVersion: velero.io/v1
kind: PodVolumeBackup
metadata: {name: nightly-1, namespace: copies-velero, labels: {velero.io/backup-name: nightly, velero.io/backup-uid: "%s", velero.io/pvc-uid: "%s"}}
spec: {volume: data}
status: {phase: Completed, snapshotID: abc}
`

const requestRole = `
{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: requests, namespace: copies-velero}, rules: [{apiGroups: [velero.io], resources: [deletebackuprequests], verbs: [create]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: requests, namespace: copies-velero}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: requests}, subjects: [{kind: ServiceAccount, name: cleaner, namespace: copies}]}
`

// The test goes from a cluster without Velero to one whose backup has a copy of the volume.
func TestPaths_AVeleroBackupInARealCluster(t *testing.T) {
	createForThisTest(t, copiedVolumes)
	there := []string{"--velero-namespace", "copies-velero"}
	ask := func(group string, flags ...string) (losers []string, notes, warnings string) {
		t.Helper()
		report := decode[audit.PathReport](t, runAs(t, group, append([]string{"paths", "copies/cleaner", "--to", "pvc:copies/db", "-o", "json"}, flags...)...))
		for i := range report.Paths {
			for _, step := range report.Paths[i].Steps {
				notes += step.Note
			}
		}
		return senders(report.Paths), notes, strings.Join(report.Warnings, "\n")
	}
	if losers, _, warnings := ask(volumeListers); len(losers) != 1 || strings.Contains(warnings, "velero.io") {
		t.Errorf("without Velero: %q, warnings %q, want the cleaner and nothing about what is not there", losers, warnings)
	}

	if _, _, warnings := ask(withoutVelero); strings.Contains(warnings, "velero.io") {
		t.Errorf("without Velero and without the permission for it: warnings %q, want nothing about what is not there", warnings)
	}

	types := make([]string, 0, 4)
	for _, names := range [][4]string{
		{"backups", "backup", "Backup", "v1"}, {"backupstoragelocations", "backupstoragelocation", "BackupStorageLocation", "v1"},
		{"podvolumebackups", "podvolumebackup", "PodVolumeBackup", "v1"}, {"datauploads", "dataupload", "DataUpload", "v2alpha1"},
	} {
		types = append(types, fmt.Sprintf(veleroType, names[0], names[1], names[2], names[3]))
	}
	createForThisTest(t, strings.Join(types, "\n---\n"))
	for _, kind := range [][2]string{{"v1", "Backup"}, {"v1", "BackupStorageLocation"}, {"v1", "PodVolumeBackup"}, {"v2alpha1", "DataUpload"}} {
		served := &unstructured.UnstructuredList{}
		served.SetAPIVersion("velero.io/" + kind[0])
		served.SetKind(kind[1] + "List")
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			err := admin.List(context.Background(), served)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal(err)
			}
		}
	}
	createForThisTest(t, veleroBackup)
	if losers, _, _ := ask(volumeListers); len(losers) != 1 {
		t.Errorf("with a backup that has no copy of the volume: %q, want the cleaner", losers)
	}

	uidOf := func(apiVersion, kind, namespace, name string) string {
		t.Helper()
		object := &unstructured.Unstructured{}
		object.SetAPIVersion(apiVersion)
		object.SetKind(kind)
		if err := admin.Get(context.Background(), client.ObjectKey{Namespace: namespace, Name: name}, object); err != nil {
			t.Fatal(err)
		}
		return string(object.GetUID())
	}
	createForThisTest(t, fmt.Sprintf(veleroCopy, uidOf("velero.io/v1", "Backup", "copies-velero", "nightly"), uidOf("v1", "PersistentVolumeClaim", "copies", "db")))
	if losers, _, warnings := ask(volumeListers); len(losers) != 1 || !strings.Contains(warnings, "Velero backups in namespace copies-velero do not count") {
		t.Errorf("with a copy in a backup of another namespace than that of Velero: %q, warnings %q, want the cleaner", losers, warnings)
	}
	if losers, _, warnings := ask(volumeListers, there...); len(losers) != 0 || !strings.Contains(warnings, "in its storage") {
		t.Errorf("with a copy in a backup that it cannot destroy: %q, warnings %q, want nobody", losers, warnings)
	}
	if losers, _, warnings := ask(withoutVelero, there...); len(losers) != 1 || !strings.Contains(warnings, "cannot list backups.velero.io, backupstoragelocations.velero.io, datauploads.velero.io, podvolumebackups.velero.io") {
		t.Errorf("without the permission for Velero: %q, warnings %q, want the cleaner and a warning", losers, warnings)
	}

	createForThisTest(t, requestRole)
	if losers, notes, _ := ask(volumeListers, there...); len(losers) != 1 || !strings.Contains(notes, "it can destroy the Velero backup copies-velero/nightly of 2026-12-20 too: create on deletebackuprequests") {
		t.Errorf("with the right to ask Velero to delete the backup: %q, notes %q, want the cleaner", losers, notes)
	}
}

const hookVelero = `
{apiVersion: v1, kind: Namespace, metadata: {name: hooks-velero}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: server, namespace: hooks-velero}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: backup-agent, namespace: hooks-velero}}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: hooks-velero}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}, subjects: [{kind: ServiceAccount, name: server, namespace: hooks-velero}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: backups, namespace: hooks-velero}, rules: [{apiGroups: [velero.io], resources: [backups], verbs: [create]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: backups, namespace: hooks-velero}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: backups}, subjects: [{kind: ServiceAccount, name: backup-agent, namespace: hooks-velero}]}
`

const hookServer = `
{apiVersion: apps/v1, kind: Deployment, metadata: {name: server, namespace: hooks-velero}, spec: {selector: {matchLabels: {a: b}}, template: {metadata: {labels: {a: b}}, spec: {serviceAccountName: server, containers: [{name: velero, image: velero/velero:v1.19.0, command: [/velero], args: [server]}]}}}}
`

func TestPaths_AVeleroHookInARealCluster(t *testing.T) {
	createForThisTest(t, hookVelero)
	const warning = "the input has no running Velero server there"
	ask := func() *audit.PathReport {
		t.Helper()
		report := decode[audit.PathReport](t, runAs(t, volumeListers, "paths", "hooks-velero/backup-agent", "--to", "cluster-admin", "-o", "json"))
		return &report
	}
	if report := ask(); len(report.Paths) != 0 || !strings.Contains(strings.Join(report.Warnings, "\n"), warning) {
		t.Errorf("without a server: paths = %+v, warnings = %q", report.Paths, report.Warnings)
	}
	createForThisTest(t, hookServer)
	report := ask()
	if len(report.Paths) != 1 || len(report.Paths[0].Steps) != 2 || report.Paths[0].Steps[0].Kind != "velero-hook" || report.Paths[0].Steps[0].To != "ServiceAccount/hooks-velero/server" {
		t.Errorf("with a server: paths = %+v", report.Paths)
	}
	if strings.Contains(strings.Join(report.Warnings, "\n"), warning) {
		t.Errorf("with a server: warnings = %q", report.Warnings)
	}
}
