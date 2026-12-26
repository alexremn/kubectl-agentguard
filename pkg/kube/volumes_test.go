package kube

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// claimTexts shows the claims: "shop/db Delete", with the snapshots that count as a backup of each.
func claimTexts(snap *Snapshot) []string {
	out := make([]string, 0, len(snap.Volumes.Claims))
	for _, c := range snap.Volumes.Claims {
		text := fmt.Sprintf("%s/%s %s", c.Namespace, c.Name, c.Reclaim)
		for _, b := range c.Backups {
			text += fmt.Sprintf(" [%s/%s in %s kept=%t]", b.Namespace, b.Name, b.Content, b.IsKept)
		}
		out = append(out, strings.TrimSpace(text))
	}
	return out
}

const volumeManifests = `
{apiVersion: v1, kind: ServiceAccount, metadata: {name: a, namespace: shop}}
---
{apiVersion: storage.k8s.io/v1, kind: StorageClass, metadata: {name: keep}, provisioner: x, reclaimPolicy: Retain}
---
{apiVersion: storage.k8s.io/v1, kind: StorageClass, metadata: {name: plain, annotations: {storageclass.kubernetes.io/is-default-class: "true"}}, provisioner: x}
---
{apiVersion: v1, kind: PersistentVolume, metadata: {name: disk}, spec: {}}
---
{apiVersion: v1, kind: PersistentVolume, metadata: {name: bound}, spec: {persistentVolumeReclaimPolicy: Delete, claimRef: {namespace: shop, name: by-ref}}}
---
`

func TestLoadFiles_KnowsWhatBecomesOfAVolume(t *testing.T) {
	claim := func(name, spec string) string {
		return "\n---\n{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: " + name + ", namespace: shop}, spec: {" + spec + "}}"
	}
	snap := mustLoadStdin(t, volumeManifests+claim("of-keep", "storageClassName: keep")+claim("of-plain", "storageClassName: plain")+
		claim("of-default", "")+claim("of-unknown", "storageClassName: other")+claim("static", `storageClassName: "", volumeName: disk`)+claim("by-ref", `storageClassName: ""`))
	want := []string{"shop/by-ref Delete", "shop/of-default Delete", "shop/of-keep Retain", "shop/of-plain Delete", "shop/of-unknown", "shop/static Retain"}
	if got := claimTexts(snap); !slices.Equal(got, want) {
		t.Errorf("claims = %q, want %q", got, want)
	}
}

func TestLoadFiles_MakesTheClaimsOfAStatefulSet(t *testing.T) {
	statefulSet := func(replicas string) string {
		return volumeManifests + "{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: db, namespace: shop}, spec: {" + replicas +
			"volumeClaimTemplates: [{metadata: {name: data}, spec: {storageClassName: keep}}], template: {spec: {containers: [{name: c}]}}}}"
	}
	for _, tt := range []struct {
		replicas string
		want     []string
	}{
		{"", []string{"shop/data-db-0 Retain"}},
		{"replicas: 2, ordinals: {start: 3}, ", []string{"shop/data-db-3 Retain", "shop/data-db-4 Retain"}},
		{"replicas: 0, ", []string{}},
	} {
		if got := claimTexts(mustLoadStdin(t, statefulSet(tt.replicas))); !slices.Equal(got, tt.want) {
			t.Errorf("%s: claims = %q, want %q", tt.replicas, got, tt.want)
		}
	}
	many := mustLoadStdin(t, statefulSet("replicas: 2000000000, ")).Volumes
	if len(many.Claims) != maxReplicaClaims || len(many.Warnings) != 1 {
		t.Errorf("of many replicas: %d claims, warnings = %q", len(many.Claims), many.Warnings)
	}
}

func TestLoadFiles_ABrokenVolumeStopsNoAudit(t *testing.T) {
	snap := mustLoadStdin(t, volumeManifests+"{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: x}, spec: [1]}")
	if len(snap.Warnings) > 0 || len(snap.Volumes.Claims) > 0 || len(snap.Volumes.Warnings) != 1 || !strings.Contains(snap.Volumes.Warnings[0], "PersistentVolumeClaim") {
		t.Errorf("warnings = %q, volumes = %+v", snap.Warnings, snap.Volumes)
	}
}

func TestLoadFiles_KnowsWhichClaimsAPodWritesTo(t *testing.T) {
	const pod = `{apiVersion: v1, kind: Pod, metadata: {name: p, namespace: shop}, spec: {
  volumes: [{name: rw, persistentVolumeClaim: {claimName: written}}, {name: ro, persistentVolumeClaim: {claimName: read}},
    {name: locked, persistentVolumeClaim: {claimName: locked, readOnly: true}}, {name: raw, persistentVolumeClaim: {claimName: block}}, {name: idle, persistentVolumeClaim: {claimName: early}}],
  initContainers: [{name: i, volumeMounts: [{name: idle, mountPath: /i}]}],
  containers: [{name: c, volumeMounts: [{name: rw, mountPath: /a}, {name: ro, mountPath: /b, readOnly: true}, {name: locked, mountPath: /c}], volumeDevices: [{name: raw, devicePath: /dev/x}]}]}}`
	w := mustLoad(t, pod).Workloads[0]
	want := map[string]Mount{"written": {IsWritten: true}, "read": {}, "locked": {IsReadOnly: true}, "block": {IsWritten: true}, "early": {IsWrittenByInit: true}}
	for name, mount := range want {
		if got, ok := w.MountOf(name); !ok || got != mount {
			t.Errorf("%s: mount = %+v, %t, want %+v", name, got, ok, mount)
		}
	}
	if _, ok := w.MountOf("other"); ok {
		t.Error("mounts a claim that it does not name")
	}
}

func TestLoadFiles_KnowsTheClaimsOfAStatefulSetByTheirNames(t *testing.T) {
	w := mustLoad(t, `{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: db, namespace: shop}, spec: {persistentVolumeClaimRetentionPolicy: {whenScaled: Delete},
  volumeClaimTemplates: [{metadata: {name: data}}], template: {spec: {containers: [{name: c, volumeMounts: [{name: data, mountPath: /d}]}]}}}}`).Workloads[0]
	for name, want := range map[string]bool{"data-db-0": true, "data-db-12": true, "data-db-x": false, "data-db-": false, "data-db2-0": false, "logs-db-0": false} {
		if mount, ok := w.MountOf(name); ok != want || ok && !mount.IsWritten || w.IsOwnerOf(name) != want {
			t.Errorf("%s: mount = %+v, %t, owner = %t, want %t", name, mount, ok, w.IsOwnerOf(name), want)
		}
	}
	if w.DeletesClaims || !w.DeletesClaimsWhenScaled {
		t.Errorf("deletes claims: %t, when scaled: %t", w.DeletesClaims, w.DeletesClaimsWhenScaled)
	}
}

func contentFor(name, handle string, edit func(spec, status, metadata map[string]any)) *unstructured.Unstructured {
	metadata := map[string]any{"name": name}
	spec := map[string]any{
		"driver": "csi", "deletionPolicy": "Delete", "source": map[string]any{"volumeHandle": handle},
		"volumeSnapshotRef": map[string]any{"namespace": "shop", "name": "of-" + name},
	}
	status := map[string]any{"readyToUse": true}
	if edit != nil {
		edit(spec, status, metadata)
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1", "kind": "VolumeSnapshotContent", "metadata": metadata, "spec": spec, "status": status,
	}}
}

func snapshotClient(contents ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{snapshotContents: "VolumeSnapshotContentList"}, contents...)
}

func volumeCluster() *fake.Clientset {
	claim := func(name, volume string) *corev1.PersistentVolumeClaim {
		return &corev1.PersistentVolumeClaim{ObjectMeta: objectMeta("shop", name), Spec: corev1.PersistentVolumeClaimSpec{VolumeName: volume}}
	}
	volume := func(name string, policy corev1.PersistentVolumeReclaimPolicy) *corev1.PersistentVolume {
		return &corev1.PersistentVolume{ObjectMeta: objectMeta("", name), Spec: corev1.PersistentVolumeSpec{
			PersistentVolumeReclaimPolicy: policy,
			PersistentVolumeSource:        corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{Driver: "csi", VolumeHandle: "h-" + name}},
		}}
	}
	return fake.NewClientset(claim("db", "one"), claim("logs", "two"), claim("pending", ""), claim("lost", "gone"),
		volume("one", corev1.PersistentVolumeReclaimDelete), volume("two", corev1.PersistentVolumeReclaimRetain))
}

func TestLoadLive_CountsOnlyASnapshotThatBringsTheDataBack(t *testing.T) {
	snapshots := snapshotClient(
		contentFor("good", "h-one", nil),
		contentFor("kept", "h-one", func(spec, _, _ map[string]any) { spec["deletionPolicy"] = "Retain" }),
		contentFor("unready", "h-one", func(_, status, _ map[string]any) { status["readyToUse"] = false }),
		contentFor("going", "h-one", func(_, _, metadata map[string]any) { metadata["deletionTimestamp"] = "2026-01-01T00:00:00Z" }),
		contentFor("other-driver", "h-one", func(spec, _, _ map[string]any) { spec["driver"] = "else" }),
		contentFor("of-an-old-volume", "h-old", nil),
		contentFor("imported", "", nil),
	)
	client := volumeCluster()
	snap, err := LoadLive(context.Background(), client, LiveOptions{Volumes: snapshots})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"shop/db Delete [shop/of-good in good kept=false] [shop/of-kept in kept kept=true]", "shop/logs Retain", "shop/lost"}
	if got := claimTexts(snap); !slices.Equal(got, want) {
		t.Errorf("claims = %q, want %q", got, want)
	}
	for _, action := range slices.Concat(client.Actions(), snapshots.Actions()) {
		if action.GetVerb() != "list" {
			t.Errorf("sent %s %s", action.GetVerb(), action.GetResource())
		}
	}
}

func TestLoadLive_ReadsVolumesOnlyWhenAsked(t *testing.T) {
	client := volumeCluster()
	snap, err := LoadLive(context.Background(), client, LiveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Volumes != nil || slices.ContainsFunc(client.Actions(), func(a k8stesting.Action) bool {
		return strings.HasPrefix(a.GetResource().Resource, "persistentvolume")
	}) {
		t.Errorf("volumes = %+v", snap.Volumes)
	}
}

func TestLoadLive_SaysWhatItCannotKnowAboutVolumes(t *testing.T) {
	for _, resource := range []string{"persistentvolumeclaims", "persistentvolumes"} {
		client := volumeCluster()
		fail(client, resource, status(metav1.StatusReasonForbidden))
		_, err := LoadLive(context.Background(), client, LiveOptions{Volumes: snapshotClient()})
		wantError(t, err, "cannot list "+resource)
	}
	for reason, warnings := range map[metav1.StatusReason]int{metav1.StatusReasonForbidden: 1, metav1.StatusReasonNotFound: 0} {
		snapshots := snapshotClient(contentFor("good", "h-one", nil))
		snapshots.PrependReactor("list", "volumesnapshotcontents", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, status(reason) })
		snap, err := LoadLive(context.Background(), volumeCluster(), LiveOptions{Volumes: snapshots})
		if err != nil {
			t.Fatal(err)
		}
		if got := snap.Volumes; len(got.Warnings) != warnings || len(got.Claims) != 3 || len(got.Claims[0].Backups) > 0 {
			t.Errorf("%s: volumes = %+v, want %d warnings", reason, got, warnings)
		}
	}
}

func TestWith_AChangeOfAVolumeKeepsTheClaims(t *testing.T) {
	before, err := LoadLive(context.Background(), volumeCluster(), LiveOptions{Volumes: snapshotClient(contentFor("good", "h-two", nil))})
	if err != nil {
		t.Fatal(err)
	}
	const change = `{apiVersion: v1, kind: PersistentVolume, metadata: {name: one}, spec: {persistentVolumeReclaimPolicy: Retain}}
---
{apiVersion: v1, kind: PersistentVolume, metadata: {name: two}, spec: {persistentVolumeReclaimPolicy: Delete}}
---
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: db, namespace: shop}, spec: {}}
---
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: new, namespace: shop}, spec: {}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: a, namespace: shop}}`
	after, both, err := before.With([]string{"-"}, strings.NewReader(change), "")
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		snap *Snapshot
		want []string
	}{
		"before": {before, []string{"shop/db Delete", "shop/logs Retain [shop/of-good in good kept=false]", "shop/lost"}},
		"after":  {after, []string{"shop/db Retain", "shop/logs Delete [shop/of-good in good kept=false]", "shop/lost"}},
		"both":   {both, []string{"shop/db Delete", "shop/logs Delete [shop/of-good in good kept=false]", "shop/lost"}},
	} {
		if got := claimTexts(tt.snap); !slices.Equal(got, tt.want) {
			t.Errorf("%s: claims = %q, want %q", name, got, tt.want)
		}
	}
	unchanged, _, err := before.With([]string{"-"}, strings.NewReader("{apiVersion: v1, kind: PersistentVolume, metadata: {name: one}, spec: {}}\n---\n{apiVersion: v1, kind: ServiceAccount, metadata: {name: a}}"), "shop")
	if err != nil {
		t.Fatal(err)
	}
	if got := claimTexts(unchanged)[0]; got != "shop/db Delete" {
		t.Errorf("a change that says nothing about the policy: %q", got)
	}
}

// While a rollout is under way, a pod of the old template still has the old claim.
func TestCollapse_KeepsTheClaimsOfRunningPods(t *testing.T) {
	pod := func(name, kind, owner, claim string) string {
		return "\n---\n{apiVersion: v1, kind: Pod, metadata: {name: " + name + ", ownerReferences: [{apiVersion: apps/v1, kind: " + kind + ", name: " + owner + ", controller: true}]}, spec: {volumes: [{name: v, persistentVolumeClaim: {claimName: " + claim +
			"}}], containers: [{name: c, volumeMounts: [{name: v, mountPath: /d}]}]}}"
	}
	web := mustLoad(t, "{apiVersion: apps/v1, kind: Deployment, metadata: {name: web}, spec: {template: {spec: {volumes: [{name: v, persistentVolumeClaim: {claimName: new, readOnly: true}}]}}}}"+
		"\n---\n{apiVersion: apps/v1, kind: ReplicaSet, metadata: {name: web-1, ownerReferences: [{apiVersion: apps/v1, kind: Deployment, name: web, controller: true}]}}"+pod("web-1-x", "ReplicaSet", "web-1", "old")).Workloads
	if len(web) != 1 || web[0].Claims["old"] != (Mount{IsWritten: true}) || web[0].Claims["new"] != (Mount{IsReadOnly: true}) {
		t.Errorf("workloads = %+v, want one with both claims", web)
	}
	db := mustLoad(t, "{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: db}, spec: {volumeClaimTemplates: [{metadata: {name: data}}], template: {spec: {containers: [{name: c, volumeMounts: [{name: data, mountPath: /d}]}]}}}}"+
		pod("db-0", "StatefulSet", "db", "data-db-0")).Workloads
	if len(db) != 1 || len(db[0].Claims) > 0 {
		t.Errorf("workloads = %+v: the claim of one pod is not one of every pod", db)
	}
}

func TestLoadFiles_AClaimThatIsDefinedMoreThanOnce(t *testing.T) {
	const set = "\n---\n{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: db, namespace: shop}, spec: {volumeClaimTemplates: [{metadata: {name: data}, spec: {storageClassName: plain}}]}}"
	const own = "\n---\n{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: data-db-0, namespace: shop}, spec: {volumeName: disk}}"
	for _, manifest := range []string{set + own, own + set} { // the controller takes the claim that is there
		claims := mustLoadStdin(t, volumeManifests+manifest).Volumes.Claims
		if len(claims) != 1 || claims[0].Reclaim != "Retain" || !slices.Equal(claims[0].Volumes, []string{"disk"}) {
			t.Errorf("claims = %+v, want the one with the volume", claims)
		}
	}
	other := strings.ReplaceAll(own, "disk", "bound")
	claims := mustLoadStdin(t, volumeManifests+own+other).Volumes.Claims
	if len(claims) != 1 || claims[0].Reclaim != "Delete" || !slices.Equal(claims[0].Volumes, []string{"disk", "bound"}) {
		t.Errorf("claims = %+v, want one with both volumes", claims)
	}
	twice := "\n---\n{apiVersion: storage.k8s.io/v1, kind: StorageClass, metadata: {name: keep}, provisioner: x, reclaimPolicy: Delete}\n---\n{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: x, namespace: shop}, spec: {storageClassName: keep}}"
	if got := claimTexts(mustLoadStdin(t, volumeManifests+twice)); !slices.Equal(got, []string{"shop/x Delete"}) {
		t.Errorf("of a class that is defined twice: %q", got)
	}
}

func TestLoadFiles_BoundsTheClaimsOfAllStatefulSets(t *testing.T) {
	templates := strings.TrimSuffix(strings.Repeat("{metadata: {name: d}}, ", 300), ", ")
	volumes := mustLoad(t, "{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: db}, spec: {replicas: 100, volumeClaimTemplates: ["+templates+"]}}").Volumes
	if len(volumes.Warnings) != 1 || !strings.Contains(volumes.Warnings[0], "10000 claims") {
		t.Errorf("%d claims, warnings = %q", len(volumes.Claims), volumes.Warnings)
	}
}

func TestLoadFiles_ASnapshotInAFileIsNoBackup(t *testing.T) {
	const manifest = `{apiVersion: v1, kind: PersistentVolume, metadata: {name: csi}, spec: {persistentVolumeReclaimPolicy: Delete, csi: {driver: csi, volumeHandle: h}}}
---
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: x, namespace: shop}, spec: {volumeName: csi}}
---
{apiVersion: snapshot.storage.k8s.io/v1, kind: VolumeSnapshotContent, metadata: {name: c}, spec: {driver: csi, deletionPolicy: Retain, source: {volumeHandle: h}}, status: {readyToUse: true}}`
	if got := claimTexts(mustLoadStdin(t, volumeManifests+manifest)); !slices.Equal(got, []string{"shop/x Delete"}) {
		t.Errorf("claims = %q", got)
	}
}

func TestWith_AChangeOfASnapshotContent(t *testing.T) {
	kept := contentFor("good", "h-one", func(spec, _, _ map[string]any) { spec["deletionPolicy"] = "Retain" })
	before, err := LoadLive(context.Background(), volumeCluster(), LiveOptions{Volumes: snapshotClient(kept)})
	if err != nil {
		t.Fatal(err)
	}
	for policy, want := range map[string]bool{"deletionPolicy: Delete": false, "deletionPolicy: Retain": true, "": true} {
		change := "{apiVersion: snapshot.storage.k8s.io/v1, kind: VolumeSnapshotContent, metadata: {name: good}, spec: {" + policy + "}}"
		after, both, err := before.With([]string{"-"}, strings.NewReader(change), "")
		if err != nil {
			t.Fatal(err)
		}
		for name, snap := range map[string]*Snapshot{"after": after, "both": both} {
			if got := snap.Volumes.Claims[0].Backups[0].IsKept; got != want {
				t.Errorf("%q, %s: kept = %t, want %t", policy, name, got, want)
			}
		}
		if !before.Volumes.Claims[0].Backups[0].IsKept {
			t.Fatal("the snapshot before the change was changed")
		}
	}
}

func TestWith_AChangeOfAVolumeAlone(t *testing.T) {
	before, err := LoadLive(context.Background(), volumeCluster(), LiveOptions{Volumes: snapshotClient()})
	if err != nil {
		t.Fatal(err)
	}
	after, _, err := before.With([]string{"-"}, strings.NewReader("{apiVersion: v1, kind: PersistentVolume, metadata: {name: two}, spec: {persistentVolumeReclaimPolicy: Delete}}"), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := claimTexts(after)[1]; got != "shop/logs Delete" {
		t.Errorf("claim = %q", got)
	}
}

func TestCollapse_LeavesOutTheClaimsOfFinishedPods(t *testing.T) {
	cron := ObjectRef{Kind: "CronJob", Namespace: "shop", Name: "report"}
	got, _ := collapse([]ownedWorkload{
		{Workload: Workload{Ref: cron}},
		{Workload: Workload{Ref: ObjectRef{Kind: "Pod", Namespace: "shop", Name: "report-1"}, Finished: true, Claims: map[string]Mount{"old": {IsWritten: true}}}, owner: cron},
		{Workload: Workload{Ref: ObjectRef{Kind: "Pod", Namespace: "shop", Name: "report-2"}, Claims: map[string]Mount{"new": {IsWritten: true}}}, owner: cron},
	})
	if len(got) != 1 || len(got[0].Claims) != 1 || !got[0].Claims["new"].IsWritten {
		t.Errorf("workloads = %+v, want one with the claim of the running pod", got)
	}
}

func TestWith_KeepsTheWorseStateOfBothSides(t *testing.T) {
	before, err := LoadLive(context.Background(), volumeCluster(), LiveOptions{Volumes: snapshotClient(contentFor("good", "h-one", nil))})
	if err != nil {
		t.Fatal(err)
	}
	after, both, err := before.With([]string{"-"}, strings.NewReader("{apiVersion: snapshot.storage.k8s.io/v1, kind: VolumeSnapshotContent, metadata: {name: good}, spec: {deletionPolicy: Retain}}"), "")
	if err != nil {
		t.Fatal(err)
	}
	if !after.Volumes.Claims[0].Backups[0].IsKept || both.Volumes.Claims[0].Backups[0].IsKept {
		t.Errorf("kept after = %t, on both sides = %t, want true and false", after.Volumes.Claims[0].Backups[0].IsKept, both.Volumes.Claims[0].Backups[0].IsKept)
	}

	twice := mustLoadStdin(t, volumeManifests+"\n---\n{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: x, namespace: shop}, spec: {volumeName: disk}}\n---\n{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: x, namespace: shop}, spec: {volumeName: bound}}")
	after, _, err = twice.With([]string{"-"}, strings.NewReader("{apiVersion: v1, kind: PersistentVolume, metadata: {name: disk}, spec: {persistentVolumeReclaimPolicy: Retain}}"), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := claimTexts(after); !slices.Equal(got, []string{"shop/x Delete"}) {
		t.Errorf("claims = %q: the other volume is still deleted with it", got)
	}
}

// The API server accepts no longer names, and a file with one long name must not become gigabytes of them.
func TestLoadFiles_LeavesOutClaimsWithoutAProperName(t *testing.T) {
	const template = "volumeClaimTemplates: [{metadata: {name: data}}, {metadata: {name: more}}]"
	volumes := mustLoad(t, "{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: "+strings.Repeat("x", 300)+"}, spec: {replicas: 100, "+template+"}}"+
		"\n---\n{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {}}").Volumes
	if len(volumes.Claims) != 0 || len(volumes.Warnings) != 2 {
		t.Fatalf("claims = %+v, warnings = %q, want none and two", volumes.Claims, volumes.Warnings)
	}
	for _, want := range []string{"longer than", "without a name"} {
		if !slices.ContainsFunc(volumes.Warnings, func(w string) bool { return strings.Contains(w, want) && len(w) < 300 }) {
			t.Errorf("no short warning with %q in %q", want, volumes.Warnings)
		}
	}
}

// A sidecar that only the running pod has can write to what the template only reads.
func TestCollapse_KeepsWhatThePodOfAStatefulSetCanWrite(t *testing.T) {
	db := mustLoad(t, `{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: db}, spec: {volumeClaimTemplates: [{metadata: {name: data}}], template: {spec: {containers: [{name: c, volumeMounts: [{name: data, mountPath: /d, readOnly: true}]}]}}}}
---
{apiVersion: v1, kind: Pod, metadata: {name: db-0, ownerReferences: [{apiVersion: apps/v1, kind: StatefulSet, name: db, controller: true}]}, spec: {volumes: [{name: data, persistentVolumeClaim: {claimName: data-db-0}}], containers: [{name: sidecar, volumeMounts: [{name: data, mountPath: /d}]}]}}`).Workloads
	if len(db) != 1 {
		t.Fatalf("workloads = %+v", db)
	}
	for claim, want := range map[string]bool{"data-db-0": true, "data-db-1": false} {
		if mount, ok := db[0].MountOf(claim); !ok || mount.IsWritten != want {
			t.Errorf("%s: mount = %+v, %t, want written = %t", claim, mount, ok, want)
		}
	}
}

func TestLoadFiles_KnowsWhatOnlyAnInitContainerWrites(t *testing.T) {
	const pod = `{apiVersion: v1, kind: Pod, metadata: {name: p}, spec: {volumes: [{name: a, persistentVolumeClaim: {claimName: a}}, {name: b, persistentVolumeClaim: {claimName: b, readOnly: true}}, {name: c, persistentVolumeClaim: {claimName: c}}],
  initContainers: [{name: i, volumeMounts: [{name: a, mountPath: /a}, {name: b, mountPath: /b}, {name: c, mountPath: /c, readOnly: true}]}], containers: [{name: c}]}}`
	got := mustLoad(t, pod).Workloads[0].Claims
	if got["a"] != (Mount{IsWrittenByInit: true}) || got["b"] != (Mount{IsReadOnly: true}) || got["c"] != (Mount{}) {
		t.Errorf("claims = %+v", got)
	}
}

// Whoever applies a second object for the same disk can have it deleted, whatever the first one says.
func TestWith_AnotherObjectForTheSameDisk(t *testing.T) {
	const base = volumeManifests + `{apiVersion: v1, kind: PersistentVolume, metadata: {name: csi}, spec: {persistentVolumeReclaimPolicy: Retain, csi: {driver: csi, volumeHandle: h}}}
---
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: x, namespace: shop}, spec: {volumeName: csi}}`
	volume := func(policy, handle string) string {
		return "{apiVersion: v1, kind: PersistentVolume, metadata: {name: alias}, spec: {persistentVolumeReclaimPolicy: " + policy + ", csi: {driver: csi, volumeHandle: " + handle + "}}}"
	}
	for change, want := range map[string]string{volume("Delete", "h"): "shop/x Delete", volume("Retain", "h"): "shop/x Retain", volume("Delete", "other"): "shop/x Retain"} {
		after, _, err := mustLoadStdin(t, base).With([]string{"-"}, strings.NewReader(change), "")
		if err != nil {
			t.Fatal(err)
		}
		isWarned := slices.ContainsFunc(after.Volumes.Warnings, func(w string) bool {
			return strings.Contains(w, "PersistentVolume/alias") && strings.Contains(w, "shop/x")
		})
		if got := claimTexts(after); !slices.Equal(got, []string{want}) || isWarned != (want == "shop/x Delete") {
			t.Errorf("%s: claims = %q, warnings = %q, want %s", change, got, after.Volumes.Warnings, want)
		}
	}

	kept := contentFor("good", "h-one", func(spec, status, _ map[string]any) {
		spec["deletionPolicy"], status["snapshotHandle"] = "Retain", "s-one"
	})
	before, err := LoadLive(context.Background(), volumeCluster(), LiveOptions{Volumes: snapshotClient(kept)})
	if err != nil {
		t.Fatal(err)
	}
	for handle, want := range map[string]bool{"s-one": false, "s-two": true} {
		after, _, err := before.With([]string{"-"}, strings.NewReader("{apiVersion: snapshot.storage.k8s.io/v1, kind: VolumeSnapshotContent, metadata: {name: alias}, spec: {driver: csi, deletionPolicy: Delete, source: {snapshotHandle: "+handle+"}}}"), "")
		if err != nil {
			t.Fatal(err)
		}
		isWarned := slices.ContainsFunc(after.Volumes.Warnings, func(w string) bool { return strings.Contains(w, "VolumeSnapshotContent/alias") })
		if got := after.Volumes.Claims[0].Backups[0].IsKept; got != want || isWarned == want {
			t.Errorf("%s: kept = %t, warnings = %q, want %t", handle, got, after.Volumes.Warnings, want)
		}
	}
}
