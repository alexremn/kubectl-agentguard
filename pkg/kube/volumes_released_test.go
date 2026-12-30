package kube

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
)

// releasedTexts shows the volumes that are left: "old [old twin] [shop/of-good] 1 copy".
func releasedTexts(snap *Snapshot) []string {
	out := make([]string, 0, len(snap.Volumes.Released))
	for i := range snap.Volumes.Released {
		v := &snap.Volumes.Released[i]
		text := fmt.Sprintf("%s%s %s %v", v.Namespace, v.Name, v.Reclaim, v.Volumes)
		for _, b := range v.Backups {
			text += fmt.Sprintf(" [%s/%s]", b.Namespace, b.Name)
		}
		if len(v.Copies) > 0 {
			text += fmt.Sprintf(" %d copy", len(v.Copies))
		}
		for _, other := range v.SameDisk {
			text += " with " + other[0] + "/" + other[1]
		}
		out = append(out, text)
	}
	return out
}

// leftVolume is a volume with the policy Retain whose claim shop/<name> was deleted.
func leftVolume(name string, edits ...func(*corev1.PersistentVolume)) *corev1.PersistentVolume {
	v := &corev1.PersistentVolume{
		ObjectMeta: objectMeta("", name),
		Spec: corev1.PersistentVolumeSpec{
			PersistentVolumeReclaimPolicy: corev1.PersistentVolumeReclaimRetain,
			PersistentVolumeSource:        corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{Driver: "csi", VolumeHandle: "h-" + name}},
			ClaimRef:                      &corev1.ObjectReference{Namespace: "shop", Name: name, UID: "uid-old-db"},
		},
		Status: corev1.PersistentVolumeStatus{Phase: corev1.VolumeReleased},
	}
	for _, edit := range edits {
		edit(v)
	}
	return v
}

func phase(p corev1.PersistentVolumePhase) func(*corev1.PersistentVolume) {
	return func(v *corev1.PersistentVolume) { v.Status.Phase = p }
}

func policy(p corev1.PersistentVolumeReclaimPolicy) func(*corev1.PersistentVolume) {
	return func(v *corev1.PersistentVolume) { v.Spec.PersistentVolumeReclaimPolicy = p }
}

// boundTo makes the volume that of the claim shop/<name>, which has the UID uid-<name>.
func boundTo(name string) func(*corev1.PersistentVolume) {
	return func(v *corev1.PersistentVolume) {
		v.Status.Phase = corev1.VolumeBound
		v.Spec.ClaimRef = &corev1.ObjectReference{Namespace: "shop", Name: name, UID: types.UID("uid-" + name)}
	}
}

// claimOf is the claim shop/<name> with the UID uid-<name>, bound to a volume.
func claimOf(name, volume string) *corev1.PersistentVolumeClaim {
	meta := objectMeta("shop", name)
	meta.UID = types.UID("uid-" + name)
	return &corev1.PersistentVolumeClaim{ObjectMeta: meta, Spec: corev1.PersistentVolumeClaimSpec{VolumeName: volume}}
}

func onDisk(handle string) func(*corev1.PersistentVolume) {
	return func(v *corev1.PersistentVolume) { v.Spec.CSI.VolumeHandle = handle }
}

// A volume with the policy Retain stays when its claim is deleted. It has the data, and no claim to find it by.
func TestLoadLive_KnowsTheVolumesThatAreLeftWithoutTheirClaim(t *testing.T) {
	claim := func(name, volume string) *corev1.PersistentVolumeClaim {
		return &corev1.PersistentVolumeClaim{ObjectMeta: objectMeta("shop", name), Spec: corev1.PersistentVolumeClaimSpec{VolumeName: volume}}
	}
	later := func(name, volume string) *corev1.PersistentVolumeClaim { // the cluster gave it another UID than the claim that is gone had
		c := claim(name, volume)
		c.UID = "uid-later"
		return c
	}
	nfs := func(v *corev1.PersistentVolume) {
		v.Spec.PersistentVolumeSource = corev1.PersistentVolumeSource{NFS: &corev1.NFSVolumeSource{Server: "files", Path: "/old"}}
	}
	for _, tt := range []struct {
		name    string
		objects []runtime.Object
		want    []string
	}{
		{"a released volume that is retained", []runtime.Object{leftVolume("old")}, []string{"old Retain [old]"}},
		{"one that says no policy, which is to retain it", []runtime.Object{leftVolume("old", policy(""))}, []string{"old Retain [old]"}},
		{"one that is not on a CSI disk", []runtime.Object{leftVolume("old", nfs)}, []string{"old Retain [old]"}},
		{"one that the cluster deletes anyway", []runtime.Object{leftVolume("old", policy(corev1.PersistentVolumeReclaimDelete))}, []string{}},
		{"one that the cluster wipes anyway", []runtime.Object{leftVolume("old", policy(corev1.PersistentVolumeReclaimRecycle))}, []string{}},
		{"a volume that waits for a claim", []runtime.Object{leftVolume("old", phase(corev1.VolumeAvailable))}, []string{}},
		{"a volume that could not be reclaimed", []runtime.Object{leftVolume("old", phase(corev1.VolumeFailed))}, []string{}},
		{"a volume without a phase", []runtime.Object{leftVolume("old", phase(""))}, []string{}},
		{"a volume of a claim", []runtime.Object{leftVolume("old", boundTo("db")), claimOf("db", "old")}, []string{}},
		{"a new claim of the old name, which does not get the volume", []runtime.Object{leftVolume("old"), later("old", "")}, []string{"old Retain [old]"}},
		{"a new claim that names the volume, which does not get it either", []runtime.Object{leftVolume("old"), later("mine", "old")}, []string{"old Retain [old]"}},
		{"the same for a volume that is not on a CSI disk", []runtime.Object{leftVolume("old", nfs), later("mine", "old")}, []string{"old Retain [old]"}},
		{"a claim that has the same disk through another volume, which counts it already", []runtime.Object{
			leftVolume("old"), leftVolume("new", onDisk("h-old"), boundTo("db")), claimOf("db", "new"),
		}, []string{}},
		{"two that are left for the same disk", []runtime.Object{leftVolume("old"), leftVolume("twin", onDisk("h-old"))}, []string{"old Retain [old twin]", "twin Retain [twin old]"}},
		{"with a volume for the same disk that waits for a claim", []runtime.Object{leftVolume("old"), leftVolume("spare", onDisk("h-old"), phase(corev1.VolumeAvailable))}, []string{"old Retain [old spare]"}},
	} {
		snap, err := LoadLive(context.Background(), fake.NewClientset(tt.objects...), LiveOptions{Volumes: snapshotClient()})
		if err != nil {
			t.Fatal(err)
		}
		if got := releasedTexts(snap); !slices.Equal(got, tt.want) {
			t.Errorf("%s: left = %q, want %q", tt.name, got, tt.want)
		}
		if got := claimTexts(snap); len(tt.want) > 0 && len(got) != 0 {
			t.Errorf("%s: claims with a volume = %q, want none: the volume that is left is nobody's", tt.name, got)
		}
		for _, c := range snap.Volumes.Others {
			if len(tt.want) > 0 && len(c.Volumes) != 0 {
				t.Errorf("%s: the claim %s/%s has the volumes %q, want none", tt.name, c.Namespace, c.Name, c.Volumes)
			}
		}
	}
}

func TestLoadLive_AClaimNamesTheVolumeThatIsLeftForItsDisk(t *testing.T) {
	client := fake.NewClientset(leftVolume("old"), leftVolume("new", onDisk("h-old"), boundTo("db")), claimOf("db", "new"))
	snap, err := LoadLive(context.Background(), client, LiveOptions{Volumes: snapshotClient()})
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.Volumes.Claims; len(got) != 1 || !slices.Equal(got[0].Volumes, []string{"new", "old"}) {
		t.Errorf("claims = %+v, want shop/db with the volumes new and old", got)
	}
}

// What saves the data of a claim saves it when only the volume is left: a snapshot of the disk, and a copy that Velero made
// of the claim, which the volume still names.
func TestLoadLive_KnowsTheBackupsOfAVolumeThatIsLeft(t *testing.T) {
	cluster := fake.NewClientset(leftVolume("old"))
	cluster.Resources = []*metav1.APIResourceList{{GroupVersion: "velero.io/v1"}}
	for name, tt := range map[string]struct {
		objects []runtime.Object
		want    string
	}{
		"a snapshot of its disk":           {[]runtime.Object{contentFor("good", "h-old", nil)}, "old Retain [old] [shop/of-good]"},
		"a snapshot of another disk":       {[]runtime.Object{contentFor("good", "h-one", nil)}, "old Retain [old]"},
		"a copy of its claim":              {[]runtime.Object{location(), veleroBackup("nightly"), podCopy("nightly", label("velero.io/pvc-uid", "uid-old-db"))}, "old Retain [old] 1 copy"},
		"a copy of another claim":          {[]runtime.Object{location(), veleroBackup("nightly"), podCopy("nightly", label("velero.io/pvc-uid", "uid-db"))}, "old Retain [old]"},
		"a copy of a volume that no claim": {[]runtime.Object{location(), veleroBackup("nightly"), podCopy("nightly", label("velero.io/pvc-uid", ""))}, "old Retain [old]"},
	} {
		snap, err := LoadLive(context.Background(), cluster, LiveOptions{Volumes: veleroClient(tt.objects...)})
		if err != nil {
			t.Fatal(err)
		}
		if got := releasedTexts(snap); !slices.Equal(got, []string{tt.want}) {
			t.Errorf("%s: left = %q, want %q", name, got, tt.want)
		}
	}
}

// kubectl apply keeps the UID of a claim reference that a manifest leaves out, and Velero's copies are found by it.
func TestWith_AVolumeThatIsAppliedAgainKeepsItsCopies(t *testing.T) {
	cluster := fake.NewClientset(leftVolume("old"))
	cluster.Resources = []*metav1.APIResourceList{{GroupVersion: "velero.io/v1"}}
	copies := veleroClient(location(), veleroBackup("nightly"), podCopy("nightly", label("velero.io/pvc-uid", "uid-old-db")))
	before, err := LoadLive(context.Background(), cluster, LiveOptions{Volumes: copies})
	if err != nil {
		t.Fatal(err)
	}
	const account = "{apiVersion: v1, kind: ServiceAccount, metadata: {name: a, namespace: shop}}\n---\n"
	for reference, want := range map[string]string{
		"{namespace: shop, name: old}":                "old Retain [old] 1 copy",
		"{namespace: shop, name: old, uid: uid-else}": "old Retain [old]", // the change says another claim
	} {
		after, _, err := before.With([]string{"-"}, strings.NewReader(account+"{apiVersion: v1, kind: PersistentVolume, metadata: {name: old}, spec: {claimRef: "+reference+"}}"), "")
		if err != nil {
			t.Fatal(err)
		}
		if got := releasedTexts(after); !slices.Equal(got, []string{want}) {
			t.Errorf("claimRef: %s: left = %q, want %q", reference, got, want)
		}
	}
}

// A volume names its claim by the UID, and files that were saved from a cluster have it. Such a volume is that of no other
// claim. What a file says about its phase does not count.
func TestLoadFiles_AVolumeThatNamesAClaimByItsUID(t *testing.T) {
	const files = `
{apiVersion: v1, kind: ServiceAccount, metadata: {name: a, namespace: shop}}
---
{apiVersion: v1, kind: PersistentVolume, metadata: {name: one}, spec: {persistentVolumeReclaimPolicy: Delete, csi: {driver: csi, volumeHandle: h-one}, claimRef: {namespace: shop, name: db, uid: uid-db}}, status: {phase: Released}}
---
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: db, namespace: shop}, spec: {volumeName: one}}
---
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: saved, namespace: shop, uid: uid-db}, spec: {volumeName: one}}
---
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: other, namespace: shop}, spec: {volumeName: one}}
---
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: db, namespace: crm}, spec: {volumeName: one}}
---
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: later, namespace: shop, uid: uid-later}, spec: {volumeName: one}}
---
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: lost, namespace: shop}, spec: {volumeName: gone}}`
	claims := mustLoadStdin(t, files).Volumes.Claims
	got := make([]string, 0, len(claims))
	for _, c := range claims {
		got = append(got, fmt.Sprintf("%s/%s %s %v", c.Namespace, c.Name, c.Reclaim, c.Volumes))
	}
	want := []string{"crm/db  []", "shop/db Delete [one]", "shop/later  []", "shop/lost  [gone]", "shop/other  []", "shop/saved Delete [one]"}
	if !slices.Equal(got, want) {
		t.Errorf("claims = %q, want %q", got, want)
	}
}

// A file has no phase that says anything about a cluster, and a volume in it often names a claim that is elsewhere.
func TestLoadFiles_NoVolumeInAFileCountsAsLeft(t *testing.T) {
	const released = `
{apiVersion: v1, kind: ServiceAccount, metadata: {name: a, namespace: shop}}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: old}
spec: {persistentVolumeReclaimPolicy: Retain, csi: {driver: csi, volumeHandle: h-old}, claimRef: {namespace: shop, name: old, uid: uid-old-db}}
status: {phase: Released}`
	if got := releasedTexts(mustLoadStdin(t, released)); len(got) != 0 {
		t.Errorf("left = %q, want none", got)
	}
}

// kubectl apply does not touch the status, so a volume that a change applies again is left as before.
func TestWith_AChangeOfAVolumeThatIsLeft(t *testing.T) {
	going := leftVolume("going", policy(corev1.PersistentVolumeReclaimDelete))
	before, err := LoadLive(context.Background(), fake.NewClientset(leftVolume("old"), leftVolume("other"), going), LiveOptions{Volumes: snapshotClient()})
	if err != nil {
		t.Fatal(err)
	}
	const account = "{apiVersion: v1, kind: ServiceAccount, metadata: {name: a, namespace: shop}}\n---\n"
	for _, tt := range []struct{ name, change, want, warning string }{
		{"another object", "", "old Retain [old]|other Retain [other]", ""},
		{"the volume again", "{apiVersion: v1, kind: PersistentVolume, metadata: {name: old, labels: {team: shop}}}", "old Retain [old]|other Retain [other]", ""},
		{"a new volume, which has no phase", "{apiVersion: v1, kind: PersistentVolume, metadata: {name: new}, spec: {persistentVolumeReclaimPolicy: Retain, csi: {driver: csi, volumeHandle: h-new}, claimRef: {namespace: shop, name: gone}}, status: {phase: Released}}", "old Retain [old]|other Retain [other]", ""},
		{"a new volume for the same disk", "{apiVersion: v1, kind: PersistentVolume, metadata: {name: new}, spec: {persistentVolumeReclaimPolicy: Delete, csi: {driver: csi, volumeHandle: h-old}}}", "old Retain [old new]|other Retain [other]", "PersistentVolume/new of the change is for the disk of the released volume old"},
		{"a claim for it", "{apiVersion: v1, kind: PersistentVolume, metadata: {name: old}, spec: {claimRef: {namespace: shop, name: new}}}\n---\n{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: new, namespace: shop}, spec: {volumeName: old}}", "old Retain [old]|other Retain [other]", ""},
		{"a claim that only names it", "{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: new, namespace: shop}, spec: {volumeName: old}}", "old Retain [old]|other Retain [other]", ""},
		{"a volume that the cluster deletes already", "{apiVersion: v1, kind: PersistentVolume, metadata: {name: going}, spec: {persistentVolumeReclaimPolicy: Delete}}", "old Retain [old]|other Retain [other]", ""},
		{"a saved claim that still has the UID of the one that is gone", "{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: old, namespace: shop, uid: uid-old-db}, spec: {volumeName: old}}", "old Retain [old]|other Retain [other]", ""},
		{"a claim of the old name", "{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: old, namespace: shop}}", "old Retain [old]|other Retain [other]", ""},
		{"a new volume for the same disk with a claim, which gets the data", "{apiVersion: v1, kind: PersistentVolume, metadata: {name: new}, spec: {csi: {driver: csi, volumeHandle: h-old}, claimRef: {namespace: shop, name: new}}}\n---\n{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: new, namespace: shop}, spec: {volumeName: new}}",
			"old Retain [old new] with shop/new|other Retain [other]", "PersistentVolume/new of the change is for the disk of the released volume old"},
		{"the policy to delete it", "{apiVersion: v1, kind: PersistentVolume, metadata: {name: old}, spec: {persistentVolumeReclaimPolicy: Delete}}", "old Retain [old]|other Retain [other]", "the change gives the released PersistentVolume old the reclaim policy Delete"},
	} {
		after, both, err := before.With([]string{"-"}, strings.NewReader(account+tt.change), "")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(releasedTexts(after), "|"); got != tt.want {
			t.Errorf("%s, after: left = %q, want %q", tt.name, got, tt.want)
		}
		if got := strings.Join(releasedTexts(both), "|"); got != tt.want { // what holds before or after
			t.Errorf("%s, both: left = %q, want %q", tt.name, got, tt.want)
		}
		if got := strings.Join(after.Volumes.Warnings, "\n"); (tt.warning == "") != (got == "") || !strings.Contains(got, tt.warning) {
			t.Errorf("%s: warnings = %q, want %q", tt.name, got, tt.warning)
		}
	}
	if got := releasedTexts(before); !slices.Equal(got, []string{"old Retain [old]", "other Retain [other]"}) {
		t.Errorf("before, after the changes: left = %q", got)
	}
}
