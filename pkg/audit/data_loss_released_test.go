package audit

import (
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

const theVolume = "pv:old"

// leftVolume adds a volume that was retained when its claim was deleted.
func leftVolume(name string, backups ...kube.Backup) option {
	return func(s *kube.Snapshot) {
		if s.Volumes == nil {
			s.Volumes = &kube.Volumes{}
		}
		s.Volumes.Released = append(s.Volumes.Released, kube.Claim{Name: name, Volumes: []string{name}, Reclaim: retained, Backups: backups})
	}
}

// lossOfVolume returns the kinds of the steps from the agent to the loss of the volume old, and the note of the last one.
func lossOfVolume(t *testing.T, left option, opts ...option) (way, note string) {
	t.Helper()
	snap := snapshot(append(opts, serviceAccount(agent, nil), left)...)
	report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: theVolume})
	if !slices.Equal(report.Goals, []string{theVolume}) {
		t.Errorf("goals = %q", report.Goals)
	}
	if len(report.Paths) == 0 {
		return "", ""
	}
	var kinds []string
	for i := range report.Paths[0].Steps {
		kinds = append(kinds, report.Paths[0].Steps[i].Kind)
	}
	last := report.Paths[0].Steps[len(kinds)-1]
	if last.To != theVolume {
		t.Errorf("the last step leads to %s", last.To)
	}
	return strings.Join(kinds, ", "), last.Note
}

// Nobody can bind or mount a volume whose claim is gone without changing the volume first, so only that counts.
func TestPaths_WaysToLoseAVolumeThatIsLeft(t *testing.T) {
	everywhere := func(groups, resources, verbs string, names ...string) option {
		return clusterGrant(agent, rule(groups, resources, verbs, names...))
	}
	for _, tt := range []struct {
		name  string
		grant option
		want  string
	}{
		{"changing volumes", everywhere("", "persistentvolumes", "patch"), "change-volume"},
		{"updating this volume", everywhere("", "persistentvolumes", "update", "old"), "change-volume"},
		{"changing another volume", everywhere("", "persistentvolumes", "patch", "new"), ""},
		{"making volumes, one of which can name the same disk", everywhere("", "persistentvolumes", "create"), "change-volume"},
		{"deleting volumes, which leaves the disk of one that is retained", everywhere("", "persistentvolumes", "delete,deletecollection"), ""},
		{"changing the status of volumes", everywhere("", "persistentvolumes/status", "patch,update"), ""},
		{"a RoleBinding, which gives no volume", grantIn("shop", agent, rule("", "persistentvolumes", "patch,update,create")), ""},
		{"deleting and changing claims", everywhere("", "persistentvolumeclaims", "delete,patch,update,create"), ""},
		{"deleting namespaces", everywhere("", "namespaces", "delete"), ""},
		{"running pods in a namespace", grantIn("shop", agent, rule("", "pods", "create")), ""},
		{"running pods in every namespace", everywhere("", "pods", "create"), ""},
		{"commands in pods", everywhere("", "pods/exec", "create"), ""},
		{"full control of a namespace", grantIn("shop", agent, everything), ""},
		{"full control of the cluster", clusterGrant(agent, everything), "full-control"},
	} {
		way, note := lossOfVolume(t, leftVolume("old"), tt.grant)
		if way != tt.want {
			t.Errorf("%s: way = %q, want %q", tt.name, way, tt.want)
		}
		if isChange := tt.want == "change-volume"; isChange != (note == releasedNote) {
			t.Errorf("%s: note = %q, want that of a volume without a claim: %t", tt.name, note, isChange)
		}
	}
}

func TestPaths_ASnapshotSavesAVolumeThatIsLeft(t *testing.T) {
	backup := kube.Backup{Namespace: "shop", Name: "nightly", Content: "content-1"}
	volumes := clusterGrant(agent, rule("", "persistentvolumes", "patch"))
	snapshots := grantIn("shop", agent, rule("snapshot.storage.k8s.io", "volumesnapshots", "delete"))
	if way, _ := lossOfVolume(t, leftVolume("old", backup), volumes); way != "" {
		t.Errorf("with a snapshot that the agent cannot delete: way = %q, want none", way)
	}
	way, note := lossOfVolume(t, leftVolume("old", backup), volumes, snapshots)
	if way != "change-volume" || !strings.Contains(note, "snapshot shop/nightly") || !strings.Contains(note, releasedNote) {
		t.Errorf("with a snapshot that the agent can delete: way = %q, note = %q", way, note)
	}
}

// A change can give the disk of such a volume to a claim. What happens through that claim then happens to the data.
func TestPaths_AClaimThatGetsTheDiskOfAVolumeThatIsLeft(t *testing.T) {
	base := func(s *kube.Snapshot) {
		s.Volumes = &kube.Volumes{
			Released: []kube.Claim{{Name: "old", Volumes: []string{"old"}, Reclaim: retained, SameDisk: [][2]string{{"shop", "new"}}}},
			Others:   []kube.Claim{{Namespace: "shop", Name: "new", Volumes: []string{"old"}, Reclaim: retained}},
		}
	}
	snap := snapshot(base, serviceAccount(agent, nil), podSecurity(true, "shop"), grantIn("shop", agent, rule("", "pods", "create")))
	report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: theVolume})
	if got := wayTexts(report.Paths); !slices.Equal(got, []string{agent.String() + ": mount-volume " + theVolume}) {
		t.Fatalf("paths = %q, want one that mounts it", got)
	}
	if note := report.Paths[0].Steps[0].Note; !strings.Contains(note, "on the same disk as shop/new") {
		t.Errorf("note = %q, want the claim that has the disk", note)
	}
}

// The warning about what Velero's objects do not say is there when only a volume that is left has a copy.
func TestPaths_WarnsAboutTheCopiesOfAVolumeThatIsLeft(t *testing.T) {
	copied := func(s *kube.Snapshot) {
		s.Volumes.Released[0].Copies = []kube.Copy{{Namespace: "velero", Name: "nightly"}}
	}
	for name, tt := range map[string]struct {
		opts []option
		want bool
	}{"with a copy": {[]option{leftVolume("old"), copied}, true}, "without one": {[]option{leftVolume("old")}, false}} {
		report := mustPaths(t, snapshot(append(tt.opts, serviceAccount(agent, nil))...), nil, PathOptions{Goal: GoalDataLoss})
		if got := slices.Contains(report.Warnings, storageWarning); got != tt.want {
			t.Errorf("%s: warned about the storage of Velero: %t, want %t", name, got, tt.want)
		}
	}
}

func TestPaths_DataLossLooksAtTheVolumesThatAreLeft(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), clusterGrant(agent, rule("", "persistentvolumes", "patch", "old")), ordersDB(deleted), leftVolume("old"), leftVolume("older"))
	report := mustPaths(t, snap, nil, PathOptions{Goal: GoalDataLoss})
	if want := []string{theClaim, theVolume, "pv:older"}; !slices.Equal(report.Goals, want) {
		t.Errorf("goals = %q, want %q", report.Goals, want)
	}
	if got := wayTexts(report.Paths); !slices.Equal(got, []string{agent.String() + ": change-volume " + theVolume}) {
		t.Errorf("paths = %q", got)
	}
	one := mustPaths(t, snap, nil, PathOptions{Goal: theClaim})
	if !slices.Equal(one.Goals, []string{theClaim}) || len(one.Paths) != 0 {
		t.Errorf("--to %s: goals = %q, paths = %q", theClaim, one.Goals, wayTexts(one.Paths))
	}
	for goal, want := range map[string]string{"pv:other": "no released PersistentVolume other", "pv:": "pv:<name>", "pv:shop/old": "no released PersistentVolume shop/old"} {
		if _, err := Paths(snap, nil, PathOptions{Goal: goal}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", goal, err, want)
		}
	}
	if !IsAboutData(theVolume) || IsAboutData("pvs") {
		t.Error("only a goal that begins with pv: is about a volume")
	}
	onlyLeft := mustPaths(t, snapshot(serviceAccount(agent, nil), leftVolume("old")), nil, PathOptions{Goal: GoalDataLoss})
	if !slices.Equal(onlyLeft.Goals, []string{theVolume}) || strings.Contains(strings.Join(onlyLeft.Warnings, "\n"), "no PersistentVolumeClaim") {
		t.Errorf("with only a volume that is left: goals = %q, warnings = %q", onlyLeft.Goals, onlyLeft.Warnings)
	}
}
