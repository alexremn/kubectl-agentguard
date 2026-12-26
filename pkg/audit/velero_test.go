package audit

import (
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// copied gives the last claim copies in Velero backups.
func copied(copies ...kube.Copy) option {
	return func(s *kube.Snapshot) {
		c := &s.Volumes.Claims[len(s.Volumes.Claims)-1]
		c.Copies = append(c.Copies, copies...)
	}
}

// veleroPod is a pod in the namespace of Velero that has these Secrets.
func veleroPod(secrets ...string) option {
	return func(s *kube.Snapshot) {
		workload("Deployment", "velero", account("velero", "velero"), nil, nil)(s)
		s.Workloads[len(s.Workloads)-1].SecretNames = secrets
	}
}

// A copy in a Velero backup helps only against those who cannot make Velero delete it, get at its storage, or write what
// the cluster says about it.
func TestPaths_AVeleroBackupSavesAVolume(t *testing.T) {
	nightly := kube.Copy{Namespace: "velero", Name: "nightly", Taken: "2026-12-20", Location: "default"}
	locked := nightly
	locked.IsReadOnly = true
	claims := grantIn("shop", agent, rule("", "persistentvolumeclaims", "delete"))
	in := func(namespace, resources, verbs string, names ...string) option {
		return grantIn(namespace, agent, rule("velero.io", resources, verbs, names...))
	}
	core := func(resources, verbs string, names ...string) option {
		return grantIn("velero", agent, rule("", resources, verbs, names...))
	}
	everywhere := func(groups, resources, verbs string, names ...string) option {
		return clusterGrant(agent, rule(groups, resources, verbs, names...))
	}
	for _, tt := range []struct {
		name           string
		grants         []option
		isLost         bool
		isLostIfLocked bool // if the location is read-only
	}{
		{"only the claim", nil, false, false},
		{"a request to delete it", []option{in("velero", "deletebackuprequests", "create")}, true, false},
		{"such a request anywhere", []option{everywhere("velero.io", "deletebackuprequests", "create")}, true, false},
		{"such a request by server-side apply", []option{in("velero", "deletebackuprequests", "create,patch", "x")}, true, false},
		{"such a request in another namespace", []option{in("shop", "deletebackuprequests", "create")}, false, false},
		{"an old request to change", []option{in("velero", "deletebackuprequests", "patch", "old")}, true, false},
		{"reading the requests", []option{in("velero", "deletebackuprequests", "get,list")}, false, false},
		// One that is changed to be new runs again, with commands, if the storage does not have it. Which ones those are is not known.
		{"its expiry, or a Backup to run again", []option{in("velero", "backups", "patch")}, true, true},
		{"the same for this one", []option{in("velero", "backups", "update", "nightly")}, true, true},
		{"the same for another one", []option{in("velero", "backups", "patch", "failed")}, true, true},
		{"a Restore to run again", []option{in("velero", "restores", "update", "old")}, true, true},
		{"only its object", []option{in("velero", "backups", "delete,deletecollection")}, false, false},
		// Its Secret with the password of the copies goes with it.
		{"the namespace of Velero", []option{everywhere("", "namespaces", "delete", "velero")}, true, true},
		{"only the namespace of the claim", []option{everywhere("", "namespaces", "delete", "shop")}, false, false},
		// The PodVolumeBackups go with their type, as if each one was deleted.
		{"the types of Velero", []option{everywhere("apiextensions.k8s.io", "customresourcedefinitions", "delete")}, true, true},
		{"the type of the copies", []option{everywhere("apiextensions.k8s.io", "customresourcedefinitions", "delete", "podvolumebackups.velero.io")}, true, true},
		{"another type of Velero", []option{everywhere("apiextensions.k8s.io", "customresourcedefinitions", "delete", "backups.velero.io", "datauploads.velero.io")}, false, false},
		{"a new Backup, with its hooks", []option{in("velero", "backups", "create")}, true, true},
		{"a new Restore", []option{in("velero", "restores", "create")}, true, true},
		{"a new Schedule, which makes such Backups", []option{in("velero", "schedules", "create")}, true, true},
		{"a Schedule to change", []option{in("velero", "schedules", "patch", "daily")}, true, true},
		{"reading the Schedules", []option{in("velero", "schedules", "get,list,delete")}, false, false},
		{"a new Backup elsewhere", []option{in("shop", "backups", "create")}, false, false},
		{"what Velero says about the copies", []option{in("velero", "podvolumebackups", "patch", "x")}, true, true},
		{"what Velero says about the uploads", []option{in("velero", "datauploads", "create")}, true, true},
		{"deleting the record of a copy, which a restore then leaves out", []option{in("velero", "podvolumebackups", "delete")}, true, true},
		{"deleting the record of an upload, which a restore does not read", []option{in("velero", "datauploads", "delete,deletecollection")}, false, false},
		{"reading what it says", []option{in("velero", "podvolumebackups,datauploads,backups", "get,list,watch")}, false, false},
		{"a ConfigMap that tells Velero what to delete", []option{core("configmaps", "create")}, true, false},
		{"a ConfigMap to change", []option{core("configmaps", "patch", "any")}, true, false},
		{"reading ConfigMaps", []option{core("configmaps", "get")}, false, false},
		{"the Secrets of Velero", []option{core("secrets", "get")}, true, true},
		{"the Secrets of every namespace", []option{everywhere("", "secrets", "list")}, true, true},
		{"a patch of the Secrets, which answers with them", []option{core("secrets", "patch")}, true, true},
		{"the password of the copies to delete", []option{veleroPod("cloud-credentials"), core("secrets", "delete", "velero-repo-credentials")}, true, true},
		{"the password of the copies to patch", []option{veleroPod("cloud-credentials"), core("secrets", "patch", "velero-repo-credentials")}, true, true},
		{"every Secret there to overwrite", []option{core("secrets", "update")}, true, true},
		{"another Secret to delete", []option{core("secrets", "delete,update", "cloud-credentials")}, false, false},
		{"the Secrets of another namespace", []option{grantIn("shop", agent, rule("", "secrets", "get"))}, false, false},
		{"a Secret that a pod of Velero has", []option{veleroPod("cloud-credentials"), core("secrets", "get", "cloud-credentials")}, true, true},
		{"a Secret that no pod of Velero has", []option{veleroPod("cloud-credentials"), core("secrets", "get", "other")}, false, false},
		{"a Secret, and the pods of Velero are not known", []option{core("secrets", "get", "anything")}, true, true},
		{"the same with pods elsewhere", []option{workload("Deployment", "web", shopDB, nil, nil), core("secrets", "get", "anything")}, true, true},
		{"a pod next to Velero", []option{core("pods", "create")}, true, true},
		{"a command in the pods of Velero", []option{core("pods/exec", "create")}, true, true},
		{"a command in one pod there", []option{core("pods/exec", "create", "velero-5d9-x7k")}, true, true},
		{"a new container in one pod there", []option{core("pods/ephemeralcontainers", "patch", "velero-5d9-x7k")}, true, true},
		{"a command in one pod elsewhere", []option{grantIn("shop", agent, rule("", "pods/exec", "create", "velero-5d9-x7k"))}, false, false},
		{"full control of the namespace of Velero", []option{grantIn("velero", agent, everything)}, true, true},
		{"full control of the cluster", []option{clusterGrant(agent, everything)}, true, true},
		{"a location to open", []option{in("velero", "backupstoragelocations", "patch")}, false, false},
		{"a request, and the location to open", []option{in("velero", "deletebackuprequests", "create"), in("velero", "backupstoragelocations", "patch", "default")}, true, true},
		{"a request, and another location to open", []option{in("velero", "deletebackuprequests", "create"), in("velero", "backupstoragelocations", "patch", "other")}, true, false},
		{"a request, and a new location", []option{in("velero", "deletebackuprequests", "create"), in("velero", "backupstoragelocations", "create")}, true, true},
		{"a request, and a new location by server-side apply", []option{in("velero", "deletebackuprequests", "create"), in("velero", "backupstoragelocations", "create,patch", "new")}, true, true},
		{"a request, and a location that is not new", []option{in("velero", "deletebackuprequests", "create"), in("velero", "backupstoragelocations", "create", "new")}, true, false},
		{"over somebody else", []option{serviceAccount(shopDB, nil), grantIn("shop", agent, rule("", "serviceaccounts/token", "create")),
			grantIn("velero", shopDB, rule("velero.io", "deletebackuprequests", "create"))}, true, false},
	} {
		for b, want := range map[*kube.Copy]bool{&nightly: tt.isLost, &locked: tt.isLostIfLocked} {
			way, note := lossOf(t, append(slices.Clone(tt.grants), claims, ordersDB(deleted), copied(*b))...)
			if (way != "") != want {
				t.Errorf("%s, read-only = %t: way = %q, want one: %t", tt.name, b.IsReadOnly, way, want)
			}
			if want && !strings.Contains(note, "it can destroy the Velero backup velero/nightly of 2026-12-20 too: ") {
				t.Errorf("%s: the note does not name the backup: %q", tt.name, note)
			}
		}
	}
}

func TestPaths_EveryBackupOfAVolumeMustGo(t *testing.T) {
	nightly, weekly := kube.Copy{Namespace: "velero", Name: "nightly", Location: "default"}, kube.Copy{Namespace: "velero", Name: "weekly", Location: "default"}
	snap := kube.Backup{Namespace: "shop", Name: "hourly", Content: "content-1"}
	claims := grantIn("shop", agent, rule("", "persistentvolumeclaims", "delete"))
	// Each is in a read-only location of its own, so that the right to open one is for one backup.
	nightly.IsReadOnly, weekly.IsReadOnly, weekly.Location = true, true, "other"
	request := grantIn("velero", agent, rule("velero.io", "deletebackuprequests", "create"))
	open := func(names ...string) option {
		return grantIn("velero", agent, rule("velero.io", "backupstoragelocations", "patch", names...))
	}
	snapshots := grantIn("shop", agent, rule("snapshot.storage.k8s.io", "volumesnapshots", "delete"))
	for name, tt := range map[string]struct {
		grants []option
		claim  option
		want   []string // in the note, or nil for no way
	}{
		"one of two":                  {[]option{request, open("default")}, ordersDB(deleted), nil},
		"both":                        {[]option{request, open("default", "other")}, ordersDB(deleted), []string{"Velero backup velero/nightly too", "Velero backup velero/weekly too"}},
		"only the Velero backups":     {[]option{request, open()}, ordersDB(deleted, snap), nil},
		"only the snapshot":           {[]option{snapshots}, ordersDB(deleted, snap), nil},
		"the snapshot and the copies": {[]option{snapshots, request, open()}, ordersDB(deleted, snap), []string{"snapshot shop/hourly too", "velero/nightly too", "velero/weekly too", "the location is read-only until then), and then create on deletebackuprequests"}},
	} {
		way, note := lossOf(t, append(slices.Clone(tt.grants), claims, tt.claim, copied(nightly, weekly))...)
		if (way != "") != (tt.want != nil) {
			t.Errorf("%s: way = %q, want one: %t", name, way, tt.want != nil)
		}
		for _, want := range tt.want {
			if !strings.Contains(note, want) {
				t.Errorf("%s: the note lacks %q: %q", name, want, note)
			}
		}
	}
}

// A backup each night is thirty of them: the step names the newest ones.
func TestPaths_NamesOnlyTheNewestBackups(t *testing.T) {
	copies := make([]kube.Copy, 0, 5)
	for _, name := range []string{"e", "d", "c", "b", "a"} {
		copies = append(copies, kube.Copy{Namespace: "velero", Name: name, Location: "default"})
	}
	_, note := lossOf(t, grantIn("shop", agent, rule("", "persistentvolumeclaims", "delete")), grantIn("velero", agent, rule("velero.io", "deletebackuprequests", "create")), ordersDB(deleted), copied(copies...))
	if strings.Count(note, "it can destroy the Velero backup") != 3 || !strings.Contains(note, "velero/e too") || !strings.HasSuffix(note, "; and 2 more backups in the same way or another") {
		t.Errorf("note = %q", note)
	}
	copies[4].IsReadOnly = true
	_, note = lossOf(t, grantIn("shop", agent, rule("", "persistentvolumeclaims", "delete")), grantIn("velero", agent, rule("velero.io", "deletebackuprequests", "create")), ordersDB(deleted), copied(copies...))
	if note != "" {
		t.Errorf("one of five is left, but note = %q", note)
	}
}

func TestPaths_SaysWhatItDoesNotKnowAboutVelero(t *testing.T) {
	const storage = "a Velero backup counts as its objects in the cluster describe it"
	for name, tt := range map[string]struct {
		opts []option
		want bool
	}{
		"a claim with a copy": {[]option{ordersDB(deleted), copied(kube.Copy{Namespace: "velero", Name: "nightly", Location: "default"})}, true},
		"no copy":             {[]option{ordersDB(deleted)}, false},
	} {
		report := mustPaths(t, snapshot(append(tt.opts, serviceAccount(agent, nil))...), nil, PathOptions{Goal: GoalDataLoss})
		text := strings.Join(report.Warnings, "\n")
		if strings.Contains(text, storage) != tt.want || !strings.Contains(text, "the snapshots and the Velero backups of the cluster only") {
			t.Errorf("%s: warnings = %q", name, report.Warnings)
		}
	}
}
