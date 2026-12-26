package audit

import (
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// ordersDB is the claim that the tests are about: shop/orders-db.
func ordersDB(reclaim corev1.PersistentVolumeReclaimPolicy, backups ...kube.Backup) option {
	return func(s *kube.Snapshot) {
		if s.Volumes == nil {
			s.Volumes = &kube.Volumes{}
		}
		s.Volumes.Claims = append(s.Volumes.Claims, kube.Claim{Namespace: "shop", Name: "orders-db", Volumes: []string{"disk"}, Reclaim: reclaim, Backups: backups})
	}
}

// mountsClaim makes the last workload mount a claim.
func mountsClaim(claim string, mount kube.Mount) option {
	return func(s *kube.Snapshot) { s.Workloads[len(s.Workloads)-1].Claims = map[string]kube.Mount{claim: mount} }
}

func hostAccess(s *kube.Snapshot) {
	s.Workloads[len(s.Workloads)-1].HostAccess = "container c is privileged"
}

const theClaim = "pvc:shop/orders-db"

var (
	deleted  = corev1.PersistentVolumeReclaimDelete
	retained = corev1.PersistentVolumeReclaimRetain
	shopDB   = account("shop", "db")
)

// lossOf returns the kinds of the steps from the agent to the loss of shop/orders-db, and the note of the last one.
func lossOf(t *testing.T, opts ...option) (way, note string) {
	t.Helper()
	snap := snapshot(append(opts, serviceAccount(agent, nil))...)
	report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: theClaim})
	if len(report.Paths) == 0 {
		return "", ""
	}
	var kinds []string
	for i := range report.Paths[0].Steps {
		kinds = append(kinds, report.Paths[0].Steps[i].Kind)
	}
	last := report.Paths[0].Steps[len(kinds)-1]
	if last.To != theClaim {
		t.Errorf("the last step leads to %s", last.To)
	}
	return strings.Join(kinds, ", "), last.Note
}

func TestPaths_WaysToLoseAVolume(t *testing.T) {
	inShop := func(groups, resources, verbs string, names ...string) option {
		return grantIn("shop", agent, rule(groups, resources, verbs, names...))
	}
	everywhere := func(groups, resources, verbs string, names ...string) option {
		return clusterGrant(agent, rule(groups, resources, verbs, names...))
	}
	db := func(kind, name string) option { return workload(kind, name, shopDB, nil, nil) }
	written := mountsClaim("orders-db", kube.Mount{IsWritten: true})
	for _, tt := range []struct {
		name   string
		grants []option
		want   string // when the volume goes with the claim
		kept   string // when it stays
	}{
		{"nothing", nil, "", ""},
		{"reading", []option{inShop("", "persistentvolumeclaims", "get,list")}, "", ""},
		{"deleting the claim", []option{inShop("", "persistentvolumeclaims", "delete")}, "delete-volume", ""},
		{"deleting claims", []option{inShop("", "persistentvolumeclaims", "deletecollection")}, "delete-volume", ""},
		{"deleting every claim", []option{everywhere("", "persistentvolumeclaims", "delete")}, "delete-volume", ""},
		{"deleting this one", []option{inShop("", "persistentvolumeclaims", "delete", "orders-db")}, "delete-volume", ""},
		{"deleting one of that name anywhere", []option{everywhere("", "persistentvolumeclaims", "delete", "orders-db")}, "delete-volume", ""},
		{"deleting another one", []option{inShop("", "persistentvolumeclaims", "delete", "logs")}, "", ""},
		{"deleting claims of another namespace", []option{grantIn("agents", agent, rule("", "persistentvolumeclaims", "delete"))}, "", ""},
		{"deleting the namespace", []option{everywhere("", "namespaces", "delete", "shop")}, "delete-volume", ""},
		{"deleting every namespace", []option{everywhere("", "namespaces", "delete")}, "delete-volume", ""},
		{"deleting its own namespace", []option{inShop("", "namespaces", "delete")}, "delete-volume", ""},
		{"deleting another namespace", []option{everywhere("", "namespaces", "delete", "agents")}, "", ""},
		{"a name that its own namespace does not have", []option{inShop("", "namespaces", "delete", "agents")}, "", ""},
		{"changing volumes", []option{everywhere("", "persistentvolumes", "patch")}, "change-volume", "change-volume"},
		{"changing this volume", []option{everywhere("", "persistentvolumes", "update", "disk")}, "change-volume", "change-volume"},
		{"changing another volume", []option{everywhere("", "persistentvolumes", "patch", "other")}, "", ""},
		{"a RoleBinding gives no volume", []option{inShop("", "persistentvolumes", "patch")}, "", ""},
		{"running a pod", []option{inShop("", "pods", "create")}, "mount-volume", "mount-volume"},
		{"changing a Deployment", []option{inShop("apps", "deployments", "patch")}, "mount-volume", "mount-volume"},
		{"running a pod elsewhere", []option{grantIn("agents", agent, createPods)}, "", ""},
		{"full control of the namespace", []option{inShop("*", "*", "*")}, "full-control", "full-control"},
		{"full control of another namespace", []option{grantIn("agents", agent, everything)}, "", ""},
		{"full control of the cluster", []option{clusterGrant(agent, everything)}, "full-control", "full-control"},
		{"a command in a pod that writes to it", []option{db("Deployment", "db"), written, inShop("", "pods/exec", "create")}, "exec-into", "exec-into"},
		{"a command in any pod", []option{db("Deployment", "db"), written, everywhere("", "pods/exec", "create")}, "exec-into", "exec-into"},
		{"a command in that pod", []option{db("Deployment", "db"), written, inShop("", "pods/exec", "create", "db-5d9-x7k")}, "exec-into", "exec-into"},
		{"a command in a pod of that name anywhere", []option{db("Deployment", "db"), written, everywhere("", "pods/exec", "create", "db-5d9-x7k")}, "exec-into", "exec-into"},
		{"a command in another pod", []option{db("Deployment", "db"), written, inShop("", "pods/exec", "create", "web-5d9-x7k")}, "", ""},
		{"a command in pods of which none mounts it", []option{db("Deployment", "db"), inShop("", "pods/exec", "create")}, "", ""},
		{"a command in a pod that has finished", []option{db("Job", "db"), written, finished, inShop("", "pods/exec", "create")}, "", ""},
		{"a command in a pod that only reads it", []option{db("Deployment", "db"), mountsClaim("orders-db", kube.Mount{}), inShop("", "pods/exec", "create")}, "", ""},
		{"a new container in a pod that only reads it", []option{db("Deployment", "db"), mountsClaim("orders-db", kube.Mount{}), inShop("", "pods/ephemeralcontainers", "patch")}, "exec-into", "exec-into"},
		{"a new container in a pod with a read-only volume", []option{db("Deployment", "db"), mountsClaim("orders-db", kube.Mount{IsReadOnly: true}), inShop("", "pods/ephemeralcontainers", "patch"), podSecurity(true, "shop")}, "", ""},
		{"another image for that pod", []option{db("Deployment", "db"), written, inShop("", "pods", "patch", "db-5d9-x7k")}, "exec-into", "exec-into"},
		{"a privileged pod in another namespace", []option{db("Deployment", "db"), written, grantIn("agents", agent, createPods), podSecurity(false, "agents")}, "run-privileged", "run-privileged"},
		{"where Pod Security forbids it", []option{db("Deployment", "db"), written, grantIn("agents", agent, createPods), podSecurity(true, "agents")}, "", ""},
		{"a volume that no pod mounts is on no node", []option{db("Deployment", "db"), grantIn("agents", agent, createPods), podSecurity(false, "agents")}, "", ""},
		{"its own privileged pod", []option{db("Deployment", "db"), written, workload("Pod", "agent", agent, nil, nil), hostAccess}, "privileged-pod", "privileged-pod"},
		{"over somebody else", []option{serviceAccount(shopDB, nil), grantIn("shop", shopDB, rule("", "persistentvolumeclaims", "delete")), inShop("", "serviceaccounts/token", "create")}, "mint-token, delete-volume", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for reclaim, want := range map[corev1.PersistentVolumeReclaimPolicy]string{deleted: tt.want, retained: tt.kept} {
				if got, _ := lossOf(t, append(slices.Clone(tt.grants), ordersDB(reclaim))...); got != want {
					t.Errorf("%s: way = %q, want %q", reclaim, got, want)
				}
			}
		})
	}
}

func TestPaths_AStatefulSetThatTakesItsClaimsAlong(t *testing.T) {
	const claim = "pvc:shop/orders-db-1"
	set := func(whenDeleted, whenScaled bool) option {
		return func(s *kube.Snapshot) {
			workload("StatefulSet", "db", shopDB, nil, nil)(s)
			w := &s.Workloads[len(s.Workloads)-1]
			w.ClaimTemplates, w.DeletesClaims, w.DeletesClaimsWhenScaled = map[string]kube.Mount{"orders": {IsWritten: true}}, whenDeleted, whenScaled
		}
	}
	for _, tt := range []struct {
		name string
		set  option
		rule option
		want string
	}{
		{"deleting it", set(true, false), grantIn("shop", agent, rule("apps", "statefulsets", "delete")), "delete-volume"},
		{"deleting it by its name", set(true, false), grantIn("shop", agent, rule("apps", "statefulsets", "delete", "db")), "delete-volume"},
		{"deleting another one", set(true, false), grantIn("shop", agent, rule("apps", "statefulsets", "delete", "web")), ""},
		{"deleting one that leaves them", set(false, true), grantIn("shop", agent, rule("apps", "statefulsets", "delete")), ""},
		{"scaling it", set(false, true), clusterGrant(agent, rule("apps", "statefulsets/scale", "patch")), "delete-volume"},
		{"scaling one that leaves them", set(true, false), grantIn("shop", agent, rule("apps", "statefulsets/scale", "patch")), ""},
		{"a command in its pod", set(false, false), grantIn("shop", agent, rule("", "pods/exec", "create", "db-1")), "exec-into"},
		{"a command in a pod with another claim", set(false, false), grantIn("shop", agent, rule("", "pods/exec", "create", "db-0")), ""},
	} {
		snap := snapshot(ordersDB(deleted), tt.set, tt.rule, serviceAccount(agent, nil))
		snap.Volumes.Claims[0].Name = "orders-db-1"
		var got string
		if paths := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: claim}).Paths; len(paths) > 0 {
			got = paths[0].Steps[0].Kind
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

// A snapshot helps only against those who cannot destroy it too.
func TestPaths_ASnapshotSavesAVolume(t *testing.T) {
	backup := kube.Backup{Namespace: "shop", Name: "nightly", Content: "content-1"}
	kept := backup
	kept.IsKept = true
	claims := grantIn("shop", agent, rule("", "persistentvolumeclaims", "delete"))
	inShop := func(resources, verbs string, names ...string) option {
		return grantIn("shop", agent, rule("snapshot.storage.k8s.io", resources, verbs, names...))
	}
	everywhere := func(groups, resources, verbs string, names ...string) option {
		return clusterGrant(agent, rule(groups, resources, verbs, names...))
	}
	for _, tt := range []struct {
		name         string
		grants       []option
		isLost       bool // with a snapshot that goes with its VolumeSnapshot
		isLostIfKept bool
	}{
		{"only the claim", nil, false, false},
		{"the snapshot too", []option{inShop("volumesnapshots", "delete")}, true, false},
		{"this snapshot", []option{inShop("volumesnapshots", "deletecollection,delete", "nightly")}, true, false},
		{"another snapshot", []option{inShop("volumesnapshots", "delete", "weekly")}, false, false},
		{"the namespace", []option{everywhere("", "namespaces", "delete", "shop")}, true, false},
		{"the contents", []option{everywhere("snapshot.storage.k8s.io", "volumesnapshotcontents", "patch")}, true, true},
		{"this content", []option{everywhere("snapshot.storage.k8s.io", "volumesnapshotcontents", "delete", "content-1")}, false, false},
		{"the type of snapshots", []option{everywhere("apiextensions.k8s.io", "customresourcedefinitions", "delete")}, true, false},
		{"only the type of contents", []option{everywhere("apiextensions.k8s.io", "customresourcedefinitions", "delete", "volumesnapshotcontents.snapshot.storage.k8s.io")}, false, false},
		{"another type", []option{everywhere("apiextensions.k8s.io", "customresourcedefinitions", "delete", "backups.velero.io")}, false, false},
		{"full control of the namespace", []option{grantIn("shop", agent, everything)}, true, false},
		{"full control of the cluster", []option{clusterGrant(agent, everything)}, true, true},
		{"over somebody else", []option{serviceAccount(shopDB, nil), grantIn("shop", agent, rule("", "serviceaccounts/token", "create")),
			grantIn("shop", shopDB, rule("snapshot.storage.k8s.io", "volumesnapshots", "delete"))}, true, false},
	} {
		for b, want := range map[*kube.Backup]bool{&backup: tt.isLost, &kept: tt.isLostIfKept} {
			way, note := lossOf(t, append(slices.Clone(tt.grants), claims, ordersDB(deleted, *b))...)
			if (way != "") != want {
				t.Errorf("%s, kept = %t: way = %q, want one: %t", tt.name, b.IsKept, way, want)
			}
			if want && !strings.Contains(note, "snapshot shop/nightly") {
				t.Errorf("%s: the note does not name the snapshot: %q", tt.name, note)
			}
		}
	}
	loose, looseAndKept := backup, kept
	loose.GoesWithContent, looseAndKept.GoesWithContent = true, true
	for name, tt := range map[string]struct {
		grant  option
		isLost bool
	}{
		"its content":       {everywhere("snapshot.storage.k8s.io", "volumesnapshotcontents", "delete", "content-1"), true},
		"another content":   {everywhere("snapshot.storage.k8s.io", "volumesnapshotcontents", "delete", "content-2"), false},
		"the content type":  {everywhere("apiextensions.k8s.io", "customresourcedefinitions", "delete", "volumesnapshotcontents.snapshot.storage.k8s.io"), true},
		"only the snapshot": {inShop("volumesnapshots", "get"), false},
	} {
		if way, _ := lossOf(t, claims, tt.grant, ordersDB(deleted, loose)); (way != "") != tt.isLost {
			t.Errorf("%s, no VolumeSnapshot holds the content: way = %q, want one: %t", name, way, tt.isLost)
		}
		if way, _ := lossOf(t, claims, tt.grant, ordersDB(deleted, looseAndKept)); way != "" {
			t.Errorf("%s, but it is kept: way = %q", name, way)
		}
	}
	shared, second := backup, loose
	second.Content = "content-2"
	shared.Aliases = []kube.Backup{second}
	for content, want := range map[string]bool{"content-1": false, "content-2": true} {
		if way, _ := lossOf(t, claims, everywhere("snapshot.storage.k8s.io", "volumesnapshotcontents", "delete", content), ordersDB(deleted, shared)); (way != "") != want {
			t.Errorf("two contents for one stored snapshot, %s can be deleted: way = %q, want one: %t", content, way, want)
		}
	}
	other := backup
	other.Name, other.Content = "weekly", "content-2"
	if way, _ := lossOf(t, claims, inShop("volumesnapshots", "delete", "nightly"), ordersDB(deleted, backup, other)); way != "" {
		t.Errorf("one snapshot is left, but way = %q", way)
	}
	if way, note := lossOf(t, claims, inShop("volumesnapshots", "delete"), ordersDB(deleted, backup, other)); way == "" || !strings.Contains(note, "nightly") || !strings.Contains(note, "weekly") {
		t.Errorf("both can go: way = %q, note = %q", way, note)
	}
}

func TestPaths_SaysWhatItDoesNotKnowAboutAVolume(t *testing.T) {
	way, note := lossOf(t, grantIn("shop", agent, rule("", "persistentvolumeclaims", "delete")), ordersDB(""))
	if way != "delete-volume" || !strings.Contains(note, "reclaim policy is not known") {
		t.Errorf("way = %q, note = %q", way, note)
	}
	db := []option{ordersDB(retained), workload("Deployment", "db", shopDB, nil, nil), mountsClaim("orders-db", kube.Mount{IsWritten: true}), grantIn("agents", agent, createPods)}
	for want, security := range map[string]option{
		"unless Pod Security forbids privileged pods in agents, whose labels are not known": func(*kube.Snapshot) {},
		"": podSecurity(false, "agents"),
	} {
		if way, note := lossOf(t, append(slices.Clone(db), security)...); way != "run-privileged" || note != want {
			t.Errorf("way = %q, note = %q, want %q", way, note, want)
		}
	}
	_, note = lossOf(t, workload("Deployment", "db", shopDB, nil, nil), mountsClaim("orders-db", kube.Mount{IsWritten: true}),
		grantIn("shop", agent, rule("", "pods/exec", "create")), ordersDB(retained))
	if note != "Deployment/shop/db mounts it" {
		t.Errorf("note = %q", note)
	}
}

func TestPaths_DataLossLooksAtEveryClaim(t *testing.T) {
	second := func(s *kube.Snapshot) {
		s.Volumes = &kube.Volumes{Claims: []kube.Claim{{Namespace: "crm", Name: "files", Reclaim: retained}}, Warnings: []string{"cannot list snapshots"}}
	}
	snap := snapshot(serviceAccount(agent, nil), grantIn("shop", agent, rule("", "persistentvolumeclaims", "delete")), second, ordersDB(deleted))
	report := mustPaths(t, snap, nil, PathOptions{Goal: GoalDataLoss})
	if want := []string{"pvc:crm/files", theClaim}; !slices.Equal(report.Goals, want) {
		t.Errorf("goals = %q, want %q", report.Goals, want)
	}
	if got := wayTexts(report.Paths); !slices.Equal(got, []string{agent.String() + ": delete-volume " + theClaim}) {
		t.Errorf("paths = %q", got)
	}
	if text := strings.Join(report.Warnings, "\n"); !strings.Contains(text, "cannot list snapshots") || !strings.Contains(text, "Velero") {
		t.Errorf("warnings = %q", report.Warnings)
	}
	for _, goal := range []string{"", GoalClusterAdmin} {
		if report := mustPaths(t, snap, nil, PathOptions{Goal: goal}); slices.Contains(report.Goals, theClaim) || len(report.Warnings) > 0 {
			t.Errorf("--to %q: goals = %q, warnings = %q", goal, report.Goals, report.Warnings)
		}
	}
	empty := mustPaths(t, snapshot(serviceAccount(agent, nil), func(s *kube.Snapshot) { s.Volumes = &kube.Volumes{} }), nil, PathOptions{Goal: GoalDataLoss})
	if len(empty.Goals) > 0 || !strings.Contains(strings.Join(empty.Warnings, "\n"), "no PersistentVolumeClaim") {
		t.Errorf("without a claim: %+v", empty)
	}
	for goal, want := range map[string]string{"pvc:shop/other": "no PersistentVolumeClaim shop/other", "pvc:shop": "pvc:<namespace>/<name>", "pvc:/x": "pvc:<namespace>/<name>"} {
		if _, err := Paths(snap, nil, PathOptions{Goal: goal}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", goal, err, want)
		}
	}
}

func TestComparePaths_SeesWhatPutsAVolumeAtRisk(t *testing.T) {
	backup := kube.Backup{Namespace: "shop", Name: "nightly", Content: "content-1"}
	claims := grantIn("shop", agent, rule("", "persistentvolumeclaims", "delete"))
	snapshots := grantIn("shop", agent, rule("snapshot.storage.k8s.io", "volumesnapshots", "delete"))
	base := serviceAccount(agent, nil)
	pod := workload("Pod", "new", agent, nil, nil)
	for _, tt := range []struct {
		name                string
		before, after, both *kube.Snapshot
		added, forPods      int
	}{
		{"nothing new", snapshot(base, claims, ordersDB(deleted)), snapshot(base, claims, ordersDB(deleted)), snapshot(base, claims, ordersDB(deleted)), 0, 0},
		{"the claim", snapshot(base, ordersDB(deleted)), snapshot(base, claims, ordersDB(deleted)), snapshot(base, claims, ordersDB(deleted)), 1, 0},
		{"the last snapshot", snapshot(base, claims, ordersDB(deleted, backup)), snapshot(base, claims, snapshots, ordersDB(deleted, backup)), snapshot(base, claims, snapshots, ordersDB(deleted, backup)), 1, 0},
		{"a volume that is no longer kept", snapshot(base, claims, ordersDB(retained)), snapshot(base, claims, ordersDB(deleted)), snapshot(base, claims, ordersDB(deleted)), 1, 0},
		{"a pod for who had the right", snapshot(base, claims, ordersDB(deleted)), snapshot(base, claims, pod, ordersDB(deleted)), snapshot(base, claims, pod, ordersDB(deleted)), 0, 1},
		{"a pod for who cannot destroy the snapshot", snapshot(base, claims, ordersDB(deleted, backup)), snapshot(base, claims, pod, ordersDB(deleted, backup)), snapshot(base, claims, pod, ordersDB(deleted, backup)), 0, 0},
	} {
		c, err := ComparePaths(tt.before, tt.after, tt.both, nil, PathOptions{Goal: GoalDataLoss})
		if err != nil {
			t.Fatal(err)
		}
		if len(c.Added) != tt.added || len(c.AddedForPods) != tt.forPods || len(c.Removed) > 0 {
			t.Errorf("%s: added = %q, for pods = %+v, removed = %q", tt.name, wayTexts(c.Added), c.AddedForPods, wayTexts(c.Removed))
		}
	}
}

// A privileged pod that runs already gets at the volumes of its node, whatever its ServiceAccount may do.
func TestComparePaths_ANewPrivilegedPodPutsTheVolumesOfItsNodeAtRisk(t *testing.T) {
	base := []option{serviceAccount(agent, nil), ordersDB(retained), workload("Deployment", "db", shopDB, nil, nil), mountsClaim("orders-db", kube.Mount{IsWritten: true}), workload("Pod", "old", agent, nil, nil)}
	before, after := snapshot(base...), snapshot(append(slices.Clone(base), workload("Pod", "new", agent, nil, nil), hostAccess)...)
	c, err := ComparePaths(before, after, after, nil, PathOptions{Goal: theClaim})
	if err != nil {
		t.Fatal(err)
	}
	if got := wayTexts(c.Added); !slices.Equal(got, []string{agent.String() + ": privileged-pod " + theClaim}) {
		t.Errorf("added = %q, for pods = %+v", got, c.AddedForPods)
	}
}

// Its ServiceAccount could destroy the claim before, but the pod gets no token of it: only the node is new to the pod.
func TestComparePaths_ANewPrivilegedPodWithoutATokenPutsTheVolumesOfItsNodeAtRisk(t *testing.T) {
	no := false
	base := []option{serviceAccount(agent, nil), ordersDB(deleted), grantIn("shop", agent, rule("", "persistentvolumeclaims", "delete")),
		workload("Deployment", "db", shopDB, nil, nil), mountsClaim("orders-db", kube.Mount{IsWritten: true})}
	before, after := snapshot(base...), snapshot(append(slices.Clone(base), workload("Pod", "new", agent, &no, nil), hostAccess)...)
	c, err := ComparePaths(before, after, after, nil, PathOptions{Goal: theClaim})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Added) > 0 || len(c.AddedForPods) != 1 || c.AddedForPods[0].Steps[0].Kind != privilegedPodStep {
		t.Errorf("added = %q, for pods = %+v, want the way over the node", wayTexts(c.Added), c.AddedForPods)
	}
}

// A right in the whole cluster is worth no less than the same one in the namespace.
func TestPaths_ACommandInAPrivilegedPodGetsAtTheVolumesOfItsNode(t *testing.T) {
	base := []option{ordersDB(retained), podSecurity(true, "shop"), workload("Deployment", "db", shopDB, nil, nil), mountsClaim("orders-db", kube.Mount{IsReadOnly: true}),
		workload("DaemonSet", "agent", account("shop", "node"), nil, nil), hostAccess}
	for name, grant := range map[string]option{
		"in the namespace":         grantIn("shop", agent, rule("", "pods/exec", "create")),
		"in the cluster":           clusterGrant(agent, rule("", "pods/exec", "create")),
		"in the cluster, this pod": clusterGrant(agent, rule("", "pods/exec", "create", "agent-x7k")),
	} {
		if way, note := lossOf(t, append(slices.Clone(base), grant)...); way != "exec-into" || !strings.Contains(note, "DaemonSet/shop/agent") || !strings.Contains(note, sameNodeAsVolume) {
			t.Errorf("%s: way = %q, note = %q", name, way, note)
		}
	}
	for name, grant := range map[string]option{
		"another pod":                       clusterGrant(agent, rule("", "pods/exec", "create", "web-x7k")),
		"a change that Pod Security checks": clusterGrant(agent, rule("", "pods", "patch")),
	} {
		if way, _ := lossOf(t, append(slices.Clone(base), grant)...); way != "" {
			t.Errorf("%s: way = %q", name, way)
		}
	}
}

// Another pod that writes to the claim does not matter to somebody who gets only into one that reads it.
func TestPaths_ANamedPodThatOnlyReadsAVolume(t *testing.T) {
	base := []option{ordersDB(retained), podSecurity(true, "shop"), workload("Pod", "writer", shopDB, nil, nil), mountsClaim("orders-db", kube.Mount{IsWritten: true}),
		workload("Pod", "reader", shopDB, nil, nil), mountsClaim("orders-db", kube.Mount{IsReadOnly: true})}
	if way, note := lossOf(t, append(slices.Clone(base), grantIn("shop", agent, rule("", "pods/exec", "create", "reader")))...); way != "" {
		t.Errorf("into the reader: way = %q, note = %q", way, note)
	}
	if way, note := lossOf(t, append(slices.Clone(base), grantIn("shop", agent, rule("", "*", "get", "writer")))...); way != "exec-into" || note != "Pod/shop/writer mounts it" {
		t.Errorf("into the writer: way = %q, note = %q", way, note)
	}
}

// Whoever writes a manifest can do in its pods what they like, with or without a token.
func TestComparePaths_ANewPodThatWritesToAVolume(t *testing.T) {
	no := false
	backup := kube.Backup{Namespace: "shop", Name: "nightly", Content: "content-1"}
	job := func(mount kube.Mount) option {
		return func(s *kube.Snapshot) {
			workload("Job", "wipe", shopDB, &no, nil)(s)
			mountsClaim("orders-db", mount)(s)
		}
	}
	writes := job(kube.Mount{IsWritten: true})
	for _, tt := range []struct {
		name          string
		before, after []option
		want          int
	}{
		{"a new one", []option{ordersDB(retained)}, []option{ordersDB(retained), writes}, 1},
		{"one that reads", []option{ordersDB(retained)}, []option{ordersDB(retained), job(kube.Mount{})}, 0},
		{"one that was there", []option{ordersDB(retained), writes}, []option{ordersDB(retained), writes}, 0},
		{"one that only read before", []option{ordersDB(retained), job(kube.Mount{})}, []option{ordersDB(retained), writes}, 1},
		{"with a snapshot", []option{ordersDB(retained, backup)}, []option{ordersDB(retained, backup), writes}, 0},
	} {
		c, err := ComparePaths(snapshot(tt.before...), snapshot(tt.after...), snapshot(tt.after...), nil, PathOptions{Goal: GoalDataLoss})
		if err != nil {
			t.Fatal(err)
		}
		if len(c.Added) > 0 || len(c.AddedForPods) != tt.want {
			t.Errorf("%s: added = %q, for pods = %+v, want %d", tt.name, wayTexts(c.Added), c.AddedForPods, tt.want)
		}
		if len(c.AddedForPods) == 1 && (c.AddedForPods[0].Steps[0].Kind != mountVolumeStep || !strings.Contains(c.AddedForPods[0].Steps[0].Evidence.Summary, "Job/shop/wipe")) {
			t.Errorf("%s: steps = %+v", tt.name, c.AddedForPods[0].Steps)
		}
	}
}

// A StatefulSet deletes the claims that it made, not another one that its pods mount.
func TestPaths_AStatefulSetDoesNotDeleteTheClaimOfAnother(t *testing.T) {
	set := func(s *kube.Snapshot) {
		workload("StatefulSet", "web", shopDB, nil, nil)(s)
		mountsClaim("orders-db", kube.Mount{IsWritten: true})(s)
		w := &s.Workloads[len(s.Workloads)-1]
		w.DeletesClaims, w.ClaimTemplates = true, map[string]kube.Mount{"data": {}}
	}
	if way, _ := lossOf(t, ordersDB(deleted), set, grantIn("shop", agent, rule("apps", "statefulsets", "delete"))); way != "" {
		t.Errorf("way = %q", way)
	}
}

func TestPaths_NamesTheNamespaceOfThePodWhoseLabelsAreNotKnown(t *testing.T) {
	_, note := lossOf(t, ordersDB(retained), workload("Deployment", "db", shopDB, nil, nil), mountsClaim("orders-db", kube.Mount{IsReadOnly: true}),
		workload("DaemonSet", "agent", account("shop", "node"), nil, nil), hostAccess, clusterGrant(agent, rule("", "pods", "patch")))
	if !strings.Contains(note, "forbids privileged pods in shop, whose labels are not known") {
		t.Errorf("note = %q", note)
	}
}

// Of two ways of the same length, the one that depends on nothing is shown.
func TestPaths_PrefersTheCertainWayToLoseAVolume(t *testing.T) {
	way, note := lossOf(t, ordersDB(retained), podSecurity(false, "shop"), workload("Deployment", "db", shopDB, nil, nil), mountsClaim("orders-db", kube.Mount{IsReadOnly: true}),
		workload("DaemonSet", "agent", account("shop", "node"), nil, nil), hostAccess,
		grantIn("shop", agent, rule("", "pods/exec", "create")), clusterGrant(agent, rule("", "persistentvolumes", "patch")))
	if way != "change-volume" || note != "" {
		t.Errorf("way = %q, note = %q", way, note)
	}
}

// What only one pod of a StatefulSet can write to is lost through a command in that one.
func TestPaths_AClaimOfOnePodOfAStatefulSet(t *testing.T) {
	set := func(s *kube.Snapshot) {
		s.Volumes = &kube.Volumes{Claims: []kube.Claim{{Namespace: "shop", Name: "data-db-0", Reclaim: retained}}}
		workload("StatefulSet", "db", shopDB, nil, nil)(s)
		w := &s.Workloads[len(s.Workloads)-1]
		w.ClaimTemplates, w.Claims = map[string]kube.Mount{"data": {}}, map[string]kube.Mount{"data-db-0": {IsWritten: true}}
	}
	for pod, want := range map[string]int{"db-0": 1, "db-1": 0} {
		snap := snapshot(serviceAccount(agent, nil), set, podSecurity(true, "shop"), grantIn("shop", agent, rule("", "pods/exec", "create", pod)))
		if got := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalDataLoss}).Paths; len(got) != want {
			t.Errorf("into %s: %d paths, want %d", pod, len(got), want)
		}
	}
}

// Without a token, a pod can destroy nothing but what it mounts.
func TestComparePaths_ANewPodWithoutATokenDoesNotDestroyTheSnapshot(t *testing.T) {
	yes, no := true, false
	base := []option{serviceAccount(shopDB, nil), ordersDB(retained, kube.Backup{Namespace: "shop", Name: "nightly", Content: "content-1"}),
		grantIn("shop", shopDB, rule("snapshot.storage.k8s.io", "volumesnapshots", "delete"))}
	for _, tt := range []struct {
		automount *bool
		want      int
	}{{&no, 0}, {&yes, 1}} {
		after := snapshot(append(slices.Clone(base), workload("Job", "wipe", shopDB, tt.automount, nil), mountsClaim("orders-db", kube.Mount{IsWritten: true}))...)
		c, err := ComparePaths(snapshot(base...), after, after, nil, PathOptions{Goal: theClaim})
		if err != nil {
			t.Fatal(err)
		}
		if len(c.Added) > 0 || len(c.AddedForPods) != tt.want {
			t.Errorf("token = %t: added = %q, for pods = %+v, want %d", *tt.automount, wayTexts(c.Added), c.AddedForPods, tt.want)
		}
	}
}

// A new object can name the disk or the stored snapshot of another one, and take it along when it goes.
func TestPaths_ANewObjectForTheSameDisk(t *testing.T) {
	kept := kube.Backup{Namespace: "shop", Name: "nightly", Content: "content-1", IsKept: true}
	makes := func(group, resource string, names ...string) option {
		return clusterGrant(agent, rule(group, resource, "create", names...))
	}
	const snapshots = "snapshot.storage.k8s.io"
	for _, tt := range []struct {
		name string
		opts []option
		want string
	}{
		{"a volume", []option{ordersDB(retained), makes("", "persistentvolumes")}, "change-volume"},
		{"a volume, but no create has a name", []option{ordersDB(retained), makes("", "persistentvolumes", "disk")}, ""},
		{"a volume of that name with server-side apply", []option{ordersDB(retained), clusterGrant(agent, rule("", "persistentvolumes", "create,patch", "new"))}, "change-volume"},
		{"a volume, but not its snapshot", []option{ordersDB(retained, kept), makes("", "persistentvolumes")}, ""},
		{"a volume and a snapshot", []option{ordersDB(retained, kept), makes("", "persistentvolumes"), makes(snapshots, "volumesnapshotcontents")}, "change-volume"},
	} {
		if way, _ := lossOf(t, tt.opts...); way != tt.want {
			t.Errorf("%s: way = %q, want %q", tt.name, way, tt.want)
		}
	}
}

func TestComparePaths_ANewPodThatWritesToAVolumeOnlyAsItStarts(t *testing.T) {
	no := false
	after := snapshot(ordersDB(retained), workload("Job", "wipe", shopDB, &no, nil), mountsClaim("orders-db", kube.Mount{IsWrittenByInit: true}))
	c, err := ComparePaths(snapshot(ordersDB(retained)), after, after, nil, PathOptions{Goal: theClaim})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.AddedForPods) != 1 {
		t.Errorf("for pods = %+v, want the Job", c.AddedForPods)
	}
	// Nobody gets into a container that is over.
	if way, _ := lossOf(t, ordersDB(retained), workload("Pod", "db", shopDB, nil, nil), mountsClaim("orders-db", kube.Mount{IsWrittenByInit: true}), grantIn("shop", agent, rule("", "pods/exec", "create"))); way != "" {
		t.Errorf("exec: way = %q", way)
	}
}

// The data of a claim is lost through every other claim on the same disk.
func TestPaths_AnotherClaimOnTheSameDisk(t *testing.T) {
	base := func(s *kube.Snapshot) {
		s.Volumes = &kube.Volumes{
			Claims: []kube.Claim{{Namespace: "shop", Name: "orders-db", Volumes: []string{"disk", "alias"}, Reclaim: retained, SameDisk: [][2]string{{"evil", "copy"}}}},
			Others: []kube.Claim{{Namespace: "evil", Name: "copy", Volumes: []string{"alias", "disk"}, Reclaim: deleted, SameDisk: [][2]string{{"shop", "orders-db"}}}},
		}
	}
	for want, grant := range map[string]option{
		"delete-volume": grantIn("evil", agent, rule("", "persistentvolumeclaims", "delete")),
		"mount-volume":  grantIn("evil", agent, rule("", "pods", "create")),
		"change-volume": clusterGrant(agent, rule("", "persistentvolumes", "patch", "alias")),
	} {
		if way, note := lossOf(t, base, podSecurity(true, "evil"), grant); way != want || note != "on the same disk as evil/copy" {
			t.Errorf("way = %q, note = %q, want %s", way, note, want)
		}
	}
	if way, _ := lossOf(t, base, podSecurity(true, "evil"), grantIn("other", agent, rule("", "persistentvolumeclaims", "delete"))); way != "" {
		t.Errorf("in another namespace: way = %q", way)
	}

	no := false
	after := snapshot(base, workload("Job", "wipe", account("evil", "default"), &no, nil), mountsClaim("copy", kube.Mount{IsWritten: true}))
	c, err := ComparePaths(snapshot(ordersDB(retained)), after, after, nil, PathOptions{Goal: GoalDataLoss})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.AddedForPods) != 1 || c.AddedForPods[0].Goal != theClaim {
		t.Errorf("a pod that writes to the other claim: %+v", c.AddedForPods)
	}
}

func TestPaths_AnotherObjectForTheSameStoredSnapshot(t *testing.T) {
	backup := kube.Backup{Namespace: "shop", Name: "nightly", Content: "content-1", IsKept: true, Aliases: []kube.Backup{{Namespace: "evil", Name: "copy", Content: "content-2"}}}
	for namespace, want := range map[string]string{"evil": "delete-volume", "shop": ""} {
		way, _ := lossOf(t, ordersDB(deleted, backup), grantIn("shop", agent, rule("", "persistentvolumeclaims", "delete")),
			grantIn(namespace, agent, rule("snapshot.storage.k8s.io", "volumesnapshots", "delete")))
		if way != want {
			t.Errorf("snapshots in %s: way = %q, want %q", namespace, way, want)
		}
	}
}
