package audit

import (
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

var theVelero = account("velero", "velero")

// veleroServerAs is a Velero server that runs as this account.
func veleroServerAs(s Subject) option {
	return func(snap *kube.Snapshot) {
		workload("Deployment", "velero", s, nil, nil)(snap)
		snap.Workloads[len(snap.Workloads)-1].IsVelero = true
	}
}

// Velero runs the commands of a Backup and the pods of a Restore with its own permissions, so whoever may write one acts as
// Velero does.
func TestPaths_AVeleroHookRunsWithThePermissionsOfVelero(t *testing.T) {
	const viaVelero = "velero-hook ServiceAccount/velero/velero > full-control cluster-admin"
	server := []option{veleroServerAs(theVelero), clusterGrant(theVelero, everything)}
	in := func(namespace, resources, verbs string, names ...string) option {
		return grantIn(namespace, agent, rule("velero.io", resources, verbs, names...))
	}
	for _, tt := range []struct {
		name  string
		grant option
		want  string
	}{
		{"a new Backup", in("velero", "backups", "create"), viaVelero},
		{"a Backup to change", in("velero", "backups", "patch", "old"), viaVelero},
		{"a new Restore", in("velero", "restores", "create"), viaVelero},
		{"a new Schedule", in("velero", "schedules", "create"), viaVelero},
		{"a Schedule to change", in("velero", "schedules", "update"), viaVelero},
		{"every type of Velero", in("velero", "*", "*"), viaVelero},
		{"Backups in every namespace", clusterGrant(agent, rule("velero.io", "backups", "create")), viaVelero},
		{"reading them", in("velero", "backups,restores,schedules", "get,list,watch"), ""},
		{"deleting them", in("velero", "backups,restores,schedules", "delete"), ""},
		{"a request to delete a backup", in("velero", "deletebackuprequests", "create"), ""},
		{"a Backup where there is no Velero", in("shop", "backups", "create"), ""},
		{"a Backup of somebody else", grantIn("velero", agent, rule("other.io", "backups", "create")), ""},
	} {
		// Another account of the cluster that may do everything is no Velero.
		snap := snapshot(append(slices.Clone(server), serviceAccount(agent, nil), tt.grant,
			workload("Deployment", "argocd", account("argocd", "controller"), nil, nil), clusterGrant(account("argocd", "controller"), everything))...)
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
		if got := route(report, agent, GoalClusterAdmin); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// A server with fewer permissions leads to less. Its account is on the way, with a note where that is more than a hook gets.
func TestPaths_AVeleroHookReachesOnlyWhatVeleroMay(t *testing.T) {
	const toVelero, limited = "velero-hook ServiceAccount/velero/velero", "only its steps into pods"
	shop, ops := account("shop", "web"), account("ops", "admin")
	backups, restores := rule("velero.io", "backups", "create"), rule("velero.io", "restores", "create")
	exec := rule("", "pods/exec", "create")
	for _, tt := range []struct {
		name      string
		grants    []option
		goal      string
		want      string
		isLimited bool
	}{
		{"into its own pod", []option{grantIn("velero", theVelero, exec), grantIn("velero", agent, backups)}, "velero/velero", toVelero, false},
		{"into every pod", []option{clusterGrant(theVelero, exec), grantIn("velero", agent, backups)}, "shop/web", toVelero + " > exec-into ServiceAccount/shop/web", false},
		{"into the pods of one other namespace", []option{grantIn("shop", theVelero, exec), grantIn("velero", agent, backups)}, "shop/web", toVelero + " > exec-into ServiceAccount/shop/web", true},
		{"with full control of one other namespace", []option{grantIn("shop", theVelero, everything), grantIn("velero", agent, backups)}, "shop/web", toVelero + " > full-control ServiceAccount/shop/web", true},
		{"but not into those of a third", []option{grantIn("shop", theVelero, exec), grantIn("velero", agent, backups)}, "ops/admin", "", false},
		{"nowhere without exec", []option{clusterGrant(theVelero, rule("", "pods", "get,list,create")), grantIn("velero", agent, backups)}, "shop/web", "", false},
		{"a Restore needs pods instead", []option{grantIn("shop", theVelero, createPods), grantIn("velero", agent, restores)}, "shop/web", toVelero + " > run-as ServiceAccount/shop/web", true},
		{"and not exec", []option{clusterGrant(theVelero, exec), grantIn("velero", agent, restores)}, "shop/web", "", false},
		{"a pod of a Restore mounts Secrets", []option{grantIn("kube-system", theVelero, createPods), grantIn("velero", agent, restores)}, GoalSecrets, toVelero + " > run-as secrets", true},
	} {
		snap := snapshot(append(slices.Clone(tt.grants), serviceAccount(agent, nil), veleroServerAs(theVelero),
			workload("Deployment", "web", shop, nil, nil), workload("Deployment", "ops", ops, nil, nil))...)
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: tt.goal})
		goal := tt.goal
		if goal != GoalSecrets {
			goal = "ServiceAccount/" + goal
		}
		if got := route(report, agent, goal); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
			continue
		}
		if tt.want != "" && strings.Contains(report.Paths[0].Steps[0].Note, limited) != tt.isLimited {
			t.Errorf("%s: note = %q, limited = %t", tt.name, report.Paths[0].Steps[0].Note, tt.isLimited)
		}
	}
}

// Of several steps to the account of Velero, the one that gets all of its permissions counts.
func TestPaths_TakesTheVeleroHookThatReachesMost(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), veleroServerAs(theVelero), clusterGrant(theVelero, createPods), grantIn("shop", theVelero, rule("", "pods/exec", "create")),
		grantIn("velero", agent, rule("velero.io", "backups,restores", "create")))
	report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: "velero/velero"})
	if len(report.Paths) != 1 || !strings.HasSuffix(report.Paths[0].Steps[0].Note, restoreHookNote) {
		t.Errorf("paths = %+v, want the Restore, without a limit", report.Paths)
	}
}

func TestPaths_SaysHowAVeleroHookWorks(t *testing.T) {
	const again = "runs again"
	of := func(resource, verbs string, names ...string) option {
		return grantIn("velero", agent, rule("velero.io", resource, verbs, names...))
	}
	for _, tt := range []struct {
		name    string
		grants  []option
		want    string
		isAgain bool
	}{
		{"a new Backup", []option{of("backups", "create")}, "Velero runs the commands that a Backup names", false},
		{"a Backup to change", []option{of("backups", "patch")}, "Velero runs the commands that a Backup names", true},
		{"both", []option{of("backups", "create,patch")}, "Velero runs the commands that a Backup names", false},
		{"a new one by server-side apply", []option{of("backups", "create,patch", "x")}, "Velero runs the commands that a Backup names", false},
		{"a new Restore", []option{of("restores", "create")}, "Velero starts the pods of a Restore", false},
		{"a Restore to change", []option{of("restores", "update")}, "Velero starts the pods of a Restore", true},
		{"a Schedule to change", []option{of("schedules", "patch")}, "if there is one to change", false},
		{"a new Schedule", []option{of("schedules", "create,patch")}, "they name, with its own permissions", false},
		{"what needs no luck comes first", []option{of("backups", "patch"), of("schedules", "patch"), of("restores", "create")}, "Velero starts the pods of a Restore", false},
	} {
		snap := snapshot(append(tt.grants, serviceAccount(agent, nil), veleroServerAs(theVelero), clusterGrant(theVelero, everything))...)
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
		if len(report.Paths) != 1 {
			t.Errorf("%s: %d paths", tt.name, len(report.Paths))
			continue
		}
		if note := report.Paths[0].Steps[0].Note; !strings.Contains(note, tt.want) || strings.Contains(note, again) != tt.isAgain {
			t.Errorf("%s: note = %q, want %q and that it runs again: %t", tt.name, note, tt.want, tt.isAgain)
		}
	}
}

// Without a server in the input, nobody can say what the hooks reach. That is a warning.
func TestPaths_WarnsWhenNoVeleroServerIsKnown(t *testing.T) {
	backups := rule("velero.io", "backups", "create")
	other := account("ci", "backup")
	for _, tt := range []struct {
		name  string
		opts  []option
		wants string // "" for no warning
	}{
		{"one", []option{grantIn("velero", agent, backups)}, "ServiceAccount/agents/ai-agent can write Backups, Restores or Schedules of Velero in namespace velero, but the input has no running Velero server there"},
		{"two", []option{grantIn("velero", agent, backups), grantIn("velero", other, backups), serviceAccount(other, nil)}, "ServiceAccount/agents/ai-agent and 1 more can write"},
		{"in every namespace", []option{clusterGrant(agent, backups)}, "of Velero in every namespace, but the input has no running Velero server"},
		{"any group with that type", []option{grantIn("velero", agent, rule("*", "backups", "create"))}, "in namespace velero"},
		{"all types of that group", []option{grantIn("velero", agent, rule("velero.io", "*", "*"))}, "in namespace velero"},
		{"a group, and not each of its members", []option{grantIn("velero", group("system:serviceaccounts:agents"), backups)}, "Group/system:serviceaccounts:agents can write"},
		{"reading", []option{grantIn("velero", agent, rule("velero.io", "backups", "get"))}, ""},
		{"nobody names Velero", []option{clusterGrant(agent, rule("*", "*", "create"))}, ""},
		{"a second one that is not known", []option{grantIn("dr", agent, backups), veleroServerAs(theVelero)}, "in namespace dr"},
		{"in every namespace, with a server in one", []option{clusterGrant(agent, backups), veleroServerAs(theVelero)}, ""},
		{"with the server there", []option{grantIn("velero", agent, backups), veleroServerAs(theVelero)}, ""},
	} {
		report := mustPaths(t, snapshot(append(tt.opts, serviceAccount(agent, nil))...), nil, PathOptions{Goal: GoalClusterAdmin})
		got := strings.Join(report.Warnings, "\n")
		if strings.Contains(got, "Velero server") != (tt.wants != "") || !strings.Contains(got, tt.wants) {
			t.Errorf("%s: warnings = %q, want %q", tt.name, got, tt.wants)
		}
	}
}

// Whoever acts as Velero can lose every claim, also without a permission on claims.
func TestPaths_AVeleroHookCanLoseData(t *testing.T) {
	way, _ := lossOf(t, veleroServerAs(theVelero), clusterGrant(theVelero, everything), grantIn("velero", agent, rule("velero.io", "backups", "create")), ordersDB(deleted))
	if !strings.HasPrefix(way, "velero-hook") {
		t.Errorf("way = %q", way)
	}
	// A server that may do that only in the namespace of the claim gets at the data there: over a pod that writes to it, or over
	// a new pod that mounts it.
	server := []option{workload("Deployment", "db", shopDB, nil, nil), mountsClaim("orders-db", kube.Mount{IsWritten: true}), veleroServerAs(theVelero), ordersDB(corev1.PersistentVolumeReclaimRetain)}
	for resource, allowed := range map[string]rbacv1.PolicyRule{"backups": rule("", "pods/exec", "create"), "restores": createPods} {
		way, _ := lossOf(t, append(slices.Clone(server), grantIn("shop", theVelero, allowed), grantIn("velero", agent, rule("velero.io", resource, "create")))...)
		if want := map[string]string{"backups": "velero-hook, exec-into", "restores": "velero-hook, mount-volume"}[resource]; way != want {
			t.Errorf("%s, only in the namespace of the claim: way = %q, want %q", resource, way, want)
		}
	}
}
