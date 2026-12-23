package audit

import (
	"errors"
	"slices"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

func mustCompare(t *testing.T, before, after *kube.Snapshot, opts PathOptions) *PathChanges {
	t.Helper()
	changes, err := ComparePaths(before, after, nil, opts)
	if err != nil {
		t.Fatalf("ComparePaths() error = %v", err)
	}
	return changes
}

func ends(paths []Path) []string {
	out := make([]string, 0, len(paths))
	for i := range paths {
		out = append(out, paths[i].From.String()+" > "+paths[i].Goal)
	}
	return out
}

func TestComparePaths_TellsWhoReachesAGoalOnlyBeforeOrOnlyAfter(t *testing.T) {
	admin := account("ops", "admin")
	base := []option{clusterGrant(admin, everything)}
	open := append(slices.Clone(base), grantIn("ops", agent, createPods))
	otherWay := append(slices.Clone(base), grantIn("ops", agent, rule("", "pods/exec", "create")))
	toAdmin := PathOptions{Goal: GoalClusterAdmin}
	reached := []string{agent.String() + " > " + GoalClusterAdmin}
	for _, tt := range []struct {
		name           string
		before, after  []option
		opts           PathOptions
		added, removed []string
	}{
		{"added, by a subject that is new", base, open, toAdmin, reached, []string{}},
		{"removed, with the last binding of the subject", open, base, toAdmin, []string{}, reached},
		{"another way to the same goal", open, otherWay, toAdmin, []string{}, []string{}},
		{"nothing", open, open, PathOptions{}, []string{}, []string{}},
		{"every goal", base, open, PathOptions{}, []string{agent.String() + " > cluster-admin", agent.String() + " > secrets"}, []string{}},
		{"from a subject that is new", base, open, PathOptions{From: &agent, Goal: GoalClusterAdmin}, reached, []string{}},
		{"from a subject that is gone", open, base, PathOptions{From: &agent, Goal: GoalClusterAdmin}, []string{}, reached},
		{"to a subject that is new", nil, []option{grantIn("ops", agent, createPods), serviceAccount(admin, nil)}, PathOptions{Goal: "ops/admin"},
			[]string{agent.String() + " > " + admin.String()}, []string{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			changes := mustCompare(t, snapshot(tt.before...), snapshot(tt.after...), tt.opts)
			if added, removed := ends(changes.Added), ends(changes.Removed); !slices.Equal(added, tt.added) || !slices.Equal(removed, tt.removed) {
				t.Errorf("added = %v, removed = %v, want %v and %v", added, removed, tt.added, tt.removed)
			}
		})
	}
}

func TestComparePaths_FailsWhenNeitherSideHasTheSubject(t *testing.T) {
	snap := snapshot(clusterGrant(agent, everything))
	for _, opts := range []PathOptions{{From: &Subject{Kind: KindUser, Name: "nobody"}}, {Goal: "user:nobody"}} {
		if _, err := ComparePaths(snap, snap, nil, opts); !errors.Is(err, ErrSubjectNotFound) {
			t.Errorf("%+v: error = %v, want ErrSubjectNotFound", opts, err)
		}
	}
	if _, err := ComparePaths(snap, snap, nil, PathOptions{Goal: "root"}); err == nil {
		t.Error("an unknown goal is no error")
	}
}

// Paths leaves the components of Kubernetes out. A change could hide behind one of them.
func TestComparePaths_LooksAtTheComponentsOfKubernetesToo(t *testing.T) {
	component, controller := user("system:kube-thing"), account("kube-system", "thing-controller")
	labelled := func(s *kube.Snapshot) {
		s.ClusterRoleBindings[len(s.ClusterRoleBindings)-1].Labels = map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"}
	}
	privileged := func(s *kube.Snapshot) {
		s.Workloads = append(s.Workloads, kube.Workload{
			Ref: kube.ObjectRef{Kind: "DaemonSet", Namespace: "kube-system", Name: "new"}, ServiceAccount: controller.Name, HostAccess: "container c is privileged",
		})
	}
	readsPods := rule("", "pods", "get")
	base := []option{
		clusterGrant(component, readsPods), labelled, serviceAccount(controller, nil),
		clusterGrant(account("ops", "admin"), everything), serviceAccount(account("ops", "admin"), nil),
		func(s *kube.Snapshot) {
			s.Workloads = append(s.Workloads, kube.Workload{Ref: kube.ObjectRef{Kind: "Pod", Namespace: "ops", Name: "admin"}, ServiceAccount: "admin"})
		},
	}
	with := func(more ...option) *kube.Snapshot { return snapshot(append(slices.Clone(base), more...)...) }
	powerfulRole := func(s *kube.Snapshot) { s.ClusterRoles[0].Rules = []rbacv1.PolicyRule{everything} }
	for _, tt := range []struct {
		name          string
		before, after *kube.Snapshot
		added         []string
		removed       []string
	}{
		{"nothing", with(), with(), []string{}, []string{}},
		{"its role", with(), with(powerfulRole), []string{component.String() + " > cluster-admin"}, []string{}},
		{"its role, back", with(powerfulRole), with(), []string{}, []string{component.String() + " > cluster-admin"}},
		{"a pod that runs as it", with(), with(privileged), []string{controller.String() + " > cluster-admin"}, []string{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := mustCompare(t, tt.before, tt.after, PathOptions{Goal: GoalClusterAdmin})
			if added, removed := ends(c.Added), ends(c.Removed); !slices.Equal(added, tt.added) || !slices.Equal(removed, tt.removed) {
				t.Errorf("added = %v, removed = %v, want %v and %v", added, removed, tt.added, tt.removed)
			}
		})
	}
}

// Users and groups are no objects: they are there, with what their groups have, also when no binding names them.
func TestComparePaths_ANameInABindingMakesNoNewUser(t *testing.T) {
	alice, bob := user("alice"), user("bob")
	everybody := clusterGrant(group("system:authenticated"), rule("", "secrets", "get"))
	view := func(s Subject) *kube.Snapshot { return snapshot(everybody, clusterGrant(s, rule("", "pods", "get"))) }
	for _, opts := range []PathOptions{{}, {From: &alice}, {From: &bob}} {
		if c := mustCompare(t, view(alice), view(bob), opts); len(c.Added)+len(c.Removed) != 0 {
			t.Errorf("%+v: added = %v, removed = %v, want none", opts, ends(c.Added), ends(c.Removed))
		}
	}
}
