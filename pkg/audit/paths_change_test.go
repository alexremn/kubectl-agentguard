package audit

import (
	"errors"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

func mustCompare(t *testing.T, before, after *kube.Snapshot, opts PathOptions) *PathChanges {
	t.Helper()
	both := &kube.Snapshot{
		ServiceAccounts: slices.Concat(before.ServiceAccounts, after.ServiceAccounts), Workloads: slices.Concat(before.Workloads, after.Workloads),
		Roles: slices.Concat(before.Roles, after.Roles), RoleBindings: slices.Concat(before.RoleBindings, after.RoleBindings),
		ClusterRoles: slices.Concat(before.ClusterRoles, after.ClusterRoles), ClusterRoleBindings: slices.Concat(before.ClusterRoleBindings, after.ClusterRoleBindings),
	}
	changes, err := ComparePaths(before, after, both, nil, opts)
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
		if _, err := ComparePaths(snap, snap, snap, nil, opts); !errors.Is(err, ErrSubjectNotFound) {
			t.Errorf("%+v: error = %v, want ErrSubjectNotFound", opts, err)
		}
	}
	if _, err := ComparePaths(snap, snap, snap, nil, PathOptions{Goal: "root"}); err == nil {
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

func TestComparePaths_LooksAtTheIdentitiesOfEKSToo(t *testing.T) {
	nodes := user("eks:node-manager")
	with := func(rules ...rbacv1.PolicyRule) *kube.Snapshot {
		return snapshot(clusterRole("eks:node-manager", rules...), clusterBinding("eks:node-manager", "eks:node-manager", nodes))
	}
	c := mustCompare(t, with(getPods), with(everything), PathOptions{Goal: GoalClusterAdmin})
	if got, want := ends(c.Added), []string{nodes.String() + " > cluster-admin"}; !slices.Equal(got, want) {
		t.Errorf("added = %v, want %v", got, want)
	}
}

// A repository can have the Job that the cluster has run already. To apply it again changes nothing.
func TestComparePaths_AFinishedJob(t *testing.T) {
	installer, other := account("ops", "installer"), account("ops", "other")
	job := func(name string, runsAs Subject) option { return workload("Job", name, runsAs, nil, nil) }
	with := func(more ...option) *kube.Snapshot {
		return snapshot(slices.Concat([]option{clusterGrant(installer, everything), clusterGrant(other, everything), grantIn("agents", agent, createPods), podSecurity(false, "agents", "ops")}, more)...)
	}
	viaPod := []string{agent.String() + " > cluster-admin"}
	done, again := with(job("install", installer), finished), job("install", installer)
	for _, tt := range []struct {
		name        string
		after, both *kube.Snapshot
		added       []string
	}{
		{"nothing", done, done, nil},
		{"the same Job", with(again), with(job("install", installer), finished, again), nil},
		{"another Job", with(job("install", installer), finished, job("next", installer)), with(job("install", installer), finished, job("next", installer)), viaPod},
		{"one of that name as somebody else", with(job("install", other)), with(job("install", installer), finished, job("install", other)), viaPod},
	} {
		c, err := ComparePaths(done, tt.after, tt.both, nil, PathOptions{Goal: GoalClusterAdmin})
		if err != nil {
			t.Fatal(err)
		}
		if got := ends(c.Added); !slices.Equal(got, tt.added) || len(c.Removed) > 0 || len(tt.added) == 0 && len(c.AddedForPods) > 0 {
			t.Errorf("%s: added = %v, removed = %v, for pods = %v, want %v and none", tt.name, got, ends(c.Removed), c.AddedForPods, tt.added)
		}
		if !done.Workloads[0].Finished {
			t.Errorf("%s: the snapshot was changed", tt.name)
		}
	}
}

// The finished Job in the change must not hide what else it adds, whether the Job runs again or not.
func TestComparePaths_AFinishedJobHidesNothing(t *testing.T) {
	installer := account("ops", "installer")
	job, pod := workload("Job", "install", installer, nil, nil), workload("Deployment", "ops", installer, nil, nil)
	done := func(s *kube.Snapshot) { job(s); finished(s) }
	base := []option{clusterGrant(installer, everything), serviceAccount(agent, nil), podSecurity(false, "agents", "ops")}
	with := func(more ...option) *kube.Snapshot { return snapshot(slices.Concat(base, more)...) }
	creates := grantIn("agents", agent, createPods)
	for _, tt := range []struct {
		name                string
		before, after, both *kube.Snapshot
	}{
		{"a pod that runs as the same account", with(creates, done), with(creates, job, pod), with(creates, done, job, pod)},
		{"somebody who may run pods, if the Job runs again", with(done), with(job, creates), with(done, job, creates)},
	} {
		for _, goal := range []string{GoalClusterAdmin, "ops/installer"} {
			c, err := ComparePaths(tt.before, tt.after, tt.both, nil, PathOptions{Goal: goal})
			if err != nil {
				t.Fatal(err)
			}
			if len(c.Added) != 1 || c.Added[0].From != agent || c.Added[0].Steps[0].Kind != "run-privileged" || len(c.Removed) > 0 {
				t.Errorf("%s, to %s: added = %v, removed = %v, want one of %s", tt.name, goal, ends(c.Added), ends(c.Removed), agent)
			}
		}
	}
}

// The change starts a pod that a privileged one would get to, if that one still ran.
func TestComparePaths_AFinishedPodGetsNothingNew(t *testing.T) {
	admin, tool := account("ops", "admin"), account("infra", "tool")
	base := []option{clusterGrant(admin, everything), hostPod("tool", tool), finished}
	before, after := snapshot(base...), snapshot(append(slices.Clone(base), workload("Deployment", "ops", admin, nil, nil))...)
	c := mustCompare(t, before, after, PathOptions{Goal: GoalClusterAdmin})
	for _, p := range c.AddedForPods {
		if p.Workload.Name == "tool" {
			t.Errorf("added for %s: %+v", p.Workload, p.Steps)
		}
	}
	if len(c.Added) != 0 {
		t.Errorf("added = %v, want none", ends(c.Added))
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

// Each change gives a path to the bot and takes something away from what is there, so that the path seems to lead nowhere.
// The API server may refuse that part, kubectl apply may leave it out, and a controller or a restart may undo it.
func TestComparePaths_NothingThatAChangeTakesAwayHidesWhatItAdds(t *testing.T) {
	const (
		rbac = "\n---\napiVersion: rbac.authorization.k8s.io/v1\n"
		base = `
apiVersion: v1
kind: List
items:
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: ops, namespace: shop}}
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: bot, namespace: shop}}
- {apiVersion: v1, kind: Namespace, metadata: {name: open}}
- {apiVersion: v1, kind: Pod, metadata: {name: ops, namespace: shop}, spec: {serviceAccountName: ops}}
- {apiVersion: apps/v1, kind: StatefulSet, metadata: {name: db, namespace: open}, spec: {template: {spec: {containers: [{name: c, securityContext: {privileged: true}}]}}}}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: nothing}}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: reader}, rules: [{apiGroups: [""], resources: [secrets], verbs: [get, list]}]}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: part, labels: {to: all}}, rules: [{apiGroups: [""], resources: [secrets], verbs: [get, list]}]}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: all}, aggregationRule: {clusterRoleSelectors: [{matchLabels: {to: all}}]}, rules: [{apiGroups: [""], resources: [secrets], verbs: [get, list]}]}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: picky}, aggregationRule: {clusterRoleSelectors: [{matchLabels: {to: all, and: new}}]}}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: ops}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: reader}, subjects: [{kind: ServiceAccount, name: ops, namespace: shop}]}
`
		bind = rbac + `
kind: ClusterRoleBinding
metadata: {name: new}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: %ROLE%}
subjects: [{kind: ServiceAccount, name: bot, namespace: shop}]`
	)
	granted := func(role string) string { return strings.ReplaceAll(bind, "%ROLE%", role) }
	impersonates := granted("new") + rbac + `
kind: ClusterRole
metadata: {name: new}
rules: [{apiGroups: [""], resources: [serviceaccounts], verbs: [impersonate]}]`
	inOpen := func(resource, names string) string {
		return rbac + "kind: Role\nmetadata: {name: new, namespace: open}\nrules: [{apiGroups: [\"\"], resources: [" + resource + "], verbs: [create]" + names + "}]" +
			rbac + "kind: RoleBinding\nmetadata: {name: new, namespace: open}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: new}\nsubjects: [{kind: ServiceAccount, name: bot, namespace: shop}]"
	}
	emptyReader := rbac + "kind: ClusterRole\nmetadata: {name: reader}\nrules: []"
	for name, change := range map[string]string{
		"nothing":                                          impersonates,
		"the rules of a role":                              impersonates + emptyReader,
		"the rules, in an unknown version":                 impersonates + strings.Replace(emptyReader, "/v1", "/v9", 1),
		"the rules, with an unknown field":                 impersonates + emptyReader + "\nbogus: 1",
		"the subjects of a binding":                        impersonates + rbac + "kind: ClusterRoleBinding\nmetadata: {name: ops}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: reader}\nsubjects: []",
		"the role of a binding":                            impersonates + rbac + "kind: ClusterRoleBinding\nmetadata: {name: ops}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: nothing}\nsubjects: [{kind: ServiceAccount, name: ops, namespace: shop}]",
		"the rules of the role it binds":                   granted("reader") + emptyReader,
		"the part of an aggregated role":                   granted("all") + rbac + "kind: ClusterRole\nmetadata: {name: all}" + rbac + "kind: ClusterRole\nmetadata: {name: part}\nrules: []",
		"a label that a selector needs, besides a new one": granted("picky") + rbac + "kind: ClusterRole\nmetadata: {name: part, labels: {and: new}}\nrules: [{apiGroups: [\"\"], resources: [secrets], verbs: [get, list]}]",
		"the selectors of an aggregated role":              granted("all") + rbac + "kind: ClusterRole\nmetadata: {name: all}\naggregationRule: {}\nrules: []",
		"the privilege of a pod":                           inOpen("pods/exec", ", resourceNames: [db-0]") + "\n---\n{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: db, namespace: open}}",
		"privileged pods in a namespace":                   inOpen("pods", "") + "\n---\n{apiVersion: v1, kind: Namespace, metadata: {name: open, labels: {pod-security.kubernetes.io/enforce: restricted}}}",
	} {
		for _, offline := range []bool{false, true} {
			before, err := kube.LoadFiles([]string{"-"}, strings.NewReader(base), "")
			if err != nil {
				t.Fatal(err)
			}
			before.Offline = offline
			after, both, err := before.With([]string{"-"}, strings.NewReader(change), "")
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			c, err := ComparePaths(before, after, both, nil, PathOptions{From: &Subject{Kind: KindServiceAccount, Namespace: "shop", Name: "bot"}, Goal: GoalSecrets})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if len(c.Added) != 1 {
				t.Errorf("a change that takes away %s, offline %v: added = %v, want the path of the bot", name, offline, ends(c.Added))
			}
		}
	}
}

// kubectl apply merges labels, so a selector can need some that Kubernetes gave a role and some that a file gives it.
func TestPaths_AFileThatRelabelsADefaultRoleCanAggregateIt(t *testing.T) {
	const manifest = `
apiVersion: v1
kind: List
items:
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: "system:aggregate-to-edit", labels: %LABELS%}}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: mine}, aggregationRule: {clusterRoleSelectors: [%SELECTOR%]}}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: mine}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: mine}, subjects: [{kind: ServiceAccount, name: ai-agent, namespace: agents}]}
`
	for _, tt := range []struct {
		name, labels, selector string
		want                   int
	}{
		{"a new label", "{and: new}", `{matchLabels: {rbac.authorization.k8s.io/aggregate-to-edit: "true", and: new}}`, 1},
		{"a new value of a default label", "{kubernetes.io/bootstrapping: mine}", `{matchLabels: {rbac.authorization.k8s.io/aggregate-to-edit: "true", kubernetes.io/bootstrapping: mine}}`, 1},
		{"a default label that must be gone", "{and: new}", `{matchLabels: {and: new}, matchExpressions: [{key: kubernetes.io/bootstrapping, operator: DoesNotExist}]}`, 1},
		{"a label that nobody gives it", "{and: new}", `{matchLabels: {and: new, or: other}}`, 0},
	} {
		snap, err := kube.LoadFiles([]string{"-"}, strings.NewReader(strings.NewReplacer("%LABELS%", tt.labels, "%SELECTOR%", tt.selector).Replace(manifest)), "")
		if err != nil {
			t.Fatal(err)
		}
		if r := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalSecrets}); len(r.Paths) != tt.want {
			t.Errorf("%s: paths = %v, want %d; warnings = %q", tt.name, ends(r.Paths), tt.want, r.Warnings)
		}
	}
}

func TestComparePaths_ReportsPodsThatReachAGoalOnlyNow(t *testing.T) {
	const base = `
apiVersion: v1
kind: List
items:
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: strong, namespace: shop}}
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: weak, namespace: shop}}
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: shy, namespace: shop}, automountServiceAccountToken: false}
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: host, namespace: shop}}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: strong}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}, subjects: [{kind: ServiceAccount, name: strong, namespace: shop}, {kind: ServiceAccount, name: shy, namespace: shop}]}
- {apiVersion: apps/v1, kind: Deployment, metadata: {name: web, namespace: shop}, spec: {template: {spec: {serviceAccountName: strong}}}}
- {apiVersion: apps/v1, kind: Deployment, metadata: {name: other, namespace: shop}, spec: {template: {spec: {serviceAccountName: weak}}}}
- {apiVersion: apps/v1, kind: Deployment, metadata: {name: silent, namespace: shop}, spec: {template: {spec: {serviceAccountName: shy}}}}
- {apiVersion: apps/v1, kind: DaemonSet, metadata: {name: agent, namespace: shop}, spec: {template: {spec: {serviceAccountName: host, containers: [{name: c, securityContext: {privileged: true}}]}}}}
`
	workload := func(kind, name, spec string) string {
		return "\n---\n{apiVersion: apps/v1, kind: " + kind + ", metadata: {name: " + name + ", namespace: shop}, spec: {template: {spec: {" + spec + "}}}}"
	}
	const (
		strong     = "serviceAccountName: strong"
		noToken    = ", automountServiceAccountToken: false"
		privileged = ", containers: [{name: c, securityContext: {privileged: true}}]"
		grantWeak  = "\n---\n{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: weak}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}, subjects: [{kind: ServiceAccount, name: weak, namespace: shop}]}"
	)
	for _, tt := range []struct {
		name, change string
		from         string
		want         []string
	}{
		{"a new workload", workload("DaemonSet", "x", strong), "", []string{"DaemonSet/shop/x as strong: full-control"}},
		{"two of them", workload("DaemonSet", "x", strong) + workload("StatefulSet", "z", strong), "", []string{"DaemonSet/shop/x as strong: full-control", "StatefulSet/shop/z as strong: full-control"}},
		{"one that runs as somebody else now", workload("Deployment", "other", strong), "", []string{"Deployment/shop/other as strong: full-control"}},
		{"a new version of one that is there", workload("Deployment", "web", strong+", containers: [{name: c, image: new}]"), "", nil},
		{"one without a path", workload("DaemonSet", "x", "serviceAccountName: weak"), "", nil},
		{"one without a token", workload("DaemonSet", "x", strong+noToken), "", nil},
		{"one that gets a token now", workload("Deployment", "silent", "serviceAccountName: shy, automountServiceAccountToken: true"), "", []string{"Deployment/shop/silent as shy: full-control"}},
		{"one that gets a token by a change of its account", "{apiVersion: v1, kind: ServiceAccount, metadata: {name: shy, namespace: shop}}", "", []string{"Deployment/shop/silent as shy: full-control"}},
		{"one that gets a token by both", workload("Deployment", "silent", "serviceAccountName: shy, containers: [{name: c, image: new}]") + "\n---\n{apiVersion: v1, kind: ServiceAccount, metadata: {name: shy, namespace: shop}}", "", []string{"Deployment/shop/silent as shy: full-control"}},
		{"one without a token that takes it from its node", workload("DaemonSet", "x", strong+noToken+privileged), "", []string{"DaemonSet/shop/x as strong: privileged-pod full-control"}},
		{"one that is privileged like others of its account", workload("DaemonSet", "x", "serviceAccountName: host"+privileged), "", []string{"DaemonSet/shop/x as host: privileged-pod full-control"}},
		{"one that is not, while only the others get there", workload("DaemonSet", "x", "serviceAccountName: host"), "", nil},
		{"asked about its account", workload("DaemonSet", "x", strong), "strong", []string{"DaemonSet/shop/x as strong: full-control"}},
		{"asked about the account of one that got there as another one", workload("Deployment", "web", "serviceAccountName: shy, automountServiceAccountToken: true"), "shy", nil},
		{"asked about somebody else", workload("DaemonSet", "x", strong), "weak", nil},
		{"one whose account gets the path now, which is an added one", workload("DaemonSet", "x", "serviceAccountName: weak") + grantWeak, "", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before, err := kube.LoadFiles([]string{"-"}, strings.NewReader(base), "")
			if err != nil {
				t.Fatal(err)
			}
			after, both, err := before.With([]string{"-"}, strings.NewReader(tt.change), "")
			if err != nil {
				t.Fatal(err)
			}
			opts := PathOptions{Goal: GoalClusterAdmin}
			if tt.from != "" {
				opts.From = &Subject{Kind: KindServiceAccount, Namespace: "shop", Name: tt.from}
			}
			c, err := ComparePaths(before, after, both, nil, opts)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, p := range c.AddedForPods {
				kinds := make([]string, 0, len(p.Steps))
				for i := range p.Steps {
					kinds = append(kinds, p.Steps[i].Kind)
				}
				got = append(got, p.Workload.String()+" as "+p.From.Name+": "+strings.Join(kinds, " "))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("added for pods = %q, want %q", got, tt.want)
			}
		})
	}
}
