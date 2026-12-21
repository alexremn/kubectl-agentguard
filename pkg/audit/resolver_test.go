package audit

import (
	"errors"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// held lists what subject holds, one "scope binding role via: resources verbs" line per permission.
func held(t *testing.T, snap *kube.Snapshot, subject Subject) []string {
	t.Helper()
	permissions := mustExplain(t, snap, subject).Permissions
	out := make([]string, 0, len(permissions))
	for i := range permissions {
		p := &permissions[i]
		line := p.Scope + " " + p.Binding.String() + " " + p.Role.String()
		if p.Via != "" {
			line += " via " + p.Via
		}
		out = append(out, line+": "+strings.Join(p.Resources, ",")+strings.Join(p.NonResourceURLs, ",")+" "+strings.Join(p.Verbs, ","))
	}
	return out
}

func assertLines(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

var getPods = rule("", "pods", "get")

func TestResolver_FollowsBothKindsOfBindingToBothKindsOfRole(t *testing.T) {
	snap := snapshot(
		clusterGrant(agent, getPods),
		grantIn("agents", agent, rule("", "configmaps", "get")),
		clusterRoleIn("other", agent, rule("", "services", "get")),
		grantIn("agents", account("agents", "someone-else"), rule("", "secrets", "get")),
	)
	assertLines(t, held(t, snap, agent), []string{
		"* ClusterRoleBinding/binding-0 ClusterRole/role-0: pods get",
		"agents RoleBinding/agents/binding-0 Role/agents/role-0: configmaps get",
		"other RoleBinding/other/binding-1 ClusterRole/role-1: services get",
	})
}

func TestResolver_NormalisesBindingSubjects(t *testing.T) {
	roleRef := rbacv1.RoleRef{Kind: "ClusterRole", Name: "reader"}
	snap := snapshot(clusterRole("reader", getPods),
		bindingIn("agents", "no-namespace", roleRef, Subject{Kind: KindServiceAccount, Name: "ai-agent"}),
		bindingIn("other", "as-user", roleRef, user("system:serviceaccount:agents:ai-agent")),
		bindingIn("twice", "both-forms", roleRef, agent, user("system:serviceaccount:agents:ai-agent")),
	)
	assertLines(t, held(t, snap, agent), []string{
		"agents RoleBinding/agents/no-namespace ClusterRole/reader: pods get",
		"other RoleBinding/other/as-user ClusterRole/reader: pods get",
		"twice RoleBinding/twice/both-forms ClusterRole/reader: pods get",
	})
}

func TestResolver_WarnsAboutBindingSubjectsItIgnores(t *testing.T) {
	snap := snapshot(clusterRole("reader", getPods),
		clusterBinding("broken", "reader", Subject{Kind: KindServiceAccount, Name: "ai-agent"}, Subject{Kind: "Robot", Name: "r2d2"}))

	report := mustAudit(t, snap, Options{AllSubjects: true})

	assertLines(t, report.Warnings, []string{
		`ClusterRoleBinding broken names "r2d2" of unknown kind "Robot": subject ignored`,
		`ClusterRoleBinding broken names ServiceAccount "ai-agent" without a namespace: subject ignored`,
	})
	if len(report.Subjects) != 0 || report.Skipped != 0 {
		t.Errorf("ignored subjects were counted: %+v", report)
	}
}

func TestResolver_ServiceAccountsInheritFromTheirGroups(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil),
		clusterGrant(group("system:serviceaccounts"), getPods),
		clusterGrant(group("system:serviceaccounts:agents"), getPods),
		clusterGrant(group("system:authenticated"), getPods),
		clusterGrant(group("system:serviceaccounts:other"), getPods),
		clusterGrant(group("system:unauthenticated"), getPods),
		clusterGrant(group("developers"), getPods),
	)
	assertLines(t, held(t, snap, agent), []string{
		"* ClusterRoleBinding/binding-0 ClusterRole/role-0 via Group/system:serviceaccounts: pods get",
		"* ClusterRoleBinding/binding-1 ClusterRole/role-1 via Group/system:serviceaccounts:agents: pods get",
		"* ClusterRoleBinding/binding-2 ClusterRole/role-2 via Group/system:authenticated: pods get",
	})
}

func TestResolver_UsersInheritFromSystemAuthenticatedAndAnonymousFromUnauthenticated(t *testing.T) {
	snap := snapshot(
		clusterGrant(user("alice"), rule("", "nodes", "get")),
		clusterGrant(user("system:anonymous"), rule("", "nodes", "get")),
		clusterGrant(group("system:authenticated"), getPods),
		clusterGrant(group("system:unauthenticated"), getPods),
	)
	assertLines(t, held(t, snap, user("alice")), []string{
		"* ClusterRoleBinding/binding-0 ClusterRole/role-0: nodes get",
		"* ClusterRoleBinding/binding-2 ClusterRole/role-2 via Group/system:authenticated: pods get",
	})
	assertLines(t, held(t, snap, user("system:anonymous")), []string{
		"* ClusterRoleBinding/binding-1 ClusterRole/role-1: nodes get",
		"* ClusterRoleBinding/binding-3 ClusterRole/role-3 via Group/system:unauthenticated: pods get",
	})
	assertLines(t, held(t, snap, group("system:authenticated")), []string{
		"* ClusterRoleBinding/binding-2 ClusterRole/role-2: pods get",
	})
}

// Whoever is in one of these groups is in the others too.
func TestResolver_GroupsInheritFromTheGroupsThatContainThem(t *testing.T) {
	snap := snapshot(
		clusterGrant(group("system:authenticated"), getPods),
		clusterGrant(group("system:serviceaccounts"), getPods),
		clusterGrant(group("system:serviceaccounts:agents"), getPods),
		clusterGrant(group("developers"), getPods),
		clusterGrant(group("system:unauthenticated"), getPods),
	)
	const authenticated = "* ClusterRoleBinding/binding-0 ClusterRole/role-0 via Group/system:authenticated: pods get"
	assertLines(t, held(t, snap, group("system:serviceaccounts:agents")), []string{
		authenticated,
		"* ClusterRoleBinding/binding-1 ClusterRole/role-1 via Group/system:serviceaccounts: pods get",
		"* ClusterRoleBinding/binding-2 ClusterRole/role-2: pods get",
	})
	assertLines(t, held(t, snap, group("system:serviceaccounts")), []string{authenticated, "* ClusterRoleBinding/binding-1 ClusterRole/role-1: pods get"})
	assertLines(t, held(t, snap, group("developers")), []string{authenticated, "* ClusterRoleBinding/binding-3 ClusterRole/role-3: pods get"})
	assertLines(t, held(t, snap, group("system:unauthenticated")), []string{"* ClusterRoleBinding/binding-4 ClusterRole/role-4: pods get"})
}

func TestResolver_WarnsAboutEveryRoleRefItCannotResolve(t *testing.T) {
	snap := snapshot(
		bindingIn("agents", "x", rbacv1.RoleRef{Kind: "ClusterRole", Name: "y"}, agent),
		bindingIn("agents", "z", rbacv1.RoleRef{Kind: "Role", Name: "elsewhere"}, agent),
		clusterBinding("live-admin", "cluster-admin", agent), // not offline: no built-in roles are assumed
	)
	snap.Roles = append(snap.Roles, rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: "other", Name: "elsewhere"}, Rules: []rbacv1.PolicyRule{getPods}})

	explanation := mustExplain(t, snap, agent)

	if len(explanation.Permissions) != 0 {
		t.Errorf("unresolved bindings gave permissions: %+v", explanation.Permissions)
	}
	assertLines(t, explanation.Warnings, []string{
		"ClusterRoleBinding live-admin references ClusterRole cluster-admin, which was not found: its grants are unknown",
		"RoleBinding agents/x references ClusterRole y, which was not found: its grants are unknown",
		"RoleBinding agents/z references Role elsewhere, which was not found: its grants are unknown",
	})
}

func TestResolver_OfflineResolvesTheBuiltInRoles(t *testing.T) {
	snap := snapshot(offline,
		clusterBinding("root", "cluster-admin", agent),
		clusterBinding("editors", "edit", user("editor")),
		clusterBinding("viewers", "view", user("viewer")),
		clusterBinding("admins", "admin", user("admin")),
	)
	assertLines(t, held(t, snap, agent), []string{
		"* ClusterRoleBinding/root ClusterRole/cluster-admin: * *",
		"* ClusterRoleBinding/root ClusterRole/cluster-admin: * *",
	})
	sees := func(subject Subject, resource string) bool {
		return slices.ContainsFunc(mustExplain(t, snap, subject).Permissions, func(p Permission) bool { return slices.Contains(p.Resources, resource) })
	}
	for _, resource := range []string{"secrets", "pods/exec", "pods/log"} {
		if !sees(user("editor"), resource) || !sees(user("admin"), resource) {
			t.Errorf("edit and admin must include %s", resource)
		}
	}
	if sees(user("editor"), "rolebindings") || !sees(user("admin"), "rolebindings") {
		t.Error("rolebindings must be in admin and not in edit")
	}
	if sees(user("viewer"), "secrets") || sees(user("viewer"), "pods/exec") || !sees(user("viewer"), "pods/log") {
		t.Error("view must include pods/log, and neither secrets nor pods/exec")
	}
}

func TestResolver_OfflineARedefinedBuiltInRoleKeepsItsDefaultRules(t *testing.T) {
	snap := snapshot(offline,
		clusterRole("cluster-admin", getPods), clusterBinding("root", "cluster-admin", agent),
		clusterRole("edit", getPods), clusterBinding("editors", "edit", user("editor")),
		clusterRole("view", rule("example.com", "widgets", "get")), clusterBinding("viewers", "view", user("viewer")),
	)
	report := mustAudit(t, snap, Options{AllSubjects: true})

	if got := ruleIDs(report.Findings, agent); !slices.Equal(got, []string{"AG003"}) {
		t.Errorf("rules for the redefined cluster-admin = %v, want AG003", got)
	}
	// AG010: edit creates pods cluster-wide, so it can run them as the cluster-admin agent.
	if got := ruleIDs(report.Findings, user("editor")); !slices.Equal(got, []string{"AG002", "AG004", "AG010", "AG005", "AG006"}) {
		t.Errorf("rules for the redefined edit = %v, want AG002, AG004, AG010, AG005 and AG006", got)
	}
	viewer := held(t, snap, user("viewer"))
	if !slices.Contains(viewer, "* ClusterRoleBinding/viewers ClusterRole/view: widgets get") ||
		!slices.Contains(viewer, "* ClusterRoleBinding/viewers ClusterRole/view: namespaces get,list,watch") {
		t.Errorf("view must hold its default rules and those of the file:\n%s", strings.Join(viewer, "\n"))
	}
	assertLines(t, report.Warnings, []string{}) // the embedded copy is not a second definition
}

func TestResolver_LiveUsesTheRolesOfTheClusterAsTheyAre(t *testing.T) {
	snap := snapshot(clusterRole("view", getPods), clusterBinding("viewers", "view", agent))
	assertLines(t, held(t, snap, agent), []string{"* ClusterRoleBinding/viewers ClusterRole/view: pods get"})
}

func TestResolver_OfflineRolesAggregateIntoTheBuiltInOnes(t *testing.T) {
	snap := snapshot(offline, clusterRole("extra", rule("example.com", "widgets", "get")), clusterBinding("viewers", "view", agent))
	snap.ClusterRoles[0].Labels = map[string]string{"rbac.authorization.k8s.io/aggregate-to-view": "true"}
	if !slices.Contains(held(t, snap, agent), "* ClusterRoleBinding/viewers ClusterRole/view: widgets get") {
		t.Error("view does not include the rules of a role labelled aggregate-to-view")
	}
}

func TestResolver_AggregatesTransitivelyWithoutLoopingOrDuplicates(t *testing.T) {
	aggregate := func(name, label, selects string, rules ...rbacv1.PolicyRule) option {
		return func(s *kube.Snapshot) {
			s.ClusterRoles = append(s.ClusterRoles, rbacv1.ClusterRole{
				ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{label: "true"}}, Rules: rules,
				AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{selects: "true"}}}},
			})
		}
	}
	snap := snapshot(
		aggregate("a", "to-c", "to-a", getPods),
		aggregate("b", "to-a", "to-b", rule("", "services", "get")),
		aggregate("c", "to-b", "to-c", getPods, rule("", "events", "get")),
		clusterBinding("x", "a", agent),
	)
	assertLines(t, held(t, snap, agent), []string{
		"* ClusterRoleBinding/x ClusterRole/a: events get",
		"* ClusterRoleBinding/x ClusterRole/a: pods get",
		"* ClusterRoleBinding/x ClusterRole/a: services get",
	})
}

func TestResolver_WarnsAboutAnInvalidAggregationSelector(t *testing.T) {
	snap := snapshot(clusterRole("broken", getPods), clusterBinding("x", "broken", agent))
	snap.ClusterRoles[0].AggregationRule = &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{
		{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "a", Operator: "Nope"}}},
	}}
	explanation := mustExplain(t, snap, agent)
	if len(explanation.Permissions) != 1 {
		t.Errorf("the role's own rules are missing: %+v", explanation.Permissions)
	}
	if len(explanation.Warnings) != 1 || !strings.HasPrefix(explanation.Warnings[0], "ClusterRole broken has an invalid aggregationRule selector") {
		t.Errorf("warnings = %q", explanation.Warnings)
	}
}

func TestResolver_UnionsTheRulesOfARoleDefinedTwiceAndSaysSo(t *testing.T) {
	snap := snapshot(offline, clusterRole("reader", getPods), clusterRole("reader", getPods, rule("", "events", "get")), clusterBinding("x", "reader", agent))
	snap.Sources[kube.ObjectRef{Kind: "ClusterRole", Name: "reader"}] = kube.Source{File: "rbac.yaml", Line: 7}

	assertLines(t, held(t, snap, agent), []string{
		"* ClusterRoleBinding/x ClusterRole/reader: events get",
		"* ClusterRoleBinding/x ClusterRole/reader: pods get",
	})
	assertLines(t, mustExplain(t, snap, agent).Warnings, []string{
		"ClusterRole/reader is defined 2 times (first at rbac.yaml:7): the rules of all definitions are combined",
	})
}

func TestResolver_ExemptsOnlyTheDefaultSystemMastersBinding(t *testing.T) {
	masters := group("system:masters")
	bootstrap := snapshot(offline, clusterBinding("cluster-admin", "cluster-admin", masters, agent))
	report := mustAudit(t, bootstrap, Options{AllSubjects: true})
	if findingOf(report.Findings, "AG003", agent) == nil {
		t.Error("another subject on the default cluster-admin binding must be reported")
	}
	if len(report.Subjects) != 1 {
		t.Errorf("subjects = %+v, want only the agent", report.Subjects)
	}
	if _, err := Explain(bootstrap, nil, masters); !errors.Is(err, ErrSubjectNotFound) {
		t.Errorf("Explain(system:masters) error = %v, want ErrSubjectNotFound", err)
	}

	others := map[string]*kube.Snapshot{
		"another binding name": snapshot(offline, clusterBinding("masters-too", "cluster-admin", masters)),
		"another role":         snapshot(clusterRole("all", rule("*", "*", "*")), clusterBinding("cluster-admin", "all", masters)),
		"a RoleBinding": snapshot(offline,
			bindingIn("agents", "cluster-admin", rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"}, masters)),
	}
	for name, snap := range others {
		if findingOf(mustAudit(t, snap, Options{}).Findings, "AG003", masters) == nil {
			t.Errorf("%s: system:masters was not reported", name)
		}
	}
}

func TestResolver_LeavesTheSnapshotUntouched(t *testing.T) {
	snap := snapshot(clusterGrant(agent, rule("apps,", "secrets,pods", "list,get", "b", "a")))
	before := snap.ClusterRoles[0].DeepCopy()
	mustAudit(t, snap, Options{AllSubjects: true})
	if got := snap.ClusterRoles[0]; !slices.Equal(got.Rules[0].Verbs, before.Rules[0].Verbs) || !slices.Equal(got.Rules[0].ResourceNames, before.Rules[0].ResourceNames) {
		t.Errorf("Audit changed its input: %+v", got)
	}
}
