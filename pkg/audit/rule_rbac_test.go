package audit

import (
	"slices"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

const rbacGroup, authnGroup = "rbac.authorization.k8s.io", "authentication.k8s.io"

func TestAG003_WildcardsAndClusterAdmin(t *testing.T) {
	runRuleCases(t, "AG003", []ruleCase{
		{"full wildcard", []option{clusterGrant(agent, fullWildcard)}, []string{"*: * on *.*"}},
		{"full wildcard in one namespace", []option{clusterRoleIn("agents", agent, fullWildcard)}, []string{"agents: * on *.*"}},
		{"wildcard verb keeps the whole rule as evidence", []option{clusterGrant(agent, rule("apps,", "pods,deployments", "*"))}, []string{"*: * on deployments,pods.core,apps"}},
		{"wildcard resource", []option{clusterGrant(agent, rule("", "*", "get"))}, []string{"*: get on *.core"}},
		{"wildcard group", []option{clusterGrant(agent, rule("*", "pods", "get"))}, []string{"*: get on pods.*"}},
		{"wildcard next to literal entries", []option{clusterGrant(agent, rule("", "pods", "get,*"))}, []string{"*: *,get on pods.core"}},
		{"wildcard limited to names", []option{clusterGrant(agent, rule("*", "*", "*", "one"))}, []string{"*: * on *.* named one"}},
		{"no wildcard", []option{clusterGrant(agent, rule("", "pods", "get,list,watch"))}, nil},
		{"*/subresource is not the wildcard", []option{clusterGrant(agent, rule("", "*/scale", "get"))}, nil},
		{"nonResourceURLs rules are not resource wildcards", []option{clusterGrant(agent, rbacv1.PolicyRule{NonResourceURLs: []string{"*"}, Verbs: []string{"*"}})}, nil},
		{
			"cluster-admin",
			[]option{offline, clusterBinding("root", "cluster-admin", agent)},
			[]string{"*: * on *.*"},
		},
		{"inherited through a group", []option{clusterGrant(group("system:serviceaccounts:agents"), fullWildcard)}, []string{"*: * on *.* via Group/system:serviceaccounts:agents"}},
	})
}

func TestAG003_MessageNamesClusterAdmin(t *testing.T) {
	assertMessage(t, "holds wildcard permissions: * on pods cluster-wide, through ClusterRoleBinding/binding-0 to ClusterRole/role-0",
		"AG003", clusterGrant(agent, rule("", "pods", "*")))
	assertMessage(t, "bound to cluster-admin: * on * (API group *) in namespace agents, through RoleBinding/agents/admin to ClusterRole/cluster-admin (and 1 more grant)",
		"AG003", offline, clusterGrant(agent, rule("", "pods", "*")),
		bindingIn("agents", "admin", rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"}, agent))
}

func TestAG003_IsTheOnlyRuleForAFullWildcard(t *testing.T) {
	for name, grant := range map[string]option{"cluster-wide": clusterGrant(agent, fullWildcard), "in a namespace": grantIn("agents", agent, fullWildcard)} {
		report := mustAudit(t, snapshot(grant), Options{Subjects: []Subject{agent}})
		if got := ruleIDs(report.Findings, agent); !slices.Equal(got, []string{"AG003"}) {
			t.Errorf("%s: rules = %v, want only AG003", name, got)
		}
	}
}

func TestAG003_APartialWildcardAlsoFiresTheRulesItMatches(t *testing.T) {
	tests := []struct {
		name  string
		grant option
		want  []string
	}{
		{"every core resource, every verb", clusterGrant(agent, rule("", "*", "*")), []string{"AG001", "AG002", "AG003", "AG004", "AG011", "AG005", "AG006", "AG013"}},
		{"every verb on secrets", clusterGrant(agent, rule("", "secrets", "*")), []string{"AG003", "AG005"}},
		{"every verb on roles", grantIn("agents", agent, rule(rbacGroup, "roles", "*")), []string{"AG003", "AG004"}},
		{"every verb in apps", clusterGrant(agent, rule("apps", "*", "*")), []string{"AG003", "AG006"}},
		{"a name-limited full wildcard", clusterGrant(agent, rule("*", "*", "*", "one")), []string{"AG001", "AG002", "AG003", "AG004", "AG011", "AG005", "AG006", "AG013"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := mustAudit(t, snapshot(tt.grant), Options{Subjects: []Subject{agent}})
			if got := ruleIDs(report.Findings, agent); !slices.Equal(got, tt.want) {
				t.Errorf("rules = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAG004_BindAndEscalate(t *testing.T) {
	runRuleCases(t, "AG004", []ruleCase{
		{"bind on clusterroles", []option{clusterGrant(agent, rule(rbacGroup, "clusterroles", "bind"))}, []string{"*: bind on clusterroles." + rbacGroup}},
		{"bind on clusterroles through a RoleBinding works in that namespace", []option{clusterRoleIn("agents", agent, rule(rbacGroup, "clusterroles", "bind"))}, []string{"agents: bind on clusterroles." + rbacGroup}},
		{"bind on roles", []option{grantIn("agents", agent, rule(rbacGroup, "roles", "bind"))}, []string{"agents: bind on roles." + rbacGroup}},
		{"bind limited to named clusterroles", []option{clusterGrant(agent, rule(rbacGroup, "clusterroles", "bind", "view", "app-reader"))}, []string{"*: bind on clusterroles." + rbacGroup + " named app-reader,view"}},
		{"bind limited to a named role", []option{grantIn("agents", agent, rule(rbacGroup, "roles", "bind", "app-reader"))}, []string{"agents: bind on roles." + rbacGroup + " named app-reader"}},
		{"bind on bindings has no effect", []option{clusterGrant(agent, rule(rbacGroup, "rolebindings,clusterrolebindings", "bind"))}, nil},
		{"bind in the core group has no effect", []option{clusterGrant(agent, rule("", "roles", "bind"))}, nil},
		{"escalate on roles", []option{grantIn("agents", agent, rule(rbacGroup, "roles", "escalate"))}, []string{"agents: escalate on roles." + rbacGroup}},
		{"escalate on clusterroles", []option{clusterGrant(agent, rule(rbacGroup, "clusterroles", "escalate"))}, []string{"*: escalate on clusterroles." + rbacGroup}},
		{"escalate on clusterroles through a RoleBinding has no effect", []option{clusterRoleIn("agents", agent, rule(rbacGroup, "clusterroles", "escalate"))}, nil},
		{"escalate on a named role counts", []option{clusterGrant(agent, rule(rbacGroup, "clusterroles", "escalate", "view"))}, []string{"*: escalate on clusterroles." + rbacGroup + " named view"}},
		{"writing roles without escalate", []option{clusterGrant(agent, rule(rbacGroup, "roles,clusterroles,rolebindings", "create,update,patch"))}, nil},
		{"wildcard verb on a named role", []option{clusterGrant(agent, rule(rbacGroup, "clusterroles", "*", "view"))}, []string{"*: * on clusterroles." + rbacGroup + " named view"}},
		{"full wildcard belongs to AG003", []option{clusterGrant(agent, fullWildcard)}, nil},
		{"inherited through a group", []option{clusterGrant(group("system:authenticated"), rule(rbacGroup, "roles", "escalate"))}, []string{"*: escalate on roles." + rbacGroup + " via Group/system:authenticated"}},
	})
}

func TestAG004_Impersonation(t *testing.T) {
	runRuleCases(t, "AG004", []ruleCase{
		{"users and groups cluster-wide", []option{clusterGrant(agent, rule("", "users,groups", "impersonate"))}, []string{"*: impersonate on groups,users.core"}},
		{"users and groups through a RoleBinding have no effect", []option{clusterRoleIn("agents", agent, rule("", "users,groups", "impersonate"))}, nil},
		{"serviceaccounts in a namespace", []option{grantIn("agents", agent, rule("", "serviceaccounts", "impersonate"))}, []string{"agents: impersonate on serviceaccounts.core"}},
		{"a named identity", []option{clusterGrant(agent, rule("", "users", "impersonate", "alice"))}, []string{"*: impersonate on users.core named alice"}},
		{"extra fields alone", []option{clusterGrant(agent, rule(authnGroup, "uids,userextras/scopes", "impersonate"))}, nil},
		{"users in another group", []option{clusterGrant(agent, rule("example.com", "users", "impersonate"))}, nil},
		{"other verbs", []option{clusterGrant(agent, rule("", "users,groups,serviceaccounts", "get,list,create"))}, nil},
		{"constrained user-info", []option{clusterGrant(agent, rule(authnGroup, "users,groups", "impersonate:user-info"))}, []string{"*: impersonate:user-info on groups,users." + authnGroup}},
		{"constrained user-info through a RoleBinding", []option{clusterRoleIn("agents", agent, rule(authnGroup, "users,groups", "impersonate:user-info"))}, nil},
		{"constrained user-info in the core group", []option{clusterGrant(agent, rule("", "users", "impersonate:user-info"))}, nil},
		{"constrained serviceaccount in a namespace", []option{grantIn("agents", agent, rule(authnGroup, "serviceaccounts", "impersonate:serviceaccount"))}, []string{"agents: impersonate:serviceaccount on serviceaccounts." + authnGroup}},
		{"constrained nodes", []option{clusterGrant(agent, rule(authnGroup, "nodes", "impersonate:arbitrary-node,impersonate:associated-node"))}, []string{"*: impersonate:arbitrary-node,impersonate:associated-node on nodes." + authnGroup}},
		{"constrained nodes through a RoleBinding", []option{clusterRoleIn("agents", agent, rule(authnGroup, "nodes", "impersonate:associated-node"))}, nil},
		{"impersonate-on alone", []option{clusterGrant(agent, rule("", "pods", "impersonate-on:user-info:list"))}, nil},
		{
			"one rule with two modes keeps the evidence exact",
			[]option{clusterGrant(agent, rule(","+authnGroup, "serviceaccounts", "impersonate,impersonate:serviceaccount"))},
			[]string{"*: impersonate on serviceaccounts.core", "*: impersonate:serviceaccount on serviceaccounts." + authnGroup},
		},
	})
}

func TestAG004_WebhookWrites(t *testing.T) {
	const admission = "admissionregistration.k8s.io"
	both := "mutatingwebhookconfigurations,validatingwebhookconfigurations"
	runRuleCases(t, "AG004", []ruleCase{
		{"every write verb", []option{clusterGrant(agent, rule(admission, both, "create,update,patch,delete,deletecollection,get"))}, []string{"*: create,delete,deletecollection,patch,update on " + both + "." + admission}},
		{"a named configuration", []option{clusterGrant(agent, rule(admission, "validatingwebhookconfigurations", "create,deletecollection,patch", "gate"))}, []string{"*: patch on validatingwebhookconfigurations." + admission + " named gate"}},
		{"create with resourceNames grants nothing", []option{clusterGrant(agent, rule(admission, both, "create", "gate"))}, nil},
		{"reading", []option{clusterGrant(agent, rule(admission, both, "get,list,watch"))}, nil},
		{"through a RoleBinding", []option{clusterRoleIn("agents", agent, rule(admission, both, "patch"))}, nil},
	})
}

func TestAG004_AdmissionPolicyWrites(t *testing.T) {
	const admission = "admissionregistration.k8s.io"
	all := "mutatingadmissionpolicies,mutatingadmissionpolicybindings,validatingadmissionpolicies,validatingadmissionpolicybindings"
	runRuleCases(t, "AG004", []ruleCase{
		{"every write verb", []option{clusterGrant(agent, rule(admission, all, "create,update,patch,delete,deletecollection,get"))}, []string{"*: create,delete,deletecollection,patch,update on " + all + "." + admission}},
		{"only the binding", []option{clusterGrant(agent, rule(admission, "validatingadmissionpolicybindings", "delete", "gate"))}, []string{"*: delete on validatingadmissionpolicybindings." + admission + " named gate"}},
		{"reading", []option{clusterGrant(agent, rule(admission, all, "get,list,watch"))}, nil},
		{"the status", []option{clusterGrant(agent, rule(admission, "validatingadmissionpolicies/status", "patch"))}, nil},
		{"through a RoleBinding", []option{clusterRoleIn("agents", agent, rule(admission, all, "patch"))}, nil},
	})
}

func TestAG004_MessageNamesEveryKindOfEscalation(t *testing.T) {
	assertMessage(t, "can bypass the RBAC escalation check: bind on clusterroles (API group rbac.authorization.k8s.io) cluster-wide, "+
		"through ClusterRoleBinding/binding-0 to ClusterRole/role-0",
		"AG004", clusterGrant(agent, rule(rbacGroup, "clusterroles", "bind")))
	assertMessage(t, "can bypass the RBAC escalation check: bind on clusterroles (API group rbac.authorization.k8s.io) named app-admin in namespace agents, "+
		"through RoleBinding/agents/binding-0 to ClusterRole/role-0",
		"AG004", clusterRoleIn("agents", agent, rule(rbacGroup, "clusterroles", "bind", "app-admin")))
	assertMessage(t, "can impersonate other identities and change admission webhooks: "+
		"delete on mutatingwebhookconfigurations (API group admissionregistration.k8s.io) cluster-wide, "+
		"through ClusterRoleBinding/binding-0 to ClusterRole/role-0 (and 1 more grant)",
		"AG004", clusterGrant(agent, rule("", "users", "impersonate"), rule("admissionregistration.k8s.io", "mutatingwebhookconfigurations", "delete")))
	assertMessage(t, "can change admission policies: create on mutatingadmissionpolicies (API group admissionregistration.k8s.io) cluster-wide, "+
		"through ClusterRoleBinding/binding-0 to ClusterRole/role-0",
		"AG004", clusterGrant(agent, rule("admissionregistration.k8s.io", "mutatingadmissionpolicies", "create")))
}
