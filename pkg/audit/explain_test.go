package audit

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
)

func paths(e *Explanation) []string {
	out := make([]string, 0, len(e.EscalationPaths))
	for i := range e.EscalationPaths {
		p := &e.EscalationPaths[i]
		line := p.Kind + " " + p.Scope + " " + p.Binding.String() + ": " + p.Description
		for _, target := range p.Targets {
			line += " > " + target.Subject.String() + "=" + string(target.BlastRadius)
		}
		out = append(out, line)
	}
	return out
}

func TestExplain_FailsForAnUnknownSubject(t *testing.T) {
	_, err := Explain(snapshot(serviceAccount(agent, nil)), nil, account("agents", "typo"))
	if !errors.Is(err, ErrSubjectNotFound) {
		t.Errorf("error = %v, want ErrSubjectNotFound", err)
	}
}

func TestExplain_ASubjectWithoutPermissionsHasEmptyListsNotNull(t *testing.T) {
	got, err := json.Marshal(mustExplain(t, snapshot(serviceAccount(agent, nil)), agent))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"subject":{"kind":"ServiceAccount","namespace":"agents","name":"ai-agent"},"blastRadius":"LOW","permissions":[],"escalationPaths":[],"findings":[],"workloads":[],"iamRoles":[],"warnings":[]}`
	if string(got) != want {
		t.Errorf("explanation = %s\nwant %s", got, want)
	}
}

func TestExplain_ShowsInheritedGrantsNonResourceRulesAndWorkloads(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), workload("Pod", "b", agent, nil, nil), workload("Job", "a", agent, nil, nil),
		clusterGrant(agent, rbacv1.PolicyRule{NonResourceURLs: []string{"/metrics"}, Verbs: []string{"get"}}),
		clusterGrant(group("system:serviceaccounts"), rule("", "secrets", "get")))
	e := mustExplain(t, snap, agent)
	assertLines(t, held(t, snap, agent), []string{
		"* ClusterRoleBinding/binding-0 ClusterRole/role-0: /metrics get",
		"* ClusterRoleBinding/binding-1 ClusterRole/role-1 via Group/system:serviceaccounts: secrets get",
	})
	if len(e.Workloads) != 2 || e.Workloads[0].Kind != "Job" || e.Workloads[1].Kind != "Pod" {
		t.Errorf("workloads = %v", e.Workloads)
	}
	assertLines(t, ruleIDs(e.Findings, agent), []string{"AG005", "AG008"})
	if e.BlastRadius != SeverityHigh {
		t.Errorf("blast radius = %s, want HIGH", e.BlastRadius)
	}
}

func TestExplain_EscalationPaths(t *testing.T) {
	const cluster, local = "ClusterRoleBinding/binding-0", "RoleBinding/agents/binding-0"
	tests := []struct {
		name  string
		grant option
		want  []string
	}{
		{"full control of the cluster is the only path of a full wildcard", clusterGrant(agent, fullWildcard), []string{"full-control * " + cluster + ": full control of the cluster"}},
		{"full control of a namespace", grantIn("agents", agent, fullWildcard), []string{"full-control agents " + local + ": full control of namespace agents"}},
		{"creating deployments", grantIn("agents", agent, rule("apps", "deployments", "create")), []string{
			"run-as agents " + local + ": can run pods as any ServiceAccount in namespace agents and mount any Secret there",
		}},
		{"patching cronjobs everywhere", clusterGrant(agent, rule("batch", "cronjobs", "patch")), []string{
			"run-as * " + cluster + ": can run pods as any ServiceAccount in the cluster and mount any Secret there",
		}},
		{"updating one named deployment", grantIn("agents", agent, rule("apps", "deployments", "update", "web")), []string{
			"run-as agents " + local + ": can run pods as any ServiceAccount in namespace agents and mount any Secret there",
		}},
		{"scaling deployments", grantIn("agents", agent, rule("apps", "deployments/scale", "update")), nil},
		{"exec in one namespace", grantIn("agents", agent, rule("", "pods/exec", "create")), []string{
			"exec-into agents " + local + ": can run commands in pods in namespace agents and use their ServiceAccount tokens",
		}},
		{"ephemeral containers", grantIn("agents", agent, rule("", "pods/ephemeralcontainers", "patch")), []string{
			"exec-into agents " + local + ": can run commands in pods in namespace agents and use their ServiceAccount tokens",
		}},
		{"updating dynamic containers", grantIn("agents", agent, rule("", "pods/dynamic", "create,update")), []string{
			"exec-into agents " + local + ": can run commands in pods in namespace agents and use their ServiceAccount tokens",
		}},
		{"creating dynamic or ephemeral containers is not served", grantIn("agents", agent, rule("", "pods/dynamic,pods/ephemeralcontainers", "create")), nil},
		{"port-forward runs no commands", grantIn("agents", agent, rule("", "pods/portforward", "create")), nil},
		{"minting tokens", clusterGrant(agent, rule("", "serviceaccounts/token", "create")), []string{
			"mint-token * " + cluster + ": can mint tokens for ServiceAccounts in the cluster",
		}},
		{"impersonation", clusterGrant(agent, rule("", "users", "impersonate", "alice", "bob"), rule("", "groups,serviceaccounts", "impersonate")), []string{
			"impersonate * " + cluster + ": can impersonate groups, serviceaccounts, users named alice, bob",
		}},
		{"bind and escalate", clusterGrant(agent, rule(rbacGroup, "clusterroles", "bind"), rule(rbacGroup, "roles", "escalate")), []string{
			"rbac-escalate * " + cluster + ": can grant itself more RBAC permissions (bind on clusterroles, escalate on roles)",
		}},
		{"bind limited to names", clusterGrant(agent, rule(rbacGroup, "clusterroles", "bind", "app-admin", "app-reader")), []string{
			"rbac-escalate * " + cluster + ": can grant itself more RBAC permissions (bind on clusterroles named app-admin, app-reader)",
		}},
		{"webhooks", clusterGrant(agent, rule("admissionregistration.k8s.io", "mutatingwebhookconfigurations", "update")), []string{
			"admission-control * " + cluster + ": can change admission webhooks and so intercept or alter API requests",
		}},
		{"admission policies", clusterGrant(agent, rule("admissionregistration.k8s.io", "validatingadmissionpolicies", "delete")), []string{
			"admission-control * " + cluster + ": can change admission policies and so alter API requests or lift restrictions on them",
		}},
		{"webhooks and admission policies", clusterGrant(agent, rule("admissionregistration.k8s.io", "mutatingwebhookconfigurations,mutatingadmissionpolicies", "update")), []string{
			"admission-control * " + cluster + ": can change admission webhooks and policies and so intercept or alter API requests",
		}},
		{"reading pods", clusterGrant(agent, getPods), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { assertLines(t, paths(mustExplain(t, snapshot(tt.grant), agent)), tt.want) })
	}
}

func TestExplain_ReportsOnePathPerKindScopeBindingAndRole(t *testing.T) {
	create := rule("apps,batch,", "deployments,jobs,pods", "create")
	snap := snapshot(clusterRole("runner", create, rule("", "pods/exec", "create"), rule("", "pods/attach", "get")),
		clusterBinding("both", "runner", agent, group("system:serviceaccounts")), bindingIn("agents", "local", rbacv1.RoleRef{Kind: "ClusterRole", Name: "runner"}, agent))
	assertLines(t, paths(mustExplain(t, snap, agent)), []string{
		"run-as * ClusterRoleBinding/both: can run pods as any ServiceAccount in the cluster and mount any Secret there",
		"run-as agents RoleBinding/agents/local: can run pods as any ServiceAccount in namespace agents and mount any Secret there",
		"exec-into * ClusterRoleBinding/both: can run commands in pods in the cluster and use their ServiceAccount tokens",
		"exec-into agents RoleBinding/agents/local: can run commands in pods in namespace agents and use their ServiceAccount tokens",
	})
}

func TestExplain_PathsNameThePrivilegedServiceAccountsInScope(t *testing.T) {
	others := []option{
		serviceAccount(agent, nil),
		clusterGrant(account("agents", "root"), fullWildcard),
		clusterGrant(account("agents", "reader"), rule("", "secrets", "get")),
		clusterGrant(account("agents", "harmless"), getPods),
		clusterGrant(account("other", "root"), fullWildcard),
		clusterGrant(user("root"), fullWildcard),
	}
	create := rule("", "pods", "create")
	inNamespace := mustExplain(t, snapshot(append(others, grantIn("agents", agent, create))...), agent)
	if got, want := paths(inNamespace)[0], " > ServiceAccount/agents/reader=HIGH > ServiceAccount/agents/root=CRITICAL"; !strings.HasSuffix(got, "there"+want) {
		t.Errorf("path = %s\nwant targets %s", got, want)
	}
	everywhere := mustExplain(t, snapshot(append(others, clusterGrant(agent, create, rule("", "secrets", "get")))...), agent)
	if got, want := paths(everywhere)[0], " > ServiceAccount/agents/reader=HIGH > ServiceAccount/agents/root=CRITICAL > ServiceAccount/other/root=CRITICAL"; !strings.HasSuffix(got, "there"+want) {
		t.Errorf("path = %s\nwant targets %s", got, want)
	}
}

func TestExplain_InheritedPermissionsMakeATargetPrivileged(t *testing.T) {
	snap := snapshot(serviceAccount(account("agents", "web"), nil), clusterGrant(group("system:serviceaccounts"), rule("", "secrets", "get")),
		grantIn("agents", user("alice"), rule("", "pods", "create")))
	got := paths(mustExplain(t, snap, user("alice")))
	if len(got) != 1 || !strings.HasSuffix(got[0], " > ServiceAccount/agents/web=HIGH") {
		t.Errorf("paths = %v", got)
	}
}

func TestExplain_DuplicateServiceAccountObjectsMountUnlessAllTurnItOff(t *testing.T) {
	off := func(sa *corev1.ServiceAccount) { v := false; sa.AutomountServiceAccountToken = &v }
	for _, order := range [][]option{{serviceAccount(agent, off), serviceAccount(agent, nil)}, {serviceAccount(agent, nil), serviceAccount(agent, off)}} {
		snap := snapshot(append(order, clusterGrant(agent, rule("", "secrets", "get")), workload("Pod", "a", agent, nil, nil))...)
		if findingOf(mustExplain(t, snap, agent).Findings, "AG008", agent) == nil {
			t.Error("AG008 must not depend on the order of duplicate definitions")
		}
	}
}

func TestExplain_AWildcardLimitedToNamesIsNotFullControl(t *testing.T) {
	for _, p := range mustExplain(t, snapshot(clusterGrant(agent, rule("*", "*", "*", "one"))), agent).EscalationPaths {
		if p.Kind == "full-control" {
			t.Errorf("unexpected path %+v", p)
		}
	}
}
