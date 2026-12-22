package audit

import (
	"strings"
	"testing"
)

func access(t *testing.T, verb, resource, subresource, namespace string) *Access {
	t.Helper()
	a, warning, err := ParseAccess(verb, resource, subresource, namespace)
	if err != nil || warning != "" {
		t.Fatalf("ParseAccess(%s %s) = %q, %v", verb, resource, warning, err)
	}
	return a
}

func TestParseAccess_ReadsTypesAsKubectlDoes(t *testing.T) {
	for text, want := range map[string]string{
		"secrets": "get secrets", "secret/db": "get secrets named db", "deploy": "get deployments (API group apps)",
		"deployments.apps/web": "get deployments (API group apps) named web", "deployments.v1.apps": "get deployments (API group apps)", "widgets.example.com": "get widgets (API group example.com)",
	} {
		if got := access(t, "get", text, "", "").String(); got != want {
			t.Errorf("%s = %q, want %q", text, got, want)
		}
	}
	if got := access(t, "create", "pod", "exec", "ops").String(); got != "create pods/exec in namespace ops" {
		t.Errorf("subresource = %q", got)
	}
	for _, unlikely := range []string{"secretz", "deployments.app", "secrets.core"} {
		if _, warning, err := ParseAccess("get", unlikely, "", ""); err != nil || !strings.Contains(warning, strings.Split(unlikely, ".")[0]) {
			t.Errorf("%s: warning = %q, error = %v, want a warning", unlikely, warning, err)
		}
	}
	for _, bad := range [][2]string{{"", "pods"}, {"get", ""}, {"get", "pods/"}, {"get", "pods."}} {
		if _, _, err := ParseAccess(bad[0], bad[1], "", ""); err == nil {
			t.Errorf("%q must be an error", bad)
		}
	}
}

func TestPaths_ToAPermission(t *testing.T) {
	reader, ops := account("ops", "reader"), user("ops")
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(reader, nil), grantIn("ops", reader, rule("", "secrets", "get", "db")),
		grantIn("ops", agent, createPods), clusterGrant(ops, everything), grantIn("shop", user("shop"), readSecrets), clusterGrant(user("deployer"), rule("apps", "deployments", "patch", "web")),
		grantIn("ops", user("binder"), rbacRule("clusterroles", "bind"), rbacRule("rolebindings", "create")))
	for _, tt := range []struct {
		resource, namespace string
		want                map[Subject]string
	}{
		{"secrets", "ops", map[Subject]string{
			reader: "holds GOAL", agent: "run-as GOAL", ops: "holds GOAL", user("shop"): "", user("deployer"): "run-as GOAL", user("binder"): "rbac-escalate GOAL",
		}},
		{"secrets/db", "ops", map[Subject]string{reader: "holds GOAL"}},
		{"secrets/other", "ops", map[Subject]string{reader: "", agent: "run-as GOAL", ops: "holds GOAL"}},
		{"secrets", "", map[Subject]string{reader: "holds GOAL", user("shop"): "holds GOAL"}},
		{"configmaps", "ops", map[Subject]string{reader: "", agent: "run-as GOAL", user("shop"): ""}},
		{"services", "ops", map[Subject]string{reader: "", agent: "", ops: "holds GOAL"}},
	} {
		goal := access(t, "get", tt.resource, "", tt.namespace)
		r := mustPaths(t, snap, nil, PathOptions{Access: goal})
		for s, want := range tt.want {
			if got := strings.ReplaceAll(route(r, s, goal.String()), goal.String(), "GOAL"); got != want {
				t.Errorf("%s, %s = %q, want %q", goal, s, got, want)
			}
		}
	}
}

func TestPaths_ToAPermissionThatANamespaceCannotGive(t *testing.T) {
	ops, reader := account("ops", "admin"), user("reader")
	snap := snapshot(serviceAccount(ops, nil), grantIn("ops", ops, everything), clusterGrant(reader, rule("", "nodes", "get")),
		grantIn("ops", user("named"), rule("", "configmaps", "create", "x")), clusterGrant(user("exec"), rule("", "pods/exec", "create", "x")))
	nodes := access(t, "get", "nodes", "", "")
	if r := mustPaths(t, snap, nil, PathOptions{Access: nodes}); len(r.Paths) != 1 || r.Paths[0].From != reader {
		t.Errorf("get nodes: %+v, want only the one with a ClusterRoleBinding", r.Paths)
	}
	for _, tt := range []struct {
		access *Access
		from   Subject
		want   string
	}{
		{access(t, "create", "configmaps", "", "ops"), user("named"), ""}, // the API server does not know the name when it decides
		{access(t, "create", "pods", "exec", "ops"), user("exec"), "holds "},
	} {
		if got := route(mustPaths(t, snap, nil, PathOptions{Access: tt.access}), tt.from, tt.access.String()); !strings.HasPrefix(got, tt.want) || tt.want == "" && got != "" {
			t.Errorf("%s: %s = %q", tt.access, tt.from, got)
		}
	}
	a, warning, err := ParseAccess("get", "node", "", "ops")
	if err != nil || a.Namespace != "" || !strings.Contains(warning, "no namespace") {
		t.Errorf("a type without a namespace: %+v, %q, %v", a, warning, err)
	}
}
