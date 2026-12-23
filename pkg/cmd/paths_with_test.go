package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "manifest.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// harmlessDeploy takes away what the role of deployer allows.
const harmlessDeploy = `
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: deploy, namespace: ops}
rules: [{apiGroups: [apps], resources: [deployments], verbs: [get]}]
`

func TestPathsWith_PrintsWhatTheChangeAddsAndRemoves(t *testing.T) {
	const (
		added = `added: 1 path
  cluster-admin: ServiceAccount/ci/bot, 2 steps
    1. run-as -> ServiceAccount/ops/admin: patch on deployments (API group apps) in namespace ops, through RoleBinding/ops/deploy to Role/ops/deploy
    2. full-control -> cluster-admin: * on * (API group *) cluster-wide, through ClusterRoleBinding/admin to ClusterRole/cluster-admin
`
		noneAdded = "added: none, which is not proof of safety: the steps do not cover every permission\n"
	)
	riskyRole := strings.Replace(harmlessDeploy, "verbs: [get]", "verbs: [patch]", 1)
	base, risky := writeTemp(t, strings.Replace(deployer, "verbs: [patch]", "verbs: [get]", 1)), writeTemp(t, deployer)

	r := run(t, riskyRole, "paths", "--to", "cluster-admin", "-f", base, "--with", "-")
	if r.code() != 2 || r.stdout != added+"removed: none\n" {
		t.Errorf("a risky change: exit code %d, stdout = %s", r.code(), r.stdout)
	}
	r = run(t, "", "paths", "--to", "cluster-admin", "-f", risky, "--with", writeTemp(t, harmlessDeploy))
	if want := noneAdded + strings.Replace(added, "added", "removed", 1); r.code() != 0 || r.stdout != want {
		t.Errorf("a change that helps: exit code %d, stdout = %s, want %s", r.code(), r.stdout, want)
	}
	r = run(t, "", "paths", "--to", "cluster-admin", "-f", risky, "--with", risky)
	if r.code() != 0 || r.stdout != noneAdded+"removed: none\n" {
		t.Errorf("no change: exit code %d, stdout = %s", r.code(), r.stdout)
	}

	r = run(t, riskyRole, "paths", "ci/bot", "-f", base, "--with", "-", "-o", "json")
	out := decode[struct {
		SchemaVersion, Command string
		Goals                  []string
		Added, Removed         []audit.Path
	}](t, r.stdout)
	if r.code() != 2 || out.SchemaVersion == "" || out.Command != "paths" || len(out.Goals) != 2 || len(out.Added) != 2 || out.Removed == nil {
		t.Errorf("exit code %d, output = %+v", r.code(), out)
	}
	if r = run(t, riskyRole, "paths", "ci/bot", "-f", base, "--with", "-", "-o", "yaml"); r.code() != 2 || !strings.Contains(r.stdout, "\nremoved: []\n") {
		t.Errorf("yaml: exit code %d, stdout = %s", r.code(), r.stdout)
	}
}

func TestPathsWith_RejectsWhatItCannotCompare(t *testing.T) {
	base := writeTemp(t, deployer)
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"-f", "-", "--with", "-"}, "stdin"},
		{[]string{"-f", base, "--with", "does/not/exist"}, "--with"},
		{[]string{"-f", base, "--with", ""}, "--with"},
		{[]string{"-f", base, "--with", writeTemp(t, "a: b")}, "no RBAC or workload objects"},
	} {
		r := run(t, deployer, append([]string{"paths", "--to", "cluster-admin"}, tt.args...)...)
		if r.code() != 1 || !strings.Contains(r.err.Error(), tt.want) || r.stdout != "" {
			t.Errorf("%q: exit code %d, error = %v, want %q", tt.args, r.code(), r.err, tt.want)
		}
	}
}

func TestPathsWith_PutsTheChangeIntoTheNamespaceOfTheFlag(t *testing.T) {
	base := writeTemp(t, strings.Replace(deployer, "verbs: [patch]", "verbs: [get]", 1))
	change := strings.NewReplacer("verbs: [get]", "verbs: [patch]", ", namespace: ops", "").Replace(harmlessDeploy)
	for namespace, want := range map[string]int{"ops": 2, "other": 0} {
		if r := run(t, change, "paths", "--to", "cluster-admin", "-f", base, "--with", "-", "-n", namespace); r.code() != want {
			t.Errorf("-n %s: exit code %d (%v), want %d", namespace, r.code(), r.err, want)
		}
	}
}
