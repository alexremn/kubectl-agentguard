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

const noneAdded = "added: none, which is not proof of safety: the steps do not cover every permission\n"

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
	)
	riskyRole := strings.Replace(harmlessDeploy, "verbs: [get]", "verbs: [patch]", 1)
	base, risky := writeTemp(t, strings.Replace(deployer, "verbs: [patch]", "verbs: [get]", 1)), writeTemp(t, deployer)

	r := run(t, riskyRole, "paths", "--to", "cluster-admin", "-f", base, "--with", "-")
	if r.code() != 2 || r.stdout != added+"removed: none\nadded for pods: none\n" {
		t.Errorf("a risky change: exit code %d, stdout = %s", r.code(), r.stdout)
	}
	r = run(t, "", "paths", "--to", "cluster-admin", "-f", risky, "--with", writeTemp(t, harmlessDeploy))
	if want := noneAdded + strings.Replace(added, "added", "removed", 1) + "added for pods: none\n"; r.code() != 0 || r.stdout != want {
		t.Errorf("a change that helps: exit code %d, stdout = %s, want %s", r.code(), r.stdout, want)
	}
	r = run(t, "", "paths", "--to", "cluster-admin", "-f", risky, "--with", risky)
	if r.code() != 0 || r.stdout != noneAdded+"removed: none\nadded for pods: none\n" {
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
		{[]string{"-f", base, "--with", writeTemp(t, "{apiVersion: v1, kind: PersistentVolume, metadata: {name: disk}}")}, "no RBAC or workload objects"},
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

func TestPathsWith_ANewPodOfSomebodyWithAPathFailsTheGate(t *testing.T) {
	const (
		pod  = "{apiVersion: v1, kind: Pod, metadata: {name: new, namespace: ops}, spec: {serviceAccountName: admin}}"
		want = noneAdded + `removed: none
added for pods: 1 path
  cluster-admin: Pod/ops/new as ServiceAccount/ops/admin, 1 step
    1. full-control -> cluster-admin: * on * (API group *) cluster-wide, through ClusterRoleBinding/admin to ClusterRole/cluster-admin
`
	)
	base := writeTemp(t, deployer)
	if r := run(t, pod, "paths", "--to", "cluster-admin", "-f", base, "--with", "-"); r.code() != 2 || r.stdout != want {
		t.Errorf("exit code %d, stdout = %s, want %s", r.code(), r.stdout, want)
	}
	r := run(t, pod, "paths", "--to", "cluster-admin", "-f", base, "--with", "-", "-o", "json")
	out := decode[audit.PathChanges](t, r.stdout)
	if r.code() != 2 || len(out.AddedForPods) != 1 || out.AddedForPods[0].Workload.Name != "new" || out.AddedForPods[0].From.Name != "admin" || len(out.AddedForPods[0].Steps) != 1 {
		t.Errorf("exit code %d, output = %s", r.code(), r.stdout)
	}
	r = run(t, pod, "paths", "--to", "cluster-admin", "-f", writeTemp(t, deployer+"---\n"+pod), "--with", "-", "-o", "json")
	if r.code() != 0 || !strings.Contains(r.stdout, `"addedForPods": []`) {
		t.Errorf("the same pod again: exit code %d, stdout = %s", r.code(), r.stdout)
	}
}

// EKS mounts the token for the IAM role also when the pod does not want that of the ServiceAccount.
func TestPathsWith_ANewPodWithoutATokenStillHasTheIAMRole(t *testing.T) {
	const pod = "{apiVersion: v1, kind: Pod, metadata: {name: new, namespace: agents}, spec: {automountServiceAccountToken: false, serviceAccountName: ACCOUNT}}"
	for account, want := range map[string]int{"ag009-aws-admin-agent": 2, "ops-agent": 0} {
		r := run(t, strings.Replace(pod, "ACCOUNT", account, 1), "paths", "--to", "aws-admin",
			"-f", "../../examples/vulnerable-agent.yaml", "--iam-dir", "../../examples/iam", "--with", "-")
		if r.code() != want || strings.Contains(r.stdout, "aws-admin: Pod/agents/new as ServiceAccount/agents/"+account) != (want == 2) {
			t.Errorf("%s: exit code %d, want %d, stdout = %s", account, r.code(), want, r.stdout)
		}
	}
}

func TestPaths_EKSCluster(t *testing.T) {
	entry := func(name, cluster string) string {
		return `resource "aws_eks_access_policy_association" "` + name + `" {
  cluster_name  = "` + cluster + `"
  principal_arn = "arn:aws:iam::111122223333:role/` + name + `"
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"
  access_scope { type = "cluster" }
}
`
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(entry("a", "prod")+entry("b", "test")), 0o600); err != nil {
		t.Fatal(err)
	}
	base := writeTemp(t, deployer)
	twoClusters := func(more ...string) []string {
		return append([]string{"paths", "--to", "cluster-admin", "-f", base, "--iam-dir", dir}, more...)
	}
	if r := run(t, "", twoClusters()...); r.code() != 1 || !strings.Contains(r.err.Error(), "prod, test") || !strings.Contains(r.err.Error(), "--eks-cluster") {
		t.Errorf("two clusters: exit code %d, error = %v", r.code(), r.err)
	}
	r := run(t, "", twoClusters("--eks-cluster", "prod")...)
	if r.code() != 0 || !strings.Contains(r.stdout, "IAMRole/a, 1 step") || strings.Contains(r.stdout, "IAMRole/b") {
		t.Errorf("one of them: exit code %d, stdout = %s", r.code(), r.stdout)
	}
	if r := run(t, "", "paths", "--to", "cluster-admin", "-f", base, "--eks-cluster", "prod"); r.code() != 1 || !strings.Contains(r.err.Error(), "--iam-dir") {
		t.Errorf("without --iam-dir: exit code %d, error = %v", r.code(), r.err)
	}
}

func TestAudit_ReadsManifestsNextToAnAWSAuthThatIsWrong(t *testing.T) {
	for _, data := range []string{"{mapRoles: [{rolearn: x}]}", "[1]", "x", "{mapRoles: 1}"} {
		wrong := deployer + "\n---\n{apiVersion: v1, kind: ConfigMap, metadata: {name: aws-auth, namespace: kube-system}, data: " + data + "}\n"
		if r, plain := run(t, "", "audit", "-f", writeTemp(t, wrong)), run(t, "", "audit", "-f", writeTemp(t, deployer)); r.code() != plain.code() || r.err != nil && plain.err == nil {
			t.Errorf("%s: exit code %d, want %d; error = %v", data, r.code(), plain.code(), r.err)
		}
		if r := run(t, "", "paths", "--to", "cluster-admin", "-f", writeTemp(t, wrong)); r.code() != 0 || !strings.Contains(r.stdout+r.stderr, "aws-auth") {
			t.Errorf("%s: paths: exit code %d, output = %s%s, want a warning", data, r.code(), r.stdout, r.stderr)
		}
	}
}
