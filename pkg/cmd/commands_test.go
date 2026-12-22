package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"k8s.io/cli-runtime/pkg/genericiooptions"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

type result struct {
	stdout, stderr string
	err            error
}

// code is the exit code that the process would have.
func (r result) code() int {
	var exit *ExitError
	switch {
	case r.err == nil:
		return 0
	case errors.As(r.err, &exit):
		return exit.Code
	default:
		return 1
	}
}

// run executes the whole command tree, with a kubeconfig that cannot be loaded: a command that needs a cluster fails.
func run(t *testing.T, stdin string, args ...string) result {
	t.Helper()
	streams, in, out, errOut := genericiooptions.NewTestIOStreams()
	in.WriteString(stdin)
	root := NewRootCmd(streams)
	root.SetArgs(append(args, "--kubeconfig", filepath.Join(t.TempDir(), "missing")))
	err := root.Execute()
	return result{out.String(), errOut.String(), err}
}

func mustRun(t *testing.T, stdin string, args ...string) result {
	t.Helper()
	r := run(t, stdin, args...)
	if r.err != nil {
		t.Fatalf("%v: error = %v", args, r.err)
	}
	return r
}

// manifest binds agents/ai-agent to a role with a HIGH finding (it lists Secrets) and to a role that is not defined,
// and gives shop/cashier and the User jane a harmless role.
const manifest = `
apiVersion: v1
kind: ServiceAccount
metadata: {name: ai-agent, namespace: agents}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: secrets, namespace: agents}
rules:
- {apiGroups: [""], resources: [secrets, configmaps], verbs: [get, list]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: secrets, namespace: agents}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: secrets}
subjects: [{kind: ServiceAccount, name: ai-agent}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: unknown, namespace: agents}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: gone}
subjects: [{kind: ServiceAccount, name: ai-agent}]
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: cashier, namespace: shop, labels: {tier: front}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: viewers}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
subjects:
- {kind: ServiceAccount, name: cashier, namespace: shop}
- {kind: User, name: jane, apiGroup: rbac.authorization.k8s.io}
`

const unresolved = "RoleBinding agents/unknown references ClusterRole gone, which was not found: its grants are unknown"

type auditOutput struct {
	Mode     string
	FailOn   string
	Failed   bool
	Subjects []struct{ Subject audit.Subject }
	Findings []audit.Finding
	Warnings []string
}

func decode[T any](t *testing.T, text string) T {
	t.Helper()
	var out T
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, text)
	}
	return out
}

func auditJSON(t *testing.T, stdin string, args ...string) auditOutput {
	t.Helper()
	r := run(t, stdin, append([]string{"audit", "-f", "-", "-o", "json"}, args...)...)
	if r.code() == 1 {
		t.Fatalf("%v: error = %v", args, r.err)
	}
	return decode[auditOutput](t, r.stdout)
}

func subjectsOf(out auditOutput) []string {
	names := make([]string, 0, len(out.Subjects))
	for _, s := range out.Subjects {
		names = append(names, s.Subject.String())
	}
	return names
}

func TestAudit_ExitCodeSaysWhetherAFindingReachesFailOn(t *testing.T) {
	for _, tt := range []struct {
		failOn string
		want   int
	}{{"low", 2}, {"high", 2}, {"HIGH", 2}, {"critical", 0}} {
		if r := run(t, manifest, "audit", "-f", "-", "--fail-on", tt.failOn); r.code() != tt.want {
			t.Errorf("--fail-on %s: exit code = %d (%v), want %d", tt.failOn, r.code(), r.err, tt.want)
		}
	}
	r := run(t, manifest, "audit", "-f", "-")
	var exit *ExitError
	if !errors.As(r.err, &exit) || exit.Code != 2 || exit.Err != nil {
		t.Errorf("the default is low and findings are no error to print, got %v", r.err)
	}
	if r := run(t, manifest, "audit", "-f", "-", "--subject", "shop/cashier"); r.code() != 0 {
		t.Errorf("no findings: exit code = %d (%v), want 0", r.code(), r.err)
	}
}

func TestAudit_OutputSaysHowTheAuditRan(t *testing.T) {
	failed, passed := auditJSON(t, manifest), auditJSON(t, manifest, "--fail-on", "critical")
	if failed.Mode != "offline" || failed.FailOn != "LOW" || !failed.Failed {
		t.Errorf("got mode %s, failOn %s, failed %v", failed.Mode, failed.FailOn, failed.Failed)
	}
	if passed.FailOn != "CRITICAL" || passed.Failed || len(passed.Findings) != 1 {
		t.Errorf("got failOn %s, failed %v, %d findings", passed.FailOn, passed.Failed, len(passed.Findings))
	}
}

func TestAudit_SelectsSubjectsByItsFlags(t *testing.T) {
	const agent, cashier, jane = "ServiceAccount/agents/ai-agent", "ServiceAccount/shop/cashier", "User/jane"
	for _, tt := range []struct {
		name string
		args []string
		want []string
	}{
		{"the heuristics by default", nil, []string{agent}},
		{"--all-subjects", []string{"--all-subjects"}, []string{agent, cashier, jane}},
		{"--agent-label", []string{"--agent-label", "tier in (front)"}, []string{cashier}},
		{"--subject, repeated", []string{"--subject", "user:jane", "--subject", "shop/cashier"}, []string{cashier, jane}},
		{"-n", []string{"--all-subjects", "-n", "shop"}, []string{cashier, jane}},
		{"-A wins over -n", []string{"--all-subjects", "-n", "shop", "-A"}, []string{agent, cashier, jane}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := subjectsOf(auditJSON(t, manifest, tt.args...)); !slices.Equal(got, tt.want) {
				t.Errorf("subjects = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAudit_NamespaceFlagPlacesObjectsWithoutANamespace(t *testing.T) {
	const account = "{apiVersion: v1, kind: ServiceAccount, metadata: {name: ai-agent}}"
	for _, tt := range []struct {
		args []string
		want string
	}{
		{nil, "ServiceAccount/default/ai-agent"},
		{[]string{"-n", "shop"}, "ServiceAccount/shop/ai-agent"},
	} {
		if got := subjectsOf(auditJSON(t, account, tt.args...)); !slices.Equal(got, []string{tt.want}) {
			t.Errorf("%v: subjects = %v, want %s", tt.args, got, tt.want)
		}
	}
}

func TestAudit_ReadsEveryFilenameAndTakesACommaLiterally(t *testing.T) {
	dir := t.TempDir()
	account := func(name string) string {
		return "{apiVersion: v1, kind: ServiceAccount, metadata: {name: " + name + ", namespace: agents}}"
	}
	comma := filepath.Join(dir, "a,b.yaml")
	if err := os.WriteFile(comma, []byte(account("one")), 0o600); err != nil {
		t.Fatal(err)
	}
	got := subjectsOf(auditJSON(t, account("two"), "-f", comma))
	if want := []string{"ServiceAccount/agents/one", "ServiceAccount/agents/two"}; !slices.Equal(got, want) {
		t.Errorf("subjects = %v, want %v", got, want)
	}
}

func TestAudit_IAMDirAddsAG007(t *testing.T) {
	dir := t.TempDir()
	policy := `{"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}`
	if err := os.WriteFile(filepath.Join(dir, "policy.json"), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	has := func(out auditOutput) bool {
		return slices.ContainsFunc(out.Findings, func(f audit.Finding) bool { return f.RuleID == "AG007" })
	}
	if !has(auditJSON(t, manifest, "--iam-dir", dir)) || has(auditJSON(t, manifest)) {
		t.Error("want AG007 with --iam-dir and not without")
	}
}

func TestAudit_WarningsGoToStderrOnlyWhenTheFormatCannotCarryThem(t *testing.T) {
	for format, note := range map[string]string{"table": nodeNote + "\n", "sarif": ""} {
		if r := run(t, manifest, "audit", "-f", "-", "-o", format); r.stderr != "warning: "+unresolved+"\n"+note || strings.Contains(r.stdout, "gone") {
			t.Errorf("%s: stderr = %q", format, r.stderr)
		}
	}
	for _, format := range []string{"json", "yaml"} {
		if r := run(t, manifest, "audit", "-f", "-", "-o", format); r.stderr != "" || !strings.Contains(r.stdout, "references ClusterRole gone") {
			t.Errorf("%s: stderr = %q, stdout = %s", format, r.stderr, r.stdout)
		}
	}
}

func TestAudit_StrictFailsWhenTheInputWasNotFullyAudited(t *testing.T) {
	complete := strings.Replace(manifest, "name: gone", "name: view", 1)
	harmless := strings.Replace(manifest, "resources: [secrets, configmaps]", "resources: [configmaps]", 1)
	anotherGone := harmless + "---\n" + `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: unknown}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: gone}
subjects: [{kind: User, name: jane}]
`
	const incomplete = "the input was not fully audited"
	for _, tt := range []struct {
		name, manifest string
		args           []string
		wantCode       int
		wantErr        string
	}{
		{"a warning without the flag", harmless, nil, 0, ""},
		{"a warning", harmless, []string{"--strict"}, 1, "--strict: 1 warning: " + incomplete},
		{"two warnings", anotherGone, []string{"--strict"}, 1, "--strict: 2 warnings: " + incomplete},
		{"a warning and a gating finding", manifest, []string{"--strict"}, 2, ""},
		{"a warning and a finding below --fail-on", manifest, []string{"--strict", "--fail-on", "critical"}, 1, "--strict: 1 warning: " + incomplete},
		{"a finding and no warning", complete, []string{"--strict"}, 2, ""},
		{"neither", complete, []string{"--strict", "--subject", "shop/cashier"}, 0, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := run(t, tt.manifest, append([]string{"audit", "-f", "-"}, tt.args...)...)
			if r.code() != tt.wantCode {
				t.Errorf("exit code = %d (%v), want %d", r.code(), r.err, tt.wantCode)
			}
			if tt.wantErr != "" && (r.err == nil || r.err.Error() != tt.wantErr) {
				t.Errorf("error = %v, want %q", r.err, tt.wantErr)
			}
		})
	}
}

func TestAudit_StrictPrintsTheSameReport(t *testing.T) {
	for _, format := range []string{"table", "json", "yaml", "sarif"} {
		args := []string{"audit", "-f", "-", "--fail-on", "critical", "-o", format}
		plain, strict := run(t, manifest, args...), run(t, manifest, slices.Concat(args, []string{"--strict"})...)
		if strict.stdout != plain.stdout || strict.stderr != plain.stderr || plain.stdout == "" {
			t.Errorf("%s: with --strict\n%s%s\nwithout\n%s%s", format, strict.stdout, strict.stderr, plain.stdout, plain.stderr)
		}
	}
}

// hostileText clears a terminal, and starts a line that a GitHub Actions runner takes as a command.
const hostileText = "x\x1b[2J\r\n::error title=pwned::"

func TestCommands_WarningsQuoteHostileNamesOnOneLine(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "manifest.yaml"), []byte(strings.Replace(manifest, "name: gone", `name: "x\e[2J\r\n::error title=pwned::"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("manifest.yaml", filepath.Join(dir, hostileText+".yaml")); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"audit"}, {"audit", "-o", "sarif"}, {"explain", "agents/ai-agent"}, {"suggest", "agents/ai-agent"},
		{"paths", "agents/ai-agent"}, {"who-can", "get", "secrets"}} {
		r := run(t, "", append(args, "-f", dir)...)
		lines := strings.Split(strings.TrimSuffix(strings.TrimSuffix(r.stderr, nodeNote+"\n"), "\n"), "\n")
		if len(lines) != 2 || strings.Count(r.stderr, "x?[2J??::error title=pwned::") != 2 {
			t.Errorf("%v: want one line for the role and one for the link, got %q", args, r.stderr)
		}
		for _, line := range lines {
			if !strings.HasPrefix(line, "warning: ") || strings.ContainsAny(line, "\x1b\r") {
				t.Errorf("%v: line = %q", args, line)
			}
		}
	}
}

func TestCommands_RejectInvalidUsage(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want string // in the error
	}{
		{[]string{"audit", "-f", "-", "-o", "xml"}, "table|json|yaml|sarif"},
		{[]string{"explain", "-f", "-", "agents/ai-agent", "-o", "sarif"}, "table|json|yaml"},
		{[]string{"suggest", "-f", "-", "agents/ai-agent", "-o", "table"}, "yaml|json"},
		{[]string{"audit", "-f", "-", "--fail-on", "severe"}, "low|medium|high|critical"},
		{[]string{"audit", "-f", "-", "--subject", "ai-agent"}, "<namespace>/<name>"},
		{[]string{"explain", "-f", "-", "ai-agent"}, "<namespace>/<name>"},
		{[]string{"suggest", "-f", "-", "ai-agent"}, "<namespace>/<name>"},
		{[]string{"audit", "-f", "-", "--agent-label", "a in"}, "--agent-label"},
		{[]string{"audit", "-f", "-", "--all-subjects", "--agent-label", "a=b"}, "agent-label"},
		{[]string{"audit", "-f", "-", "--all-subjects", "--subject", "a/b"}, "subject"},
		{[]string{"audit", "-f", "-", "--agent-label", "a=b", "--subject", "a/b"}, "subject"},
		{[]string{"audit", "-f", "-", "extra"}, "extra"},
		{[]string{"explain", "-f", "-"}, "1 arg"},
		{[]string{"suggest", "-f", "-", "a/b", "c/d"}, "1 arg"},
		{[]string{"audit", "-f", "-", "--iam-dir", "does-not-exist"}, "does-not-exist"},
		{[]string{"suggest", "agents/ai-agent", "-f", "-", "--iam-dir", "does-not-exist"}, "does-not-exist"},
		{[]string{"audit", "-f", "-", "--iam-dir", ""}, "IAM"},
		{[]string{"audit", "-f", "does-not-exist.yaml"}, "does-not-exist.yaml"},
		{[]string{"audit", "-f", "-", "--baseline", ""}, "--baseline"},
		{[]string{"audit", "-f", "-", "--baseline", "does-not-exist.json"}, "does-not-exist.json"},
		{[]string{"audit", "-f", "-", "--baseline", "commands_test.go"}, "audit -o json"},
		{[]string{"audit", "-f", ""}, "no such file"},
		{[]string{"audit", "-f", "-", "--subject", "agents/nobody"}, "subject not found: ServiceAccount/agents/nobody"},
		{[]string{"explain", "-f", "-", "agents/nobody"}, "subject not found: ServiceAccount/agents/nobody"},
		{[]string{"suggest", "-f", "-", "agents/nobody"}, "subject not found: ServiceAccount/agents/nobody"},
		{[]string{"paths", "-f", "-", "agents/nobody"}, "subject not found: ServiceAccount/agents/nobody"},
		{[]string{"paths", "-f", "-"}, "--to"},
		{[]string{"paths", "-f", "-", "--to", "root"}, "cluster-admin"},
		{[]string{"paths", "-f", "-", "--to", "aws-admin"}, "--iam-dir"},
		{[]string{"paths", "-f", "-", "agents/ai-agent", "-o", "sarif"}, "table|json|yaml"},
		{[]string{"who-can", "-f", "-", "get"}, "2 arg"},
		{[]string{"who-can", "-f", "-", "get", "pods/"}, "TYPE"},
	} {
		r := run(t, manifest, tt.args...)
		if r.code() != 1 || !strings.Contains(r.err.Error(), tt.want) {
			t.Errorf("%v: exit code %d, error %v, want 1 and %q", tt.args, r.code(), r.err, tt.want)
		}
		if r.stdout != "" {
			t.Errorf("%v: wrote to stdout: %s", tt.args, r.stdout)
		}
	}
}

// The other tests prove the other half: run always passes a kubeconfig that does not exist.
func TestCommands_WithoutFilenameNeedAKubeconfig(t *testing.T) {
	for _, args := range [][]string{{"audit"}, {"explain", "agents/ai-agent"}, {"suggest", "agents/ai-agent"}} {
		if r := run(t, manifest, args...); r.code() != 1 || !strings.Contains(r.err.Error(), "missing") {
			t.Errorf("%v: exit code %d, error %v, want 1 and the path of the kubeconfig", args, r.code(), r.err)
		}
	}
}

func TestExplain_WritesOneSubjectInEveryFormat(t *testing.T) {
	table := mustRun(t, manifest, "explain", "agents/ai-agent", "-f", "-")
	if !strings.Contains(table.stdout, "Subject:       ServiceAccount/agents/ai-agent") || table.stderr != "warning: "+unresolved+"\n" {
		t.Errorf("stdout = %s\nstderr = %q", table.stdout, table.stderr)
	}
	asJSON := mustRun(t, manifest, "explain", "system:serviceaccount:agents:ai-agent", "-f", "-", "-o", "json")
	explanation := decode[audit.Explanation](t, asJSON.stdout)
	if explanation.BlastRadius != audit.SeverityHigh || len(explanation.Findings) != 1 || !slices.Equal(explanation.Warnings, []string{unresolved}) || asJSON.stderr != "" {
		t.Errorf("got %+v, stderr %q", explanation, asJSON.stderr)
	}
	if r := mustRun(t, manifest, "explain", "user:jane", "-f", "-", "-o", "yaml"); !strings.Contains(r.stdout, "command: explain\n") {
		t.Errorf("yaml = %s", r.stdout)
	}
}

func TestSuggest_PrintsAManifestThatTheToolReadsBackWithoutWarnings(t *testing.T) {
	r := mustRun(t, manifest, "suggest", "agents/ai-agent", "-f", "-")
	if r.stderr != "warning: "+unresolved+"\n" {
		t.Errorf("stderr = %q", r.stderr)
	}
	snap, err := kube.LoadFiles([]string{"-"}, strings.NewReader(r.stdout), "")
	if err != nil {
		t.Fatalf("LoadFiles() error = %v\n%s", err, r.stdout)
	}
	if len(snap.Warnings) != 0 || len(snap.Roles) != 1 || len(snap.ClusterRoles) != 0 {
		t.Fatalf("got %d Roles, %d ClusterRoles, warnings %q", len(snap.Roles), len(snap.ClusterRoles), snap.Warnings)
	}
	if role := snap.Roles[0]; role.Name != "ai-agent-7affdb57-least-privilege" || len(role.Rules) != 1 || !slices.Equal(role.Rules[0].Resources, []string{"configmaps"}) {
		t.Errorf("role = %+v", role)
	}
}

func TestSuggest_JSONCarriesTheWarnings(t *testing.T) {
	r := mustRun(t, manifest, "suggest", "agents/ai-agent", "-f", "-", "-o", "json")
	if got := decode[audit.Suggestion](t, r.stdout); len(got.Roles) != 1 || !slices.Equal(got.Warnings, []string{unresolved}) || r.stderr != "" {
		t.Errorf("got %+v, stderr %q", got, r.stderr)
	}
}

const deployer = `
apiVersion: v1
kind: ServiceAccount
metadata: {name: admin, namespace: ops}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: admin, namespace: ops}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: deploy, namespace: ops}
rules: [{apiGroups: [apps], resources: [deployments], verbs: [patch]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: deploy, namespace: ops}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: deploy}
subjects: [{kind: ServiceAccount, name: bot, namespace: ci}]
`

func TestPaths_PrintsEveryStep(t *testing.T) {
	const want = `cluster-admin: reached by 1 of 1 subject
  ServiceAccount/ci/bot, 2 steps
    1. run-as -> ServiceAccount/ops/admin: patch on deployments (API group apps) in namespace ops, through RoleBinding/ops/deploy to Role/ops/deploy
    2. full-control -> cluster-admin: * on * (API group *) cluster-wide, through ClusterRoleBinding/admin to ClusterRole/cluster-admin
`
	if r := mustRun(t, deployer, "paths", "ci/bot", "--to", "cluster-admin", "-f", "-"); r.stdout != want {
		t.Errorf("stdout = %s, want %s", r.stdout, want)
	}
	if r := mustRun(t, deployer, "paths", "--to", "ci/bot", "-f", "-"); !strings.Contains(r.stdout, "ServiceAccount/ci/bot: reached by 1 of 1 subject") {
		t.Errorf("stdout = %s, want the cluster-admin", r.stdout)
	}
	if r := mustRun(t, manifest, "paths", "agents/ai-agent", "--to", "cluster-admin", "-f", "-"); !strings.Contains(r.stdout, "not proof of safety") {
		t.Errorf("stdout = %s, want to hear that no path is no proof", r.stdout)
	}
}

func TestWhoCan_ListsThoseThatGetThereIndirectly(t *testing.T) {
	r := mustRun(t, deployer, "who-can", "get", "secret", "-n", "shop", "-f", "-", "-o", "json")
	var out struct {
		SchemaVersion, Command string
		Goals                  []string
		Paths                  []audit.Path
	}
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.stdout, `"warnings": []`) {
		t.Errorf("want an empty list of warnings, not null: %s", r.stdout)
	}
	if out.SchemaVersion == "" || out.Command != "who-can" || len(out.Goals) != 1 || out.Goals[0] != "get secrets in namespace shop" {
		t.Errorf("envelope = %+v", out)
	}
	if len(out.Paths) != 2 || len(out.Paths[0].Steps) != 1 || len(out.Paths[1].Steps) != 2 || out.Paths[1].From.Name != "bot" {
		t.Errorf("paths = %+v, want the holder and then the one that gets to it", out.Paths)
	}
	if r := run(t, deployer, "who-can", "get", "secretz", "-f", "-"); !strings.Contains(r.stderr, "secretz") {
		t.Errorf("stderr = %q, want a warning about the unknown type", r.stderr)
	}
}

func TestAudit_BaselineLeavesOnlyWhatIsNewOrWorse(t *testing.T) {
	audited := func(input string, more ...string) result {
		return run(t, input, append([]string{"audit", "--all-subjects", "-f", "-"}, more...)...)
	}
	dir := t.TempDir()
	save := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	full := audited(deployer, "-o", "json")
	if full.code() != 2 {
		t.Fatalf("exit code %d, want findings", full.code())
	}
	baseline := save("all.json", full.stdout)

	if r := audited(deployer, "--baseline", baseline); r.code() != 0 || !strings.Contains(r.stdout, "No findings") || !strings.Contains(r.stderr, "baseline left out: 2") {
		t.Errorf("nothing new: exit code %d, stdout %s, stderr %s", r.code(), r.stdout, r.stderr)
	}
	if r := audited(deployer, "--baseline", save("lower.json", strings.ReplaceAll(full.stdout, `"CRITICAL"`, `"HIGH"`))); r.code() != 2 {
		t.Errorf("more severe than in the baseline: exit code %d, want 2", r.code())
	}
	wider := strings.Replace(deployer, "verbs: [patch]", "verbs: [patch, create]", 1)
	if r := audited(wider, "--baseline", baseline); r.code() != 2 || !strings.Contains(r.stdout, "AG010") || !strings.Contains(r.stdout, "1 finding (") {
		t.Errorf("a wider grant: exit code %d, stdout %s, want AG010 alone", r.code(), r.stdout)
	}
	for name, content := range map[string]string{
		"explain.json": mustRun(t, deployer, "explain", "ci/bot", "-f", "-", "-o", "json").stdout,
		"empty.json":   "{}", "severity.json": strings.ReplaceAll(full.stdout, `"CRITICAL"`, `"WORST"`),
	} {
		if r := audited(deployer, "--baseline", save(name, content)); r.code() != 1 {
			t.Errorf("%s: exit code %d, want 1", name, r.code())
		}
	}
}

func TestAudit_BaselineDoesNotHideAWidenedIAMStatement(t *testing.T) {
	policy := func(trusted, resource string) string {
		dir := t.TempDir()
		document := fmt.Sprintf(`{"RoleDetailList":[{"RoleName":"admin","Arn":"arn:aws:iam::123456789012:role/admin","AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com","AWS":%s},"Action":"sts:AssumeRole"}]},"RolePolicyList":[{"PolicyName":"p","PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:PassRole","Resource":%q}]}}],"AttachedManagedPolicies":[]}]}`, trusted, resource)
		if err := os.WriteFile(filepath.Join(dir, "iam.json"), []byte(document), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	const narrow, app = `["arn:aws:iam::123456789012:role/x","arn:aws:iam::123456789012:role/y"]`, "arn:aws:iam::123456789012:role/app"
	before := run(t, deployer, "audit", "--all-subjects", "-f", "-", "--iam-dir", policy(narrow, app), "-o", "json")
	if !strings.Contains(before.stdout, `"ruleId": "AG007"`) {
		t.Fatalf("want AG007 in the baseline, got %s", before.stdout)
	}
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(baseline, []byte(before.stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, dir string
		code      int
	}{
		{"no change", policy(narrow, app), 0},
		{"another order", policy(`["arn:aws:iam::123456789012:role/y","arn:aws:iam::123456789012:role/x"]`, app), 0},
		{"every resource", policy(narrow, "*"), 2},
		{"everybody trusted", policy(`"*"`, app), 2},
	} {
		if r := run(t, deployer, "audit", "--all-subjects", "-f", "-", "--iam-dir", tt.dir, "--baseline", baseline); r.code() != tt.code {
			t.Errorf("%s: exit code %d, want %d; stdout %s", tt.name, r.code(), tt.code, r.stdout)
		}
	}
}

// The files name neither ARN, and who gets into the first role of a chain gets to the last one.
func TestAudit_BaselineSeesTheRolesThatTerraformRefersTo(t *testing.T) {
	policy := func(passed, trusted string) string {
		dir := t.TempDir()
		files := fmt.Sprintf(`
resource "aws_iam_role" "a" { name = "a" }
resource "aws_iam_role" "b" { name = "b" }
resource "aws_iam_role" "start" {
  name = "start"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = %s }] })
}
resource "aws_iam_role_policy" "start" {
  name   = "start"
  role   = aws_iam_role.start.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.admin.arn }] })
}
resource "aws_iam_role" "admin" {
  name = "admin"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["sts:AssumeRole", "sts:TagSession"], Principal = { AWS = aws_iam_role.start.arn } }] })
}
resource "aws_iam_role_policy" "admin" {
  name   = "admin"
  role   = aws_iam_role.admin.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["iam:PassRole", "iam:CreateRole", "iam:AttachRolePolicy"], Resource = %s }] })
}
`, trusted, passed)
		if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(files), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	const pods, a, b = `{ Service = "pods.eks.amazonaws.com" }`, `["arn:aws:iam::111111111111:role/${aws_iam_role.a.name}", aws_iam_role.a.arn]`, "aws_iam_role.b.arn"
	before := run(t, deployer, "audit", "--all-subjects", "-f", "-", "--iam-dir", policy(a, pods), "-o", "json")
	if !strings.Contains(before.stdout, `"via": [`) || strings.Contains(before.stdout, `u0000`) || !strings.Contains(before.stdout, `"aws_iam_role.a"`) {
		t.Fatalf("want a finding through start with the address of role a, got %s", before.stdout)
	}
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(baseline, []byte(before.stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, dir string
		code      int
	}{
		{"no change", policy(a, pods), 0},
		{"another role", policy(b, pods), 2},
		{"the same name in another account", policy(strings.Replace(a, "111111111111", "222222222222", 1), pods), 2},
		{"everybody gets into the first role", policy(a, `{ Service = "pods.eks.amazonaws.com", AWS = "*" }`), 2},
	} {
		if r := run(t, deployer, "audit", "--all-subjects", "-f", "-", "--iam-dir", tt.dir, "--baseline", baseline); r.code() != tt.code {
			t.Errorf("%s: exit code %d, want %d; stdout %s", tt.name, r.code(), tt.code, r.stdout)
		}
	}
}

func TestAudit_BaselineSeesWhatAStatementLeavesOut(t *testing.T) {
	policy := func(notResource, notPrincipal, denied string) string {
		dir := t.TempDir()
		document := fmt.Sprintf(`{"RoleDetailList":[{"RoleName":"admin","Arn":"arn:aws:iam::123456789012:role/admin","AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotPrincipal":{"AWS":%s},"Action":"sts:AssumeRole"}]},"RolePolicyList":[{"PolicyName":"p","PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:PassRole","NotResource":%s},{"Effect":"Deny","Action":"iam:*","Resource":%s},{"Effect":"Deny","Action":"s3:*","Resource":"*"}]}}],"AttachedManagedPolicies":[]}]}`, notPrincipal, notResource, denied)
		if err := os.WriteFile(filepath.Join(dir, "iam.json"), []byte(document), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	const both, one = `["arn:aws:iam::123456789012:role/x","arn:aws:iam::123456789012:role/y"]`, `["arn:aws:iam::123456789012:role/x"]`
	before := run(t, deployer, "audit", "--all-subjects", "-f", "-", "--iam-dir", policy(both, both, both), "-o", "json")
	if !strings.Contains(before.stdout, `"ruleId": "AG007"`) {
		t.Fatalf("want AG007 in the baseline, got %s", before.stdout)
	}
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(baseline, []byte(before.stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		dir  string
		code int
	}{
		"no change": {policy(both, both, both), 0}, "NotResource": {policy(one, both, both), 2}, "NotPrincipal": {policy(both, one, both), 2}, "Deny": {policy(both, both, one), 2},
	} {
		if r := run(t, deployer, "audit", "--all-subjects", "-f", "-", "--iam-dir", tt.dir, "--baseline", baseline); r.code() != tt.code {
			t.Errorf("%s: exit code %d, want %d; stdout %s", name, r.code(), tt.code, r.stdout)
		}
	}
}

func TestAudit_BaselineSeesMoreSecretsBehindPodAccess(t *testing.T) {
	const input = `
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: r, namespace: ops}
rules:
- {apiGroups: [""], resources: [pods/exec], verbs: [create]}
- {apiGroups: [""], resources: [secrets], resourceNames: [a], verbs: [get]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: r, namespace: ops}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: r}
subjects: [{kind: ServiceAccount, name: bot, namespace: ops}]
`
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(baseline, []byte(run(t, input, "audit", "--all-subjects", "-f", "-", "-o", "json").stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := run(t, input, "audit", "--all-subjects", "-f", "-", "--baseline", baseline); r.code() != 0 {
		t.Errorf("no change: exit code %d, stdout %s", r.code(), r.stdout)
	}
	if r := run(t, strings.Replace(input, "[a]", "[a, b]", 1), "audit", "--all-subjects", "-f", "-", "--baseline", baseline); r.code() != 2 || !strings.Contains(r.stdout, "AG002") {
		t.Errorf("one more Secret: exit code %d, stdout %s", r.code(), r.stdout)
	}
}

// The AG010 stays the same, so it is the finding of the ServiceAccount it now reaches as well that has to be new.
func TestAudit_BaselineSeesOneMorePowerfulServiceAccount(t *testing.T) {
	const second = `---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: second}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: second, namespace: ops}]
`
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(baseline, []byte(run(t, deployer, "audit", "--all-subjects", "-f", "-", "-o", "json").stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := run(t, deployer+second, "audit", "--all-subjects", "-f", "-", "--baseline", baseline); r.code() != 2 || !strings.Contains(r.stdout, "ServiceAccount/ops/second") {
		t.Errorf("exit code %d, stdout %s", r.code(), r.stdout)
	}
}

func TestAudit_NamesTheTerraformRolesThatAStatementLeavesOut(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`
resource "aws_iam_role" "a" { name = "a" }
resource "aws_iam_role" "r" {
  name = "r"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", NotPrincipal = { AWS = aws_iam_role.a.arn } }] })
}
resource "aws_iam_role_policy" "r" {
  name   = "r"
  role   = aws_iam_role.r.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "iam:PassRole", NotResource = aws_iam_role.a.arn }] })
}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	r := run(t, deployer, "audit", "--all-subjects", "-f", "-", "--iam-dir", dir, "-o", "json")
	for _, want := range []string{`"all but aws_iam_role.a"`, `to all but AWS [\"aws_iam_role.a\"]`} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("want %s in %s", want, r.stdout)
		}
	}
}

// The finding names only "iam:*", so the Deny of one escalation has to be part of it although that one is not open yet.
func TestAudit_BaselineSeesThatADenyOfAnEscalationIsGone(t *testing.T) {
	policy := func(statements string) string {
		dir := t.TempDir()
		document := fmt.Sprintf(`{"RoleDetailList":[{"RoleName":"admin","Arn":"arn:aws:iam::123456789012:role/admin","AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]},"RolePolicyList":[{"PolicyName":"p","PolicyDocument":{"Version":"2012-10-17","Statement":[%s]}}],"AttachedManagedPolicies":[]}]}`, statements)
		if err := os.WriteFile(filepath.Join(dir, "iam.json"), []byte(document), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	const allow = `{"Effect":"Allow","Action":"iam:*","Resource":"*"}`
	// AG007 lists the actions one by one: without iam:PassRole and the like, only AG009 is left.
	const passRole = `,{"Effect":"Deny","Action":["iam:PassRole","eks:*"],"Resource":"*"}`
	const deny = `,{"Effect":"Deny","Action":"iam:AttachRolePolicy","Resource":"*"}`
	before := run(t, deployer, "audit", "--all-subjects", "-f", "-", "--iam-dir", policy(allow+passRole+deny), "-o", "json")
	if !strings.Contains(before.stdout, `"ruleId": "AG009"`) {
		t.Fatalf("want AG009 in the baseline, got %s", before.stdout)
	}
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(baseline, []byte(before.stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := run(t, deployer, "audit", "--all-subjects", "-f", "-", "--iam-dir", policy(allow+passRole+deny), "--baseline", baseline); r.code() != 0 {
		t.Errorf("no change: exit code %d, stdout %s", r.code(), r.stdout)
	}
	if r := run(t, deployer, "audit", "--all-subjects", "-f", "-", "--iam-dir", policy(allow+passRole), "--baseline", baseline); r.code() != 2 || !strings.Contains(r.stdout, "AG009") {
		t.Errorf("without the Deny: exit code %d, stdout %s", r.code(), r.stdout)
	}
}

// iamOf has the role "agent" of ci/bot with the given policy, or, if chained, a role that "agent" can assume with it.
func iamOf(t *testing.T, chained bool, statements string) string {
	t.Helper()
	const trust = `{"Statement": [{"Effect": "Allow", "Principal": {"Service": "pods.eks.amazonaws.com"}, "Action": "sts:AssumeRole"}]}`
	const byAgent = `{"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:role/agent"}, "Action": "sts:AssumeRole"}]}`
	policy := `"RolePolicyList": [{"PolicyName": "p", "PolicyDocument": {"Statement": [` + statements + `]}}]`
	role := func(name, trust, more string) string {
		return fmt.Sprintf(`{"RoleName": %q, "Arn": "arn:aws:iam::123456789012:role/%s", "AssumeRolePolicyDocument": %s%s}`, name, name, trust, more)
	}
	roles := role("agent", trust, ", "+policy)
	if chained {
		roles = role("agent", trust, "") + ", " + role("next", byAgent, ", "+policy)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "iam.json"), []byte(`{"RoleDetailList": [`+roles+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAudit_AWiderIAMPolicyIsNotInTheBaseline(t *testing.T) {
	const account = `
apiVersion: v1
kind: ServiceAccount
metadata: {name: bot, namespace: ci, annotations: {eks.amazonaws.com/role-arn: "arn:aws:iam::123456789012:role/agent"}}
`
	const (
		one     = `{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::123456789012:role/harmless"}`
		all     = `{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}`
		allBut  = `{"Effect": "Allow", "Action": "iam:PassRole", "NotResource": [%s]}`
		denied  = all + `, {"Effect": "Deny", "Action": "iam:PassRole", "Resource": [%s]}`
		denyBut = all + `, {"Effect": "Deny", "Action": "iam:PassRole", %s: [%s]}`
		two     = `"arn:aws:iam::123456789012:role/a", "arn:aws:iam::123456789012:role/b"`
		joined  = `"arn:aws:iam::123456789012:role/a, arn:aws:iam::123456789012:role/b"` // one entry that no role has
	)
	for name, tt := range map[string]struct {
		chained       bool
		before, after string
	}{
		"one more statement of a role further on": {true, one, one + ", " + all},
		"exclusions that became one entry":        {false, fmt.Sprintf(allBut, two), fmt.Sprintf(allBut, joined)},
		"denied roles that became one entry":      {false, fmt.Sprintf(denied, two), fmt.Sprintf(denied, joined)},
		"a Deny on all but one that reads alike": {false, fmt.Sprintf(denyBut, `"NotResource"`, `"arn:aws:iam::123456789012:role/a"`),
			fmt.Sprintf(denyBut, `"Resource"`, `"all but arn:aws:iam::123456789012:role/a"`)},
	} {
		before, after := iamOf(t, tt.chained, tt.before), iamOf(t, tt.chained, tt.after)
		baseline := filepath.Join(t.TempDir(), "baseline.json")
		if err := os.WriteFile(baseline, []byte(run(t, account, "audit", "--all-subjects", "-f", "-", "--iam-dir", before, "-o", "json").stdout), 0o600); err != nil {
			t.Fatal(err)
		}
		for dir, want := range map[string]int{before: 0, after: 2} {
			if r := run(t, account, "audit", "--all-subjects", "-f", "-", "--iam-dir", dir, "--baseline", baseline); r.code() != want {
				t.Errorf("%s: exit code %d, want %d", name, r.code(), want)
			}
		}
	}
}
