package cmd

import (
	"encoding/json"
	"errors"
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
	for _, format := range []string{"table", "sarif"} {
		if r := run(t, manifest, "audit", "-f", "-", "-o", format); r.stderr != "warning: "+unresolved+"\n" || strings.Contains(r.stdout, "gone") {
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
	for _, args := range [][]string{{"audit"}, {"audit", "-o", "sarif"}, {"explain", "agents/ai-agent"}, {"suggest", "agents/ai-agent"}} {
		r := run(t, "", append(args, "-f", dir)...)
		lines := strings.Split(strings.TrimSuffix(r.stderr, "\n"), "\n")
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
		{[]string{"audit", "-f", ""}, "no such file"},
		{[]string{"audit", "-f", "-", "--subject", "agents/nobody"}, "subject not found: ServiceAccount/agents/nobody"},
		{[]string{"explain", "-f", "-", "agents/nobody"}, "subject not found: ServiceAccount/agents/nobody"},
		{[]string{"suggest", "-f", "-", "agents/nobody"}, "subject not found: ServiceAccount/agents/nobody"},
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
