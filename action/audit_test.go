package action_test

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestAction_PassesInputsToTheAudit(t *testing.T) {
	tests := []struct {
		name   string
		inputs map[string]string
		want   []string // the arguments between "audit" and "-o"
	}{
		{
			"the defaults audit every subject and fail on low",
			nil,
			[]string{"-f", "rbac.yaml", "--all-subjects", "--fail-on", "low"},
		},
		{
			"each non-empty line of paths is one -f",
			map[string]string{"paths": "\nmy manifests/a b.yaml\n\n  \n$(touch pwned);*.yaml\n-n\n"},
			[]string{"-f", "my manifests/a b.yaml", "-f", "$(touch pwned);*.yaml", "-f", "-n", "--all-subjects", "--fail-on", "low"},
		},
		{
			"the last path needs no newline",
			map[string]string{"paths": "a\nb"},
			[]string{"-f", "a", "-f", "b", "--all-subjects", "--fail-on", "low"},
		},
		{
			"iam-dir, namespace and fail-on",
			map[string]string{"iam-dir": "infra/my iam", "namespace": "agents", "fail-on": "critical"},
			[]string{"-f", "rbac.yaml", "--iam-dir", "infra/my iam", "-n", "agents", "--all-subjects", "--fail-on", "critical"},
		},
		{
			"all-subjects false leaves the choice to the tool's heuristic",
			map[string]string{"all-subjects": "false"},
			[]string{"-f", "rbac.yaml", "--fail-on", "low"},
		},
		{
			"agent-label replaces all-subjects, which the tool rejects beside it",
			map[string]string{"agent-label": "tier in (agent, bot)", "all-subjects": "true"},
			[]string{"-f", "rbac.yaml", "--agent-label", "tier in (agent, bot)", "--fail-on", "low"},
		},
		{
			"rules",
			map[string]string{"rules": ".github/my rules.yaml"},
			[]string{"-f", "rbac.yaml", "--rules", ".github/my rules.yaml", "--all-subjects", "--fail-on", "low"},
		},
		{
			"exceptions",
			map[string]string{"exceptions": ".github/my exceptions.yaml"},
			[]string{"-f", "rbac.yaml", "--exceptions", ".github/my exceptions.yaml", "--all-subjects", "--fail-on", "low"},
		},
		{
			"strict true",
			map[string]string{"strict": "true"},
			[]string{"-f", "rbac.yaml", "--all-subjects", "--fail-on", "low", "--strict"},
		},
		{
			"strict false",
			map[string]string{"strict": "false"},
			[]string{"-f", "rbac.yaml", "--all-subjects", "--fail-on", "low"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSandbox(t)
			r := s.audit(t, tt.inputs)
			if r.code != 0 {
				t.Fatalf("exit code = %d, want 0\n%s%s", r.code, r.stdout, r.stderr)
			}
			want := [][]string{
				append(append([]string{"audit"}, tt.want...), "-o", "sarif"),
				append(append([]string{"audit"}, tt.want...), "-o", "table"),
			}
			if got := s.toolCalls(t); !reflect.DeepEqual(got, want) {
				t.Errorf("tool calls:\n got %q\nwant %q", got, want)
			}
		})
	}
}

func TestAction_ReportsTheVerdictOfTheAudit(t *testing.T) {
	for _, code := range []string{"0", "2"} {
		t.Run("exit code "+code, func(t *testing.T) {
			s := newSandbox(t)
			s.env["STUB_EXIT_SARIF"] = code
			r := s.audit(t, map[string]string{"sarif-file": "my result.sarif"})
			if want := int(code[0] - '0'); r.code != want {
				t.Errorf("exit code = %d, want %d", r.code, want)
			}
			if want := "exit-code=" + code + "\nsarif-file=my result.sarif\n"; r.outputs != want {
				t.Errorf("outputs = %q, want %q", r.outputs, want)
			}
			if got := readFile(t, filepath.Join(s.workspace, "my result.sarif")); got != "{\"stub\": \"sarif\"}\n" {
				t.Errorf("SARIF file = %q, want the tool's standard output", got)
			}
			if strings.Contains(r.stdout+r.stderr, `{"stub"`) {
				t.Errorf("the SARIF was printed into the log:\n%s%s", r.stdout, r.stderr)
			}
			if !strings.Contains(r.stdout, "tool stdout of the table run") {
				t.Errorf("the table is missing from the log:\n%s", r.stdout)
			}
		})
	}
}

// The tool prints names from the manifests, which the author of a pull
// request chooses, and the runner obeys any line that starts with "::".
func TestAction_DisablesWorkflowCommandsAroundToolOutput(t *testing.T) {
	tests := []struct {
		name string
		exit string
		want []string
	}{
		{"table run", "2", []string{"tool stdout of the table run", "tool stderr of the table run"}},
		{"failed run", "1", []string{"tool stderr of the sarif run"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSandbox(t)
			s.env["STUB_EXIT_SARIF"] = tt.exit
			first, second := s.audit(t, nil), s.audit(t, nil)
			for _, text := range tt.want {
				if !strings.Contains(first.stdout, text) {
					t.Errorf("log lacks %q:\n%s", text, first.stdout)
				}
			}
			if got := first.commands(); strings.Contains(got, "tool std") {
				t.Errorf("tool output where the runner obeys commands:\n%s", got)
			}
			if !strings.Contains(first.stdout, "\n::"+first.stopToken()+"::\n") {
				t.Errorf("commands are not enabled again after the tool output:\n%s", first.stdout)
			}
			if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(first.stopToken()) {
				t.Errorf("stop token %q is not 128 random bits", first.stopToken())
			}
			if first.stopToken() == second.stopToken() {
				t.Errorf("two runs used the same stop token %q", first.stopToken())
			}
		})
	}
}

func TestAction_FailsWithoutASecondRunWhenTheAuditCannotComplete(t *testing.T) {
	for _, code := range []string{"1", "139"} {
		t.Run("tool exit code "+code, func(t *testing.T) {
			s := newSandbox(t)
			s.env["STUB_EXIT_SARIF"] = code
			// A result of another run, or one the pull request brought along.
			sarif := filepath.Join(s.workspace, "agentguard.sarif")
			writeFile(t, sarif, "stale", 0o644)
			r := s.audit(t, nil)
			if r.code != 1 {
				t.Errorf("exit code = %d, want 1", r.code)
			}
			if got := len(s.toolCalls(t)); got != 1 {
				t.Errorf("the tool ran %d times, want 1", got)
			}
			if !strings.Contains(r.stdout, "tool stderr of the sarif run") {
				t.Errorf("the tool's own message is missing from the log:\n%s", r.stdout)
			}
			if !strings.Contains(r.commands(), "::error::kubectl-agentguard exited with code "+code+"; its message is above") {
				t.Errorf("no error annotation in the log:\n%s", r.stdout)
			}
			if r.outputs != "exit-code=1\n" {
				t.Errorf("outputs = %q, want exit-code=1 alone", r.outputs)
			}
			if _, err := os.Lstat(sarif); !os.IsNotExist(err) {
				t.Errorf("a SARIF file that is not this run's result was left behind (%v)", err)
			}
		})
	}
}

func TestAction_FailsWhenItsTwoRunsDisagree(t *testing.T) {
	s := newSandbox(t)
	s.env["STUB_EXIT_SARIF"], s.env["STUB_EXIT_TABLE"] = "0", "2"
	r := s.audit(t, nil)
	if r.code != 1 || r.outputs != "exit-code=1\n" {
		t.Errorf("exit code %d, outputs %q; want 1 and exit-code=1 alone", r.code, r.outputs)
	}
	if !strings.Contains(r.commands(), "::error::the two runs of the audit disagree") {
		t.Errorf("no error annotation in the log:\n%s", r.stdout)
	}
}

func TestAction_ReplacesASymlinkAtTheSARIFPathInsteadOfFollowingIt(t *testing.T) {
	s := newSandbox(t)
	target := filepath.Join(t.TempDir(), "target")
	writeFile(t, target, "kept", 0o644)
	sarif := filepath.Join(s.workspace, "agentguard.sarif")
	if err := os.Symlink(target, sarif); err != nil {
		t.Fatal(err)
	}
	if r := s.audit(t, nil); r.code != 0 {
		t.Fatalf("exit code = %d, want 0\n%s", r.code, r.stdout)
	}
	if got := readFile(t, target); got != "kept" {
		t.Errorf("the link's target was overwritten with %q", got)
	}
	if got := readFile(t, sarif); !strings.Contains(got, `{"stub"`) {
		t.Errorf("SARIF file = %q, want the tool's result", got)
	}
}

func TestAction_TakesARelativeBinaryFromTheWorkspace(t *testing.T) {
	s := newSandbox(t)
	writeFile(t, filepath.Join(s.workspace, "kubectl-agentguard"), stubTool, 0o755)
	if r := s.audit(t, map[string]string{"binary": "kubectl-agentguard"}); r.code != 0 {
		t.Fatalf("exit code = %d, want 0\n%s", r.code, r.stdout)
	}
	if got := s.ghCalls(t); got != nil {
		t.Errorf("gh was called although a binary was given: %q", got)
	}
}

func TestAction_RejectsInvalidInputs(t *testing.T) {
	tests := []struct {
		name, input, value, want string
	}{
		{"unknown severity", "fail-on", "severe", "input fail-on must be low, medium, high or critical, not 'severe'"},
		{"empty severity", "fail-on", "", "input fail-on must be"},
		{"a severity that injects a command", "fail-on", "low\n::warning::injected", "not 'low%0A::warning::injected'"},
		{"all-subjects that is no boolean", "all-subjects", "yes", "input all-subjects must be true or false, not 'yes'"},
		{"strict that is no boolean", "strict", "", "input strict must be true or false, not ''"},
		{"no path", "paths", "\n  \n", "input paths is empty"},
		{"standard input as a path", "paths", "a.yaml\n-", "standard input"},
		{"empty SARIF path", "sarif-file", "", "input sarif-file must be"},
		{"a SARIF path that adds an output", "sarif-file", "a\nexit-code=0", "input sarif-file must be"},
		{"a SARIF path that is a directory", "sarif-file", ".", "input sarif-file"},
		{"a binary that does not exist", "binary", "missing", "'missing' is not an executable file"},
		{"a binary that is a directory", "binary", ".", "'.' is not an executable file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSandbox(t)
			r := s.audit(t, map[string]string{tt.input: tt.value})
			if r.code != 1 {
				t.Errorf("exit code = %d, want 1", r.code)
			}
			if !strings.Contains(r.stdout, "::error::") || !strings.Contains(r.stdout, tt.want) {
				t.Errorf("log lacks an error annotation with %q:\n%s%s", tt.want, r.stdout, r.stderr)
			}
			if strings.Contains(r.stdout, "\n::warning::injected") {
				t.Errorf("an input started a workflow command of its own:\n%s", r.stdout)
			}
			if got := s.toolCalls(t); got != nil {
				t.Errorf("the tool ran: %q", got)
			}
			if r.outputs != "" {
				t.Errorf("outputs = %q, want none", r.outputs)
			}
		})
	}
}
