// Package action_test runs the composite action the way a runner does: the
// env: and run: of ../action.yml are taken from the file itself, so the inputs,
// their defaults and the script are tested together. Only the process edges
// are stubs: the audited tool, the gh CLI and the release it downloads.
package action_test

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

const testToken = "test-token-value"

// actionRoot is where action.yml is: the root of the repository.
const actionRoot = ".."

type actionFile struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Branding    struct {
		Icon  string `json:"icon"`
		Color string `json:"color"`
	} `json:"branding"`
	Inputs map[string]struct {
		Default string `json:"default"`
	} `json:"inputs"`
	Outputs map[string]struct {
		Value string `json:"value"`
	} `json:"outputs"`
	Runs struct {
		Steps []actionStep `json:"steps"`
	} `json:"runs"`
}

type actionStep struct {
	ID    string            `json:"id"`
	Shell string            `json:"shell"`
	Env   map[string]string `json:"env"`
	Run   string            `json:"run"`
}

func loadAction(t *testing.T) actionFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(actionRoot, "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var action actionFile
	if err := yaml.Unmarshal(data, &action); err != nil {
		t.Fatal(err)
	}
	return action
}

// stubTool logs its arguments (one per line, then "--end--") and its
// environment, and prints text that looks like workflow commands.
const stubTool = `#!/usr/bin/env bash
{ printf '%s\n' "$@"; echo --end--; } >>"$STUB_DIR/tool-calls"
env >>"$STUB_DIR/tool-env"
[[ "$1" != version ]] || { printf 'kubectl-agentguard %s\n  commit: none\n' "$STUB_VERSION"; exit 0; }
echo "::error::tool stderr of the ${!#} run" >&2
if [[ "${!#}" == sarif ]]; then
  echo '{"stub": "sarif"}'
  exit "${STUB_EXIT_SARIF:-0}"
fi
printf '%s' "::warning::tool stdout of the ${!#} run"
exit "${STUB_EXIT_TABLE:-${STUB_EXIT_SARIF:-0}}"
`

// stubGH logs its arguments and the host and token it was given, then copies
// the assets of the fake release that match a --pattern into --dir.
const stubGH = `#!/usr/bin/env bash
{ printf '%s\n' "$@"; echo --end--; } >>"$STUB_DIR/gh-calls"
echo "$GH_HOST $GH_TOKEN $GH_ENTERPRISE_TOKEN" >>"$STUB_DIR/gh-env"
[[ -z "${STUB_GH_FAIL:-}" ]] || { echo "HTTP 404: Not Found" >&2; exit 1; }
patterns=()
while (($# > 0)); do
  case "$1" in
    --dir) dir="$2" ;;
    --pattern) patterns+=("$2") ;;
  esac
  shift
done
for pattern in "${patterns[@]}"; do
  [[ ! -f "$STUB_DIR/release/$pattern" ]] || cp "$STUB_DIR/release/$pattern" "$dir/"
done
`

// sandbox is one job on a runner: a workspace, a temp directory and stubs.
type sandbox struct {
	workspace  string
	runnerTemp string
	stubDir    string            // gh, the fake release, and what the stubs logged
	tool       string            // the stub tool, for the binary input
	context    map[string]string // values of the github context
	env        map[string]string // extra environment of the job
}

type result struct {
	code    int
	stdout  string
	stderr  string
	outputs string // what the step wrote to $GITHUB_OUTPUT
}

func newSandbox(t *testing.T) *sandbox {
	t.Helper()
	root := t.TempDir()
	s := &sandbox{
		workspace:  filepath.Join(root, "workspace"),
		runnerTemp: filepath.Join(root, "runner-temp"),
		stubDir:    filepath.Join(root, "stubs"),
		context: map[string]string{
			"github.token":      testToken,
			"github.action_ref": "v1.2.3",
			"github.server_url": "https://github.com",
			"github.action_repository || github.repository": "owner/repo",
		},
		env: map[string]string{"RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "STUB_VERSION": "1.2.3"},
	}
	for _, dir := range []string{s.workspace, s.runnerTemp, filepath.Join(s.stubDir, "release")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	s.tool = filepath.Join(root, "tool", "kubectl-agentguard")
	writeFile(t, s.tool, stubTool, 0o755)
	writeFile(t, filepath.Join(s.stubDir, "gh"), stubGH, 0o755)
	return s
}

// audit runs the action on the stub tool, with the given inputs set.
func (s *sandbox) audit(t *testing.T, inputs map[string]string) result {
	t.Helper()
	merged := map[string]string{"paths": "rbac.yaml", "binary": s.tool}
	maps.Copy(merged, inputs)
	return s.run(t, merged)
}

// run executes the single step of action.yml as the runner would.
func (s *sandbox) run(t *testing.T, inputs map[string]string) result {
	t.Helper()
	action := loadAction(t)
	if len(action.Runs.Steps) != 1 {
		t.Fatalf("action.yml has %d steps, the harness runs exactly one", len(action.Runs.Steps))
	}
	step := action.Runs.Steps[0]
	actionDir, err := filepath.Abs(actionRoot)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "output")
	writeFile(t, output, "", 0o644)

	cmd := exec.Command(step.Shell, "--noprofile", "--norc", "-eo", "pipefail", "-c", step.Run)
	cmd.Dir = s.workspace
	cmd.Env = []string{
		"PATH=" + s.stubDir + ":" + os.Getenv("PATH"),
		"STUB_DIR=" + s.stubDir,
		"RUNNER_TEMP=" + s.runnerTemp,
		"GITHUB_ACTION_PATH=" + actionDir,
		"GITHUB_WORKSPACE=" + s.workspace,
		"GITHUB_OUTPUT=" + output,
	}
	for name, value := range s.env {
		cmd.Env = append(cmd.Env, name+"="+value)
	}
	for name, value := range step.Env {
		cmd.Env = append(cmd.Env, name+"="+s.evaluate(t, action, inputs, value))
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	var exitErr *exec.ExitError
	if err := cmd.Run(); err != nil && !errors.As(err, &exitErr) {
		t.Fatal(err)
	}
	return result{
		code:    cmd.ProcessState.ExitCode(),
		stdout:  stdout.String(),
		stderr:  stderr.String(),
		outputs: readFile(t, output),
	}
}

var expression = regexp.MustCompile(`^\$\{\{ (.+) \}\}$`)

// evaluate resolves a value of action.yml that is a literal or one expression.
func (s *sandbox) evaluate(t *testing.T, action actionFile, inputs map[string]string, value string) string {
	t.Helper()
	match := expression.FindStringSubmatch(value)
	if match == nil {
		return value
	}
	if name, isInput := strings.CutPrefix(match[1], "inputs."); isInput {
		if set, ok := inputs[name]; ok {
			return set
		}
		input, ok := action.Inputs[name]
		if !ok {
			t.Fatalf("action.yml reads the undeclared input %q", name)
		}
		return s.evaluate(t, action, nil, input.Default)
	}
	resolved, ok := s.context[match[1]]
	if !ok {
		t.Fatalf("action.yml uses the expression %q, which the harness does not know", match[1])
	}
	return resolved
}

// toolCalls returns the arguments of every call of the stub tool.
func (s *sandbox) toolCalls(t *testing.T) [][]string {
	t.Helper()
	return calls(t, filepath.Join(s.stubDir, "tool-calls"))
}

// ghCalls returns the arguments of every call of the stub gh.
func (s *sandbox) ghCalls(t *testing.T) [][]string {
	t.Helper()
	return calls(t, filepath.Join(s.stubDir, "gh-calls"))
}

func calls(t *testing.T, log string) [][]string {
	t.Helper()
	var all [][]string
	for record := range strings.SplitSeq(readFile(t, log), "--end--\n") {
		if record != "" {
			all = append(all, strings.Split(strings.TrimSuffix(record, "\n"), "\n"))
		}
	}
	return all
}

// commands returns the part of the log in which the runner obeys workflow
// commands: everything outside ::stop-commands::<token> ... ::<token>::.
// Both streams of a step end up in the same log.
func (r result) commands() string {
	var live []string
	stopped := ""
	for line := range strings.Lines(r.stdout) {
		line = strings.TrimSuffix(line, "\n")
		switch {
		case stopped != "":
			if line == "::"+stopped+"::" {
				stopped = ""
			}
		case strings.HasPrefix(line, "::stop-commands::"):
			stopped = strings.TrimPrefix(line, "::stop-commands::")
		default:
			live = append(live, line)
		}
	}
	return strings.Join(live, "\n") + r.stderr
}

// stopToken returns the token of the first ::stop-commands:: line.
func (r result) stopToken() string {
	_, rest, _ := strings.Cut(r.stdout, "::stop-commands::")
	token, _, _ := strings.Cut(rest, "\n")
	return token
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// readFile returns "" for a file that does not exist.
func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(data)
}
