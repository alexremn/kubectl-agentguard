package action_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The workflow fixes the paths to read, but a pull request decides what is at
// them: a committed link must not turn the audit to files of the runner.
func TestAction_RefusesToReadThroughALinkOutOfTheWorkspace(t *testing.T) {
	tests := []struct{ name, input, value, given string }{
		{"a linked directory", "paths", "ok.yaml\nlinked", "linked"},
		{"a linked directory with a slash", "paths", "linked/", "linked/"},
		{"a directory below a linked one", "paths", "linked/sub", "linked/sub"},
		{"a file below a linked directory", "paths", "linked/sub/rbac.yaml", "linked/sub/rbac.yaml"},
		{"a linked file", "paths", "file.yaml", "file.yaml"},
		{"a relative link to a linked file", "paths", "again.yaml", "again.yaml"},
		{"a linked IAM directory", "iam-dir", "linked", "linked"},
		{"a linked file of rules", "rules", "file.yaml", "file.yaml"},
		{"a linked file of exceptions", "exceptions", "file.yaml", "file.yaml"},
		{"an IAM directory below a linked one", "iam-dir", "linked/sub", "linked/sub"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, outside := newSandbox(t), t.TempDir()
			writeFile(t, filepath.Join(outside, "sub", "rbac.yaml"), "kind: Role", 0o644)
			writeFile(t, filepath.Join(s.workspace, "ok.yaml"), "kind: Role", 0o644)
			symlink(t, outside, filepath.Join(s.workspace, "linked"))
			symlink(t, filepath.Join(outside, "sub", "rbac.yaml"), filepath.Join(s.workspace, "file.yaml"))
			symlink(t, "file.yaml", filepath.Join(s.workspace, "again.yaml"))
			r := s.audit(t, map[string]string{tt.input: tt.value})
			assertRefused(t, s, r, "input "+tt.input+" '"+tt.given+"' leaves the workspace")
		})
	}
}

func TestAction_RefusesAnAbsoluteReadPathThroughTheWorkspace(t *testing.T) {
	s, outside := newSandbox(t), t.TempDir()
	symlink(t, outside, filepath.Join(s.workspace, "linked"))
	for _, path := range []string{
		filepath.Join(s.workspace, "linked"),
		"/" + filepath.Join(s.workspace, "linked"),
	} {
		for _, input := range []string{"paths", "iam-dir", "rules", "exceptions"} {
			assertRefused(t, s, s.audit(t, map[string]string{input: path}), "input "+input+" '"+path+"' leaves the workspace")
		}
	}
}

// The tool cleans a path as text before it opens it, the shell does not: where "missing" does not exist, the shell
// finds nothing at missing/../linked/sub and the tool reads linked/sub.
func TestAction_RefusesDotDotInAReadPath(t *testing.T) {
	s, outside := newSandbox(t), t.TempDir()
	writeFile(t, filepath.Join(outside, "sub", "rbac.yaml"), "kind: Role", 0o644)
	writeFile(t, filepath.Join(s.workspace, "b", "rbac.yaml"), "kind: Role", 0o644)
	writeFile(t, filepath.Join(s.workspace, "a", "rbac.yaml"), "kind: Role", 0o644)
	symlink(t, outside, filepath.Join(s.workspace, "linked"))
	for _, path := range []string{
		"missing/../linked/sub", "a/../b", "../x", "..", "a/..", s.workspace + "/missing/../linked", s.runnerTemp + "/../workspace/linked",
	} {
		for _, input := range []string{"paths", "iam-dir", "rules", "exceptions"} {
			assertRefused(t, s, s.audit(t, map[string]string{input: path}), "input "+input+" '"+path+"' must be written without '..'")
		}
	}
}

func TestAction_PassesOrdinaryReadPathsOnAsGiven(t *testing.T) {
	s := newSandbox(t)
	rendered := filepath.Join(s.runnerTemp, "rendered")
	for _, file := range []string{
		filepath.Join(s.workspace, "deploy", "rbac.yaml"),
		filepath.Join(s.workspace, "infra", "iam.tf"),
		filepath.Join(rendered, "all.yaml"),
	} {
		writeFile(t, file, "kind: Role", 0o644)
	}
	symlink(t, "deploy/rbac.yaml", filepath.Join(s.workspace, "inside.yaml"))
	symlink(t, "all.yaml", filepath.Join(rendered, "link.yaml"))
	// Dangling, so there is nothing to read; the tool reports it like any missing path.
	if err := os.Symlink("/does/not/exist", filepath.Join(s.workspace, "dangling")); err != nil {
		t.Fatal(err)
	}
	paths := []string{
		".", "deploy", "deploy/", "deploy/rbac.yaml", "inside.yaml", "missing.yaml", "dangling", "..hidden", "v1..v2",
		s.workspace, rendered, filepath.Join(rendered, "all.yaml"), filepath.Join(rendered, "link.yaml"),
	}
	for _, iamDir := range []string{"infra", rendered} {
		r := s.audit(t, map[string]string{"paths": strings.Join(paths, "\n"), "iam-dir": iamDir})
		if r.code != 0 {
			t.Fatalf("exit code = %d, want 0\n%s%s", r.code, r.stdout, r.stderr)
		}
		want := "audit -f " + strings.Join(paths, " -f ") + " --iam-dir " + iamDir + " --all-subjects"
		calls := s.toolCalls(t)
		if got := strings.Join(calls[len(calls)-1], " "); !strings.HasPrefix(got, want) {
			t.Errorf("tool arguments:\n got %s\nwant %s...", got, want)
		}
	}
}
