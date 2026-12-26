package cmd

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Rewrite examples/expected with: make test PKG='./pkg/cmd/ -update'.
var update = flag.Bool("update", false, "rewrite the files in examples/expected")

const (
	vulnerable = "examples/vulnerable-agent.yaml"
	fixed      = "examples/fixed-agent.yaml"
)

// inRepoRoot makes the paths in the output the ones a reader of the README gets.
func inRepoRoot(t *testing.T) {
	t.Helper()
	t.Chdir(filepath.Join("..", ".."))
}

func TestExamples_ExpectedFilesAreWhatTheCommandsPrint(t *testing.T) {
	inRepoRoot(t)
	auditAll := []string{"audit", "-f", vulnerable, "--all-subjects", "--iam-dir", "examples/iam", "-o"}
	for _, tt := range []struct {
		file string
		args []string
		code int
	}{
		{"audit.txt", append(slices.Clone(auditAll), "table"), 2},
		{"audit.json", append(slices.Clone(auditAll), "json"), 2},
		{"audit.yaml", append(slices.Clone(auditAll), "yaml"), 2},
		{"audit.sarif", append(slices.Clone(auditAll), "sarif"), 2},
		{"explain.txt", []string{"explain", "agents/ai-agent", "-f", vulnerable}, 0},
		{"paths.txt", []string{"paths", "agents/ai-agent", "-f", vulnerable, "--iam-dir", "examples/iam"}, 0},
		{"paths-eks.txt", []string{"paths", "--to", "cluster-admin", "-f", "examples/eks/aws-auth.yaml", "-f", vulnerable, "--iam-dir", "examples/eks"}, 0},
		{"paths-with.txt", []string{"paths", "--to", "cluster-admin", "-f", vulnerable, "--with", "examples/change.yaml"}, 2},
		{"paths-data-loss.txt", []string{"paths", "--to", "data-loss", "-f", "examples/data-loss.yaml"}, 0},
		{"who-can.txt", []string{"who-can", "delete", "pvc", "-n", "agents", "-f", vulnerable}, 0},
		{"suggest.yaml", []string{"suggest", "agents/ai-agent", "-f", vulnerable}, 0},
	} {
		t.Run(tt.file, func(t *testing.T) {
			r := run(t, "", tt.args...)
			warnings := strings.TrimSuffix(r.stderr, nodeNote+"\n")
			if tt.file == "paths-data-loss.txt" { // it always says which backups it does not know
				warnings = strings.TrimSuffix(warnings, "are not known and do not count\n")
				warnings = strings.TrimPrefix(warnings, "warning: data-loss looks at the snapshots of the cluster only: backups elsewhere, such as those of Velero, ")
			}
			if r.code() != tt.code || warnings != "" {
				t.Errorf("exit code = %d (%v), want %d; stderr = %q, want no warning", r.code(), r.err, tt.code, r.stderr)
			}
			path := filepath.Join("examples", "expected", tt.file)
			if *update {
				if err := os.WriteFile(path, []byte(r.stdout), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if r.stdout != string(want) {
				t.Errorf("%s is out of date; run make test PKG='./pkg/cmd/ -update' and read the diff. Now:\n%s", path, r.stdout)
			}
		})
	}
}

// Every rule fires on an object that carries the ID of the rule in its name.
func TestExamples_VulnerableOneDemonstratesEveryRuleByName(t *testing.T) {
	inRepoRoot(t)
	r := run(t, "", "audit", "-f", vulnerable, "--all-subjects", "--iam-dir", "examples/iam", "-o", "json")
	findings := decode[auditOutput](t, r.stdout).Findings
	for _, rule := range audit.Rules() {
		demonstrated := slices.ContainsFunc(findings, func(f audit.Finding) bool {
			evidence, err := json.Marshal(f.Evidence)
			if err != nil {
				t.Fatal(err)
			}
			return f.RuleID == rule.ID && strings.Contains(string(evidence), strings.ToLower(rule.ID)+"-")
		})
		if !demonstrated {
			t.Errorf("%s does not fire on an object named after it", rule.ID)
		}
	}
	if strings.Contains(r.stdout, "pinned") {
		t.Error("the pinned IAM role is reported")
	}
}

func TestExamples_FixedOneIsClean(t *testing.T) {
	inRepoRoot(t)
	r := mustRun(t, "", "audit", "-f", fixed, "--all-subjects", "-o", "json")
	if out := decode[auditOutput](t, r.stdout); len(out.Findings) != 0 || len(out.Warnings) != 0 || len(out.Subjects) != 1 {
		t.Errorf("got %d findings and %d warnings for %d subjects, want none for one", len(out.Findings), len(out.Warnings), len(out.Subjects))
	}
	sarif := decode[struct{ Runs []struct{ Results []any } }](t, mustRun(t, "", "audit", "-f", fixed, "--all-subjects", "--strict", "-o", "sarif").stdout)
	if len(sarif.Runs) != 1 || sarif.Runs[0].Results == nil || len(sarif.Runs[0].Results) != 0 {
		t.Errorf("want one SARIF run with an empty list of results, got %+v", sarif)
	}
}

func TestExamples_FixedOneHasTheRulesThatSuggestProposes(t *testing.T) {
	inRepoRoot(t)
	load := func(path, stdin string) []rbacv1.Role {
		snap, err := kube.LoadFiles([]string{path}, strings.NewReader(stdin), "")
		if err != nil {
			t.Fatal(err)
		}
		return snap.Roles
	}
	proposed := load("-", mustRun(t, "", "suggest", "agents/ai-agent", "-f", vulnerable).stdout)
	if got := load(fixed, ""); len(got) != 1 || len(proposed) != 1 || !reflect.DeepEqual(got[0].Rules, proposed[0].Rules) {
		t.Errorf("the fixed example has %+v\nsuggest proposes %+v", got, proposed)
	}
}
