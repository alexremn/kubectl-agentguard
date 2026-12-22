package cmd

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// patchDeployments fires for ci/bot of deployer.
const patchDeployments = "rules:\n- {id: ACME-1, severity: SEVERITY, title: Änderung am Deployment, rationale: why, remediation: how, anyOf: [{verbs: [patch], resource: deployments}]}\n"

// reader lets ci/bot get deployments, which no built-in rule reports.
const reader = `
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: read, namespace: ops}
rules: [{apiGroups: [apps], resources: [deployments], verbs: [get]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: read, namespace: ops}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: read}
subjects: [{kind: ServiceAccount, name: bot, namespace: ci}]
`

func rulesFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func ownRules(t *testing.T, severity string) string {
	t.Helper()
	return rulesFile(t, strings.Replace(patchDeployments, "SEVERITY", severity, 1))
}

func TestAudit_ReportsYourOwnRulesInEveryFormat(t *testing.T) {
	args := []string{"audit", "--subject", "ci/bot", "-f", "-", "--rules", ownRules(t, "high"), "-o"}
	if r := run(t, deployer, append(args, "table")...); r.code() != 2 || !strings.Contains(r.stdout, "HIGH      ACME-1  ServiceAccount/ci/bot  ops    Änderung am Deployment: patch on deployments") {
		t.Errorf("exit code %d (%v), stdout %s", r.code(), r.err, r.stdout)
	}
	if r := run(t, deployer, append(args, "json")...); !strings.Contains(r.stdout, `"ruleId": "ACME-1"`) {
		t.Errorf("stdout %s", r.stdout)
	}
	type rule struct {
		ID, Name         string
		ShortDescription struct{ Text string }
		FullDescription  struct{ Text string }
	}
	sarif := decode[struct {
		Runs []struct {
			Tool    struct{ Driver struct{ Rules []rule } }
			Results []struct {
				RuleID    string
				RuleIndex int
			}
		}
	}](t, run(t, deployer, append(args, "sarif")...).stdout).Runs[0]
	found := false
	for _, result := range sarif.Results {
		if result.RuleIndex < 0 || result.RuleIndex >= len(sarif.Tool.Driver.Rules) || sarif.Tool.Driver.Rules[result.RuleIndex].ID != result.RuleID {
			t.Fatalf("result %+v does not point to its rule", result)
		}
		if result.RuleID == "ACME-1" {
			found = true
			if r := sarif.Tool.Driver.Rules[result.RuleIndex]; r.Name != "ÄnderungAmDeployment" || r.ShortDescription.Text != "Änderung am Deployment" {
				t.Errorf("rule = %+v", r)
			}
		}
	}
	if !found {
		t.Error("SARIF does not have the finding")
	}
	if !slices.ContainsFunc(sarif.Tool.Driver.Rules, func(r rule) bool {
		return r.ID == "AG010" && strings.Contains(r.FullDescription.Text, "or your own rules")
	}) {
		t.Error("the description of AG010 leaves out the own rules")
	}
}

func TestAudit_BaselineAndExceptionsWorkForYourOwnRules(t *testing.T) {
	rules := ownRules(t, "medium")
	args := []string{"audit", "--subject", "ci/bot", "-f", "-", "--rules", rules}
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(baseline, []byte(run(t, deployer, append(args, "-o", "json")...).stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := run(t, deployer, append(args, "--baseline", baseline)...); r.code() != 0 {
		t.Errorf("baseline: exit code %d, stdout %s", r.code(), r.stdout)
	}
	wider := strings.Replace(deployer, "verbs: [patch]", "verbs: ['*']", 1)
	if r := run(t, wider, append(args, "--baseline", baseline)...); r.code() != 2 || !strings.Contains(r.stdout, "ACME-1") {
		t.Errorf("a wider grant: exit code %d, stdout %s", r.code(), r.stdout)
	}

	exception := "exceptions: [{rule: ACME-1, subject: ci/bot, reason: r"
	r := run(t, deployer, append(args, "--exceptions", accept(t, exception+"}]"))...)
	code := grantsCode.FindString(r.stderr)
	r = run(t, deployer, append(args, "--exceptions", accept(t, exception+", grants: "+code+"}]"))...)
	if code == "" || !strings.Contains(r.stderr, "accepted: ACME-1") || strings.Contains(r.stdout, "ACME-1") {
		t.Errorf("exception: stderr %q, stdout %s", r.stderr, r.stdout)
	}
	if r = auditWith(t, deployer, exception+"}]"); r.code() != 1 || !strings.Contains(r.err.Error(), "--rules") {
		t.Errorf("an exception for a rule that was not given: exit code %d, error %v", r.code(), r.err)
	}
}

func TestRules_ABadFileIsAnErrorForEveryCommand(t *testing.T) {
	for _, command := range [][]string{{"audit"}, {"explain", "ci/bot"}, {"suggest", "ci/bot"}} {
		for _, path := range []string{"", rulesFile(t, "rules: [{id: AG001}]")} {
			r := run(t, deployer, append(command, "-f", "-", "--rules", path)...)
			if r.code() != 1 || !strings.Contains(r.err.Error(), "--rules") {
				t.Errorf("%s with %q: exit code %d, error %v", command[0], path, r.code(), r.err)
			}
		}
	}
}

func TestRules_WhatLooksMisspeltIsANoteThatStrictDoesNotCount(t *testing.T) {
	path := rulesFile(t, strings.NewReplacer("SEVERITY", "low", "patch", "ptach").Replace(patchDeployments))
	r := run(t, reader, "audit", "--all-subjects", "-f", "-", "--rules", path, "--strict")
	if r.code() != 0 || !strings.Contains(r.stderr, "note: ") || !strings.Contains(r.stderr, "ptach") || strings.Contains(r.stderr, "warning") {
		t.Errorf("exit code %d, stderr %q", r.code(), r.stderr)
	}
}

func TestExplainAndSuggest_KnowYourOwnRules(t *testing.T) {
	if r := mustRun(t, deployer, "explain", "ci/bot", "-f", "-", "--rules", ownRules(t, "high")); !strings.Contains(r.stdout, "ACME-1") {
		t.Errorf("explain: %s", r.stdout)
	}
	if r := mustRun(t, deployer, "suggest", "ci/bot", "-f", "-", "--rules", ownRules(t, "high")); !strings.Contains(r.stdout, "# - ACME-1, scope ops: verbs patch") {
		t.Errorf("suggest: %s", r.stdout)
	}
}

// Without a rule of your own a blast radius of LOW means that nothing matched. With one it can be a finding.
func TestExplain_ALowFindingIsNotNothing(t *testing.T) {
	path := rulesFile(t, strings.NewReplacer("SEVERITY", "low", "patch", "get").Replace(patchDeployments))
	if r := mustRun(t, reader, "explain", "ci/bot", "-f", "-", "--rules", path); !strings.Contains(r.stdout, "Blast radius:  LOW\n") || strings.Contains(r.stdout, "no rule matched") {
		t.Errorf("stdout = %s", r.stdout)
	}
}
