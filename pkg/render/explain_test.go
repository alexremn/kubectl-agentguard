package render_test

import (
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

func TestExplainTable_DoesNotCallASubjectWithoutAMatchHarmless(t *testing.T) {
	out := explainTable(t, &audit.Explanation{Subject: agent, BlastRadius: audit.SeverityLow}, false)
	if !strings.Contains(out, "\nBlast radius:  no rule matched, which is not proof of safety: the rules do not cover every permission\n") || strings.Contains(out, "LOW") {
		t.Errorf("want it to say that no rule matched, and not LOW:\n%s", out)
	}
	if strings.Contains(out, "IAM role") {
		t.Errorf("want no line about IAM roles without one:\n%s", out)
	}
	if out := explainTable(t, &audit.Explanation{Subject: agent, BlastRadius: audit.SeverityMedium}, false); !strings.Contains(out, "\nBlast radius:  MEDIUM\n") {
		t.Errorf("want the severity of a subject with a match:\n%s", out)
	}
}

func TestExplainTable_SaysWhatWasCheckedOfEachIAMRole(t *testing.T) {
	out := explainTable(t, &audit.Explanation{Subject: agent, BlastRadius: audit.SeverityHigh, IAMRoles: []audit.IAMRole{
		{Name: "known", Assessed: true}, {Name: "gone\n", Reason: "--iam-dir does not contain it"},
	}}, false)
	want := "\nBlast radius:  HIGH\n" +
		"IAM role:      known (checked for AG007 and AG009 only)\n" +
		"IAM role:      gone? (NOT assessed: --iam-dir does not contain it)\n\n"
	if !strings.Contains(out, want) {
		t.Errorf("want %q in:\n%s", want, out)
	}
}

func TestAuditTable_PointsToAllSubjectsWhenNamesLeftSomeOut(t *testing.T) {
	clean := auditTable(t, &audit.Report{Skipped: 69, SkippedByName: 17}, false)
	const hint = "; 69 subjects skipped, 17 of them because they do not look like an agent (--all-subjects audits them)\n"
	if !strings.HasSuffix(clean, hint) {
		t.Errorf("want %q at the end of:\n%s", hint, clean)
	}
	if found := auditTable(t, &audit.Report{Findings: []audit.Finding{adminFinding()}, Skipped: 69, SkippedByName: 17}, false); !strings.HasSuffix(found, hint) {
		t.Errorf("want %q at the end of:\n%s", hint, found)
	}
}
