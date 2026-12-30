package audit

import "slices"

// rbacRules are the rules that look at RBAC grants only. check returns the message and the evidence; no evidence means
// that the rule does not fire.
var rbacRules = []struct {
	id    string
	check func([]grant) (string, []item)
}{
	{"AG001", checkContainerInjection},
	{"AG002", checkPodAccess},
	{"AG003", checkWildcards},
	{"AG004", checkEscalation},
	{"AG005", checkSecrets},
	{"AG006", checkDestruction},
	{"AG011", checkNodeProxy},
	{"AG012", checkCertificates},
	{"AG013", checkNodeWrites},
	{"AG014", checkVeleroOrders},
	{"AG015", checkDownloads},
}

// rbacFinding is a finding of one of rbacRules or of a custom rule. grants[i] is the index, in the evaluated slice, of the
// grant behind Evidence[i].
type rbacFinding struct {
	Finding
	grants []int
}

// evaluateRBAC runs rbacRules and the custom rules over grants, which need not come from a snapshot.
func evaluateRBAC(subject Subject, grants []grant, custom []CustomRule) []rbacFinding {
	var out []rbacFinding
	add := func(rule Rule, text string, items []item) {
		if len(items) == 0 {
			return
		}
		slices.SortStableFunc(items, compareItems)
		f := rbacFinding{Finding: rule.finding(subject, text)}
		for i := range items {
			f.Evidence = append(f.Evidence, items[i].Evidence)
			f.grants = append(f.grants, items[i].grant)
		}
		out = append(out, f)
	}
	for _, r := range rbacRules {
		rule, _ := RuleByID(r.id)
		text, items := r.check(grants)
		add(rule, text, items)
	}
	for i := range custom {
		text, items := custom[i].check(grants)
		add(custom[i].Rule, text, items)
	}
	return out
}

func newFinding(ruleID string, subject Subject, text string) Finding {
	rule, _ := RuleByID(ruleID)
	return rule.finding(subject, text)
}

func (rule *Rule) finding(subject Subject, text string) Finding {
	return Finding{
		RuleID: rule.ID, Severity: rule.Severity, Title: rule.Title, Subject: subject,
		Message: text, Rationale: rule.Rationale, Remediation: rule.Remediation,
	}
}
