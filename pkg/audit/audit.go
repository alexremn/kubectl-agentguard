package audit

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	"k8s.io/apimachinery/pkg/labels"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Options selects the subjects Audit looks at.
type Options struct {
	Namespace     string          // "" = all namespaces
	Subjects      []Subject       // --subject; non-empty replaces selection
	AgentSelector labels.Selector // --agent-label; nil = keyword heuristics
	AllSubjects   bool
}

// Audit evaluates every rule, and the custom ones, for the selected subjects of snap. iam may be nil. The error wraps ErrSubjectNotFound when
// opts names a subject that snap does not contain.
func Audit(snap *kube.Snapshot, iam *eks.Inventory, opts Options, custom ...CustomRule) (*Report, error) {
	r, err := newResolver(snap, iam, custom...)
	if err != nil {
		return nil, err
	}
	selected, warnings, err := r.selectSubjects(opts, func(s Subject) bool { return len(r.iam[s])+len(r.admin[s]) > 0 })
	if err != nil {
		return nil, err
	}
	report := &Report{Findings: []Finding{}, Subjects: []SubjectResult{}, Skipped: len(r.subjects) - len(selected), SkippedByName: r.skippedByName(opts, selected)}
	report.CustomRules = r.customRules()
	byName := len(opts.Subjects) > 0
	audited := selected
	var groups []Subject // the ones that report what others inherit; a subject asked for by name shows that itself
	if !byName {
		groups = slices.DeleteFunc(slices.Clone(selected), func(s Subject) bool { return s.Kind != KindGroup })
		audited = slices.Concat(selected, r.unlinkedIAM())
	}
	for _, s := range audited {
		a := r.assess(s)
		findings := r.findings(&a, groups)
		report.Findings = append(report.Findings, findings...)
		report.Subjects = append(report.Subjects, SubjectResult{Subject: s, BlastRadius: a.blastRadius, Findings: len(findings)})
	}
	slices.SortFunc(report.Findings, compareFindings)
	report.Warnings = r.collectWarnings(snap, iam, warnings, r.iamWarnings(iam, r.iamCandidates(iam, opts, selected)), r.iamOutside(opts))
	return report, nil
}

// unlinkedIAM returns the IAM roles and policies that stand for themselves, because no ServiceAccount is linked to them.
func (r *resolver) unlinkedIAM() []Subject {
	subjects := slices.Concat(slices.Collect(maps.Keys(r.iam)), slices.Collect(maps.Keys(r.admin)))
	slices.SortFunc(subjects, compareSubjects)
	return slices.DeleteFunc(slices.Compact(subjects), func(s Subject) bool { return s.Kind == KindServiceAccount })
}

// iamOutside warns about the ServiceAccounts outside the audited namespace that AG007 or AG009 reports. Their roles
// are reported for them alone, so the filter by namespace hides those roles.
func (r *resolver) iamOutside(opts Options) []string {
	if opts.Namespace == "" || len(opts.Subjects) > 0 {
		return nil
	}
	inside := r.inNamespace(opts.Namespace)
	var outside []Subject
	for _, s := range slices.Concat(slices.Collect(maps.Keys(r.iam)), slices.Collect(maps.Keys(r.admin))) {
		if s.Kind == KindServiceAccount && !slices.Contains(inside, s) {
			outside = append(outside, s)
		}
	}
	slices.SortFunc(outside, compareSubjects)
	outside = slices.Compact(outside)
	const leftOut = "AG007 or AG009 findings, which this audit leaves out: use -A to see them"
	switch len(outside) {
	case 0:
		return nil
	case 1:
		return []string{fmt.Sprintf("1 ServiceAccount outside namespace %s has %s (%s/%s)", opts.Namespace, leftOut, outside[0].Namespace, outside[0].Name)}
	}
	return []string{fmt.Sprintf("%d ServiceAccounts outside namespace %s have %s (first: %s/%s)",
		len(outside), opts.Namespace, leftOut, outside[0].Namespace, outside[0].Name)}
}

// iamCandidates are the subjects that iamWarnings is about. Without an inventory nobody could be selected for an AG007
// or AG009 finding, so the warning counts everyone who might have been.
func (r *resolver) iamCandidates(iam *eks.Inventory, opts Options, selected []Subject) []Subject {
	if iam == nil && len(opts.Subjects) == 0 {
		return r.inNamespace(opts.Namespace)
	}
	return selected
}

// assessment is what the rules say about one subject, inherited permissions included. AG008 is added by findings.
type assessment struct {
	subject     Subject
	rbac        []Finding // AG001 to AG006 and the custom rules
	runAs       []Finding // AG010
	iam         []Finding // AG007 and AG009
	paths       []EscalationPath
	blastRadius Severity
}

func (r *resolver) assess(subject Subject) assessment {
	grants, own := r.grants(subject), r.powersOf(subject)
	a := assessment{subject: subject, rbac: own.rbac, iam: own.iam, paths: escalationPaths(grants)}
	if f := r.runAsFinding(subject, grants, own); f != nil {
		a.runAs = []Finding{f.Finding}
	}
	a.blastRadius = r.blastRadius(slices.Concat(a.rbac, a.iam), a.paths)
	return a
}

// blastRadius is the highest severity among the findings and among the ServiceAccounts that the escalation paths reach
// in one step. An escalation path by itself is MEDIUM. AG008 never decides it: it needs a finding of a higher severity.
func (r *resolver) blastRadius(findings []Finding, paths []EscalationPath) Severity {
	severity := SeverityLow
	if len(paths) > 0 {
		severity = SeverityMedium
	}
	for i := range findings {
		severity = maxSeverity(severity, findings[i].Severity)
	}
	for i := range paths {
		if reachesAccounts(paths[i].Kind) {
			severity = maxSeverity(severity, r.highestIn(paths[i].Scope))
		}
	}
	return severity
}

func maxSeverity(a, b Severity) Severity {
	if a.AtLeast(b) {
		return a
	}
	return b
}

// findings returns AG001 to AG010 and those of the custom rules. A finding that rests on a single group is left to that group when it is in groups.
func (r *resolver) findings(a *assessment, groups []Subject) []Finding {
	own := func(findings []Finding) []Finding {
		return slices.DeleteFunc(slices.Clone(findings), func(f Finding) bool {
			return slices.ContainsFunc(groups, func(g Subject) bool { return restsOnGroup(f.Evidence, g) })
		})
	}
	rbac := own(a.rbac)
	out := append([]Finding{}, slices.Concat(rbac, own(a.runAs), a.iam)...)
	if f := r.automountFinding(a.subject, rbac); f != nil {
		out = append(out, *f)
	}
	slices.SortFunc(out, compareFindings)
	return out
}

func restsOnGroup(evidence []Evidence, group Subject) bool {
	via := group.String()
	return !slices.ContainsFunc(evidence, func(e Evidence) bool { return e.Via != via })
}

func compareFindings(a, b Finding) int {
	return cmp.Or(
		cmp.Compare(b.Severity.Rank(), a.Severity.Rank()),
		compareSubjects(a.Subject, b.Subject),
		cmp.Compare(a.RuleID, b.RuleID),
	)
}

// collectWarnings merges the warnings of the inputs, the resolver and more, sorted and without duplicates.
func (r *resolver) collectWarnings(snap *kube.Snapshot, iam *eks.Inventory, more ...[]string) []string {
	all := append([]string{}, snap.Warnings...)
	if iam != nil {
		all = append(all, iam.Warnings...)
	}
	all = append(all, r.warnings...)
	all = append(all, slices.Concat(more...)...)
	return sortedUnique(all)
}
