package audit

import (
	"cmp"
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

// Audit evaluates every rule for the selected subjects of snap. iam may be nil. The error wraps ErrSubjectNotFound when
// opts names a subject that snap does not contain.
func Audit(snap *kube.Snapshot, iam *eks.Inventory, opts Options) (*Report, error) {
	r, err := newResolver(snap, iam)
	if err != nil {
		return nil, err
	}
	selected, warnings, err := r.selectSubjects(opts, func(s Subject) bool { return len(r.iam[s])+len(r.admin[s]) > 0 })
	if err != nil {
		return nil, err
	}
	report := &Report{Findings: []Finding{}, Subjects: []SubjectResult{}, Skipped: len(r.subjects) - len(selected), SkippedByName: r.skippedByName(opts, selected)}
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
	report.Warnings = r.collectWarnings(snap, iam, warnings, r.iamWarnings(iam, r.iamCandidates(iam, opts, selected)))
	return report, nil
}

// unlinkedIAM returns the IAM roles and policies that stand for themselves, because no ServiceAccount is linked to them.
func (r *resolver) unlinkedIAM() []Subject {
	subjects := slices.Concat(slices.Collect(maps.Keys(r.iam)), slices.Collect(maps.Keys(r.admin)))
	slices.SortFunc(subjects, compareSubjects)
	return slices.DeleteFunc(slices.Compact(subjects), func(s Subject) bool { return s.Kind == KindServiceAccount })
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
	rbac        []Finding // AG001 to AG006
	iam         []Finding // AG007 and AG009
	paths       []EscalationPath
	blastRadius Severity
}

func (r *resolver) assess(subject Subject) assessment {
	grants := r.grants(subject)
	a := assessment{subject: subject, paths: escalationPaths(grants)}
	rbac := evaluateRBAC(subject, grants)
	for i := range rbac {
		a.rbac = append(a.rbac, rbac[i].Finding)
	}
	if violations := r.iam[subject]; len(violations) > 0 {
		a.iam = append(a.iam, iamFinding(subject, violations))
	}
	if violations := r.admin[subject]; len(violations) > 0 {
		a.iam = append(a.iam, adminFinding(subject, violations))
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

// findings returns AG001 to AG009. A finding that rests on a single group is left to that group when it is in groups.
func (r *resolver) findings(a *assessment, groups []Subject) []Finding {
	rbac := slices.DeleteFunc(slices.Clone(a.rbac), func(f Finding) bool {
		return slices.ContainsFunc(groups, func(g Subject) bool { return restsOnGroup(f.Evidence, g) })
	})
	out := append([]Finding{}, rbac...)
	out = append(out, a.iam...)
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
