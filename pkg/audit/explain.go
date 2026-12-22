package audit

import (
	"fmt"
	"slices"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Explain returns everything one subject holds and what it could reach with it. iam may be nil. The error
// wraps ErrSubjectNotFound when snap does not contain the subject.
func Explain(snap *kube.Snapshot, iam *eks.Inventory, subject Subject, custom ...CustomRule) (*Explanation, error) {
	r, err := newResolver(snap, iam, custom...)
	if err != nil {
		return nil, err
	}
	if !r.has(subject) {
		return nil, fmt.Errorf("%w: %s", ErrSubjectNotFound, subject)
	}
	a := r.assess(subject)
	r.addTargets(subject, a.paths)
	e := &Explanation{
		Subject: subject, BlastRadius: a.blastRadius, Permissions: []Permission{}, EscalationPaths: a.paths,
		Findings: r.findings(&a, nil), Workloads: []kube.ObjectRef{}, IAMRoles: r.iamRoles(iam, subject),
		Warnings: r.collectWarnings(snap, iam, r.iamWarnings(iam, []Subject{subject})),
	}
	grants := r.grants(subject)
	for i := range grants {
		g := &grants[i]
		e.Permissions = append(e.Permissions, Permission{
			Scope: g.scope(), Binding: g.binding, Role: g.role, Via: g.via,
			APIGroups: slices.Clone(g.rule.APIGroups), Resources: slices.Clone(g.rule.Resources), ResourceNames: slices.Clone(g.rule.ResourceNames),
			NonResourceURLs: slices.Clone(g.rule.NonResourceURLs), Verbs: append([]string{}, g.rule.Verbs...),
		})
	}
	for _, w := range r.workloads[subject] {
		e.Workloads = append(e.Workloads, w.Ref)
	}
	e.Workloads = sortedRefs(e.Workloads)
	return e, nil
}
