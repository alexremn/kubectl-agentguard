package audit

import (
	"slices"
	"strings"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// automountFinding returns AG008 for a ServiceAccount with the given findings of rbacRules and the custom rules, or nil when no workload mounts its token. Findings below HIGH, which only a custom rule can have, do not count.
func (r *resolver) automountFinding(subject Subject, rbac []Finding) *Finding {
	rbac = slices.DeleteFunc(slices.Clone(rbac), func(f Finding) bool { return !f.Severity.AtLeast(SeverityHigh) })
	if subject.Kind != KindServiceAccount || len(rbac) == 0 {
		return nil
	}
	var evidence []Evidence
	for _, ref := range r.mountingWorkloads(subject) {
		evidence = append(evidence, Evidence{
			Workload: &ref, Source: r.source(ref), Summary: ref.String() + " runs as " + subject.String() + " and automounts its token",
		})
	}
	if len(evidence) == 0 {
		return nil
	}
	ids := make([]string, 0, len(rbac))
	for i := range rbac {
		ids = append(ids, rbac[i].RuleID)
	}
	slices.Sort(ids)
	where, whom := evidence[0].Workload.String(), "it"
	if more := len(evidence) - 1; more > 0 {
		where, whom = where+" and "+countMore(more, "workload"), "them"
	}
	f := r.findingOnOthers("AG008", subject, "its token is mounted into "+where+", which gives "+whom+" the permissions behind "+strings.Join(ids, ", ")+
		"; whether a workload uses the token cannot be determined statically")
	f.Evidence = evidence
	return &f
}

// mountingWorkloads returns the workloads that get subject's token, sorted.
func (r *resolver) mountingWorkloads(subject Subject) []kube.ObjectRef {
	byDefault := r.automountsByDefault(subject)
	var refs []kube.ObjectRef
	for _, w := range r.workloads[subject] {
		if isMounting(w, byDefault) {
			refs = append(refs, w.Ref)
		}
	}
	return sortedRefs(refs)
}

// isMounted reports whether a workload that has not finished gets subject's token.
func (r *resolver) isMounted(subject Subject) bool {
	byDefault := r.automountsByDefault(subject)
	return slices.ContainsFunc(r.running[subject], func(w *kube.Workload) bool { return isMounting(w, byDefault) })
}

// isMounting reports whether the pods of w get the token of their ServiceAccount, which mounts it byDefault or not.
func isMounting(w *kube.Workload, byDefault bool) bool {
	return w.ProjectsToken || w.Automount == nil && byDefault || w.Automount != nil && *w.Automount
}

// automountsByDefault reports what the ServiceAccount says about pods that leave the choice to it. When the files define
// the account twice, one definition that mounts is enough.
func (r *resolver) automountsByDefault(subject Subject) bool {
	accounts := r.accounts[subject]
	if len(accounts) == 0 {
		return true
	}
	for _, sa := range accounts {
		if sa.AutomountServiceAccountToken == nil || *sa.AutomountServiceAccountToken {
			return true
		}
	}
	return false
}

func sortedRefs(refs []kube.ObjectRef) []kube.ObjectRef {
	slices.SortFunc(refs, compareRefs)
	return slices.Compact(refs)
}
