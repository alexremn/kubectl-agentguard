package audit

import (
	"errors"
	"slices"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// PathChanges says who reaches a goal only after a change, and who only before it. Another way to a goal that a subject
// reaches anyway is no change.
type PathChanges struct {
	Goals    []string `json:"goals"` // what was looked for
	Added    []Path   `json:"added"`
	Removed  []Path   `json:"removed"`
	Warnings []string `json:"warnings"` // about the state after the change
}

// ComparePaths compares what Paths finds before and after a change. both is before and after together, as Snapshot.With
// returns it: a path is added if it is there, so nothing that the change seems to take away can hide one. A subject that
// opts name may be missing before or after; if it is missing in both, the error wraps ErrSubjectNotFound.
func ComparePaths(before, after, both *kube.Snapshot, iam *eks.Inventory, opts PathOptions) (*PathChanges, error) {
	all, err := newResolver(both, iam)
	if err != nil {
		return nil, err
	}
	nobody := func(Subject) bool { return false } // a change could hide behind one of Kubernetes' own identities
	most, err := all.paths(both, iam, opts, nobody)
	if err != nil {
		return nil, err
	}
	compared := func(snap *kube.Snapshot) (*PathReport, error) {
		r, err := newResolver(snap, iam)
		if err != nil {
			return nil, err
		}
		r.addPeople(all.subjects)
		report, err := r.paths(snap, iam, opts, nobody)
		if errors.Is(err, ErrSubjectNotFound) {
			return &PathReport{Warnings: r.collectWarnings(snap, iam)}, nil
		}
		return report, err
	}
	was, err := compared(before)
	if err != nil {
		return nil, err
	}
	is, err := compared(after)
	if err != nil {
		return nil, err
	}
	return &PathChanges{Goals: most.Goals, Added: without(most.Paths, was.Paths), Removed: without(was.Paths, is.Paths), Warnings: is.Warnings}, nil
}

// addPeople adds the users and groups among subjects. They are no objects of the cluster: they are there, with what their
// groups have, also when no binding names them.
func (r *resolver) addPeople(subjects []Subject) {
	people := slices.DeleteFunc(slices.Clone(subjects), func(s Subject) bool { return s.Kind != KindUser && s.Kind != KindGroup || r.has(s) })
	r.subjects = append(r.subjects, people...)
	slices.SortFunc(r.subjects, compareSubjects)
}

// without returns the paths whose start and goal none of the others has.
func without(paths, others []Path) []Path {
	type ends struct {
		from Subject
		goal string
	}
	known := make(map[ends]bool, len(others))
	for i := range others {
		known[ends{others[i].From, others[i].Goal}] = true
	}
	return slices.DeleteFunc(append([]Path{}, paths...), func(p Path) bool { return known[ends{p.From, p.Goal}] })
}
