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

// ComparePaths compares what Paths finds before and after a change. A subject that opts name may be missing on one side;
// if it is missing on both, the error wraps ErrSubjectNotFound.
func ComparePaths(before, after *kube.Snapshot, iam *eks.Inventory, opts PathOptions) (*PathChanges, error) {
	old, err := newResolver(before, iam)
	if err != nil {
		return nil, err
	}
	changed, err := newResolver(after, iam)
	if err != nil {
		return nil, err
	}
	old.addPeople(changed.subjects)
	changed.addPeople(old.subjects)
	nobody := func(Subject) bool { return false } // a change could hide behind one of Kubernetes' own identities
	was, errBefore := old.paths(before, iam, opts, nobody)
	is, errAfter := changed.paths(after, iam, opts, nobody)
	isMissing := func(err error) bool { return errors.Is(err, ErrSubjectNotFound) }
	switch {
	case errBefore != nil && !isMissing(errBefore):
		return nil, errBefore
	case errAfter != nil && (!isMissing(errAfter) || errBefore != nil):
		return nil, errAfter
	case errBefore != nil:
		was = &PathReport{}
	case errAfter != nil:
		is = &PathReport{Goals: was.Goals, Warnings: changed.collectWarnings(after, iam)}
	}
	return &PathChanges{Goals: is.Goals, Added: without(is.Paths, was.Paths), Removed: without(was.Paths, is.Paths), Warnings: is.Warnings}, nil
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
