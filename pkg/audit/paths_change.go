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
	Goals        []string  `json:"goals"` // what was looked for
	Added        []Path    `json:"added"`
	Removed      []Path    `json:"removed"`
	AddedForPods []PodPath `json:"addedForPods"` // of ServiceAccounts whose path is not an added one
	Warnings     []string  `json:"warnings"`     // about the state after the change
}

// PodPath is how the pods of a workload reach a goal, with what they get of the ServiceAccount that they run as.
type PodPath struct {
	Workload kube.ObjectRef `json:"workload"`
	Path
}

// ComparePaths compares what Paths finds before and after a change. both is before and after together, as Snapshot.With
// returns it: a path is added if it is there, so nothing that the change seems to take away can hide one. A subject that
// opts name may be missing before or after; if it is missing in both, the error wraps ErrSubjectNotFound.
func ComparePaths(before, after, both *kube.Snapshot, iam *eks.Inventory, opts PathOptions) (*PathChanges, error) {
	all, err := newResolver(both, iam)
	if err != nil {
		return nil, err
	}
	h := homesOf(before, iam) // a role of another account that the change lets in is a new one
	for key, account := range homesOf(both, iam).account {
		if h.account[key] == "" && !h.isOpen[key] { // nobody had that name
			h.account[key] = account
		}
	}
	if err := all.addClusterAccess(both, iam, h); err != nil {
		return nil, err
	}
	nobody := func(Subject) bool { return false } // a change could hide behind one of Kubernetes' own identities
	most, err := all.paths(both, iam, opts, nobody)
	if err != nil {
		return nil, err
	}
	compared := func(snap *kube.Snapshot) (*resolver, *PathReport, error) {
		r, err := newResolver(snap, iam)
		if err != nil {
			return nil, nil, err
		}
		if err := r.addClusterAccess(snap, iam, h); err != nil {
			return nil, nil, err
		}
		r.addPeople(all.subjects)
		report, err := r.paths(snap, iam, opts, nobody)
		if errors.Is(err, ErrSubjectNotFound) {
			return r, &PathReport{Warnings: r.collectWarnings(snap, iam)}, nil
		}
		return r, report, err
	}
	old, was, err := compared(before)
	if err != nil {
		return nil, err
	}
	_, is, err := compared(after)
	if err != nil {
		return nil, err
	}
	c := &PathChanges{Goals: most.Goals, Added: without(most.Paths, was.Paths), Removed: without(was.Paths, is.Paths), Warnings: is.Warnings}
	c.AddedForPods, err = all.newPodPaths(most, old.podGoals(was), c.Added, opts.From)
	return c, err
}

// podWay is that the pods of a workload reach a goal.
type podWay struct {
	pod      *kube.Workload
	subject  Subject // the ServiceAccount that it runs as
	goal     string
	isDirect bool // with their own token or IAM role, else over their node
	isByRole bool // they have no token, only the IAM role
}

// podWays returns which workloads reach the goals of report. If from is not nil, only its own count.
func (r *resolver) podWays(report *PathReport, from *Subject) []podWay {
	var out []podWay
	for _, goal := range report.Goals {
		w := report.waysTo[goal]
		if w == nil {
			continue
		}
		for _, s := range r.subjects {
			if from != nil && s != *from || goal == s.String() {
				continue
			}
			byDefault, direct := r.automountsByDefault(s), w.next[place{subject: s}]
			for _, pod := range r.workloads[s] {
				// EKS mounts the token for an IAM role whatever the pod says about that of the ServiceAccount.
				hasToken := isMounting(pod, byDefault)
				isByRole := !hasToken && r.throughPodRole(w, s, goal) != nil
				isDirect := direct.length > 0 && (hasToken || direct.step.kind == iamRoleStep) || isByRole
				// A token that it does not mount, also of its own ServiceAccount, can be in another pod on the node.
				if isDirect || pod.HostAccess != "" && w.fromNode != nil {
					out = append(out, podWay{pod, s, goal, isDirect, isByRole})
				}
			}
		}
	}
	return out
}

type podGoal struct {
	pod  kube.ObjectRef
	goal string
}

// podGoals returns what the pods reach, as whichever ServiceAccount.
func (r *resolver) podGoals(report *PathReport) map[podGoal]bool {
	out := map[podGoal]bool{}
	for _, way := range r.podWays(report, nil) {
		out[podGoal{way.pod.Ref, way.goal}] = true
	}
	return out
}

// newPodPaths returns the paths of the pods that did not reach the goal before, without those that added has for their
// ServiceAccount.
func (r *resolver) newPodPaths(report *PathReport, before map[podGoal]bool, added []Path, from *Subject) ([]PodPath, error) {
	isAdded := make(map[pathEnds]bool, len(added))
	for i := range added {
		isAdded[endsOf(&added[i])] = true
	}
	out, size := []PodPath{}, 0
	for _, way := range r.podWays(report, from) {
		key := podGoal{way.pod.Ref, way.goal}
		if before[key] || isAdded[pathEnds{way.subject, way.goal}] {
			continue
		}
		before[key] = true // the old and the new definition of a workload are both there
		w, p := report.waysTo[way.goal], PodPath{way.pod.Ref, Path{From: way.subject, Goal: way.goal}}
		switch {
		case way.isByRole:
			p.Steps = r.throughPodRole(w, way.subject, way.goal)
		case way.isDirect:
			p.Steps = r.followFrom(w, place{subject: way.subject}, nil, way.goal)
		default:
			p.Steps = r.followOverNode(w, way.pod, way.goal)
		}
		if size += sizeOf(p.Steps); size > maxSize {
			return nil, errTooManySteps
		}
		out = append(out, p)
	}
	return out, nil
}

// addPeople adds the users and groups among subjects. They are no objects of the cluster: they are there, with what their
// groups have, also when no binding names them.
func (r *resolver) addPeople(subjects []Subject) {
	people := slices.DeleteFunc(slices.Clone(subjects), func(s Subject) bool { return s.Kind != KindUser && s.Kind != KindGroup || r.has(s) })
	r.subjects = append(r.subjects, people...)
	slices.SortFunc(r.subjects, compareSubjects)
}

type pathEnds struct {
	from Subject
	goal string
}

func endsOf(p *Path) pathEnds { return pathEnds{p.From, p.Goal} }

// without returns the paths whose start and goal none of the others has.
func without(paths, others []Path) []Path {
	known := make(map[pathEnds]bool, len(others))
	for i := range others {
		known[endsOf(&others[i])] = true
	}
	return slices.DeleteFunc(append([]Path{}, paths...), func(p Path) bool { return known[endsOf(&p)] })
}
