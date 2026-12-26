package audit

import (
	"cmp"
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
	again := runsAgain(before, after)
	if len(again) == 0 {
		return comparePaths(before, after, both, iam, opts)
	}
	// To apply the manifest of a Job that has run already does nothing, to make the Job anew runs it. That it runs is no news,
	// but whatever else is new in either case counts.
	c, err := comparePaths(before, withFinished(after, again, true), withFinished(both, again, true), iam, opts)
	if err != nil {
		return nil, err
	}
	others, err := comparePaths(withFinished(before, again, false), after, both, iam, opts)
	if err != nil {
		return nil, err
	}
	c.add(others)
	return c, nil
}

func comparePaths(before, after, both *kube.Snapshot, iam *eks.Inventory, opts PathOptions) (*PathChanges, error) {
	in := setting{homesOf(before, iam), isEKS(both, iam)} // a role of another account that the change lets in is a new one
	for key, account := range homesOf(both, iam).account {
		if in.account[key] == "" && !in.isOpen[key] { // nobody had that name
			in.account[key] = account
		}
	}
	resolved := func(snap *kube.Snapshot) (*resolver, error) {
		r, err := newResolver(snap, iam)
		if err != nil {
			return nil, err
		}
		if err := r.addClusterAccess(snap, iam, in); err != nil {
			return nil, err
		}
		return r, nil
	}
	all, err := resolved(both)
	if err != nil {
		return nil, err
	}
	old, err := resolved(before)
	if err != nil {
		return nil, err
	}
	next, err := resolved(after)
	if err != nil {
		return nil, err
	}
	old.addPeople(all.subjects)
	next.addPeople(all.subjects)

	nobody := func(Subject) bool { return false } // a change could hide behind one of the identities of Kubernetes or EKS themselves
	oneSide := func(r *resolver, snap *kube.Snapshot) (*PathReport, error) {
		report, err := r.paths(snap, iam, opts, nobody)
		if errors.Is(err, ErrSubjectNotFound) {
			return &PathReport{Warnings: r.collectWarnings(snap, iam)}, nil
		}
		return report, err
	}
	compare := func() (*PathChanges, error) {
		most, err := all.paths(both, iam, opts, nobody)
		if err != nil {
			return nil, err
		}
		was, err := oneSide(old, before)
		if err != nil {
			return nil, err
		}
		is, err := oneSide(next, after)
		if err != nil {
			return nil, err
		}
		c := &PathChanges{Goals: most.Goals, Added: without(most.Paths, was.Paths), Removed: without(was.Paths, is.Paths), Warnings: is.Warnings}
		c.AddedForPods, err = all.newPodPaths(most, old.podGoals(was), c.Added, opts.From)
		return c, err
	}
	c, err := compare()
	if err != nil || !in.hasAWSAuth {
		return c, err
	}
	// The cluster may no longer read aws-auth. Then a way over it that was there must not hide a new one.
	for _, r := range []*resolver{all, old, next} {
		r.access.setting.hasAWSAuth = false
	}
	certain, err := compare()
	if err != nil {
		return nil, err
	}
	c.add(certain)
	return c, nil
}

// run is a workload and the ServiceAccount that its pods run as.
type run struct {
	ref            kube.ObjectRef
	serviceAccount string
}

func runOf(w *kube.Workload) run { return run{w.Ref, w.ServiceAccount} }

// runsAgain returns the finished workloads of before that after has as unfinished ones.
func runsAgain(before, after *kube.Snapshot) map[run]bool {
	hasFinished, out := map[run]bool{}, map[run]bool{}
	for i := range before.Workloads {
		if w := &before.Workloads[i]; w.Finished {
			hasFinished[runOf(w)] = true
		}
	}
	for i := range after.Workloads {
		if w := &after.Workloads[i]; !w.Finished && hasFinished[runOf(w)] {
			out[runOf(w)] = true
		}
	}
	return out
}

// withFinished returns a copy of snap in which the given workloads have finished or not.
func withFinished(snap *kube.Snapshot, workloads map[run]bool, finished bool) *kube.Snapshot {
	out := *snap
	out.Workloads = slices.Clone(snap.Workloads)
	for i := range out.Workloads {
		if w := &out.Workloads[i]; workloads[runOf(w)] {
			w.Finished = finished
		}
	}
	return &out
}

// add adds to c what more leads to a goal in others.
func (c *PathChanges) add(others *PathChanges) {
	c.Added = append(c.Added, without(others.Added, c.Added)...)
	isAdded, isKnown := map[pathEnds]bool{}, map[podGoal]bool{}
	for i := range c.Added {
		isAdded[endsOf(&c.Added[i])] = true
	}
	for i := range c.AddedForPods {
		isKnown[podGoal{c.AddedForPods[i].Workload, c.AddedForPods[i].Goal}] = true
	}
	for i := range others.AddedForPods {
		if p := &others.AddedForPods[i]; !isKnown[podGoal{p.Workload, p.Goal}] {
			c.AddedForPods = append(c.AddedForPods, *p)
		}
	}
	c.AddedForPods = slices.DeleteFunc(c.AddedForPods, func(p PodPath) bool { return isAdded[endsOf(&p.Path)] })
	order := func(a, b *Path) int {
		return cmp.Or(cmp.Compare(slices.Index(c.Goals, a.Goal), slices.Index(c.Goals, b.Goal)), cmp.Compare(len(a.Steps), len(b.Steps)))
	}
	slices.SortStableFunc(c.Added, func(a, b Path) int { return order(&a, &b) })
}

// podWay is that the pods of a workload reach a goal.
type podWay struct {
	pod      *kube.Workload
	subject  Subject // the ServiceAccount that it runs as
	goal     string
	isDirect bool // with their own token or IAM role, else over their node
	isByRole bool // they have no token, only the IAM role
	isWriter bool // they mount the claim that the goal is about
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
			if from != nil && s != *from || goal == s.String() || len(r.running[s]) > 0 && !r.destroysBackups(w.loss, s) {
				continue
			}
			byDefault, direct := r.automountsByDefault(s), w.next[place{subject: s}]
			for _, pod := range r.running[s] {
				// EKS mounts the token for an IAM role whatever the pod says about that of the ServiceAccount.
				hasToken := isMounting(pod, byDefault)
				isByRole := !hasToken && r.throughPodRole(w, s, goal) != nil
				isDirect := direct.length > 0 && (hasToken || direct.step.kind == iamRoleStep) || isByRole
				// A token that it does not mount, also of its own ServiceAccount, can be in another pod on the node.
				isWriter := r.writer(w.loss, pod) != nil && (len(w.loss.backups) == 0 || hasToken || pod.HostAccess != "" || len(r.access.podRoles[s]) > 0)
				if isWriter || isDirect || pod.HostAccess != "" && (w.fromNode != nil || w.loss.isOnNode()) {
					out = append(out, podWay{pod, s, goal, isDirect, isByRole, isWriter})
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
		case way.isWriter:
			p.Steps = r.writer(w.loss, way.pod)
		case way.isByRole:
			p.Steps = r.throughPodRole(w, way.subject, way.goal)
		case way.isDirect:
			p.Steps = r.followFrom(w, place{subject: way.subject}, nil, way.goal)
		default:
			p.Steps = r.followOverNode(w, way.pod, way.goal)
		}
		p.Steps = r.explainLoss(w.loss, way.subject, p.Steps)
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
