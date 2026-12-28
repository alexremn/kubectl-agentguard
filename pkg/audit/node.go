package audit

import (
	"fmt"
	"slices"
	"strings"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Whoever runs a privileged pod reads the tokens of the other pods on its node, and chooses the node by naming it in the
// pod. Whoever may run pods or commands in every namespace gets to every ServiceAccount without that, so these steps are
// about the permissions in one namespace.

// onNodes is the key of the ServiceAccounts that a pod runs as, on whichever node.
const onNodes = "accounts on nodes"

// maybeOnNodes is onNodes for the steps that depend on something, such as which pods are on the same node. Of two ways of the
// same length the search takes the one without them.
const maybeOnNodes = "accounts on nodes, maybe"

const (
	runPrivilegedStep = "run-privileged"
	privilegedPodStep = "privileged-pod"
)

var labelProbes = []probe{{resource: "namespaces", verbs: []string{"patch", "update"}}}

// isOnNode reports whether a pod of s in the input, other than one that has finished, has credentials for a node to give away: the token of the
// ServiceAccount, or the one for an IAM role, which EKS mounts whatever the pod says about the other.
func (r *resolver) isOnNode(s Subject) bool {
	return r.isMounted(s) || len(r.admin[s])+len(r.access.podRoles[s]) > 0 && len(r.running[s]) > 0
}

// hostPodOf returns the first running workload of s whose pods have access to their node, or nil.
func (r *resolver) hostPodOf(s Subject) *kube.Workload {
	for _, w := range r.running[s] {
		if w.HostAccess != "" {
			return w
		}
	}
	return nil
}

// labelRights are the namespaces whose labels a subject can change. Full wildcards are not among its grants: see fullControl.
type labelRights struct {
	all   bool
	names map[string]bool
}

func labelRightsOf(grants []grant) labelRights {
	l := labelRights{names: map[string]bool{}}
	hits := scan(grants, labelProbes)
	for i := range hits {
		g := &grants[hits[i].grant]
		switch names := g.rule.ResourceNames; {
		case g.scope() != clusterScope:
			if len(names) == 0 || slices.Contains(names, g.scope()) {
				l.names[g.scope()] = true
			}
		case len(names) == 0:
			l.all = true
		default:
			for _, name := range names {
				l.names[name] = true
			}
		}
	}
	return l
}

// podIndex finds the workloads of a namespace, and those that a pod can belong to by its name.
type podIndex struct {
	in    map[string][]*kube.Workload
	named map[kube.ObjectRef][]*kube.Workload // more than one if the input defines it more than once
}

func (p *podIndex) add(namespace string, workloads []*kube.Workload) {
	p.in[namespace] = append(p.in[namespace], workloads...)
	for _, w := range workloads {
		p.named[w.Ref] = append(p.named[w.Ref], w)
	}
}

// first returns the first workload in a namespace that is wanted and, if there are names, has a pod with one of them.
func (p *podIndex) first(namespace string, names []string, isWanted func(*kube.Workload) bool) *kube.Workload {
	if len(names) == 0 {
		if i := slices.IndexFunc(p.in[namespace], isWanted); i >= 0 {
			return p.in[namespace][i]
		}
		return nil
	}
	for _, name := range names {
		if w := p.ownerOf(namespace, name, isWanted); w != nil {
			return w
		}
	}
	return nil
}

// ownersByParts are the kinds of workloads by how many parts their controllers add to the name for that of a pod.
var ownersByParts = [][]string{{"Pod"}, {"DaemonSet", "StatefulSet", "ReplicaSet", "Job"}, {"Deployment", "CronJob", "Job"}}

func (p *podIndex) ownerOf(namespace, name string, isWanted func(*kube.Workload) bool) *kube.Workload {
	for _, kinds := range ownersByParts {
		for _, kind := range kinds {
			workloads := p.named[kube.ObjectRef{Kind: kind, Namespace: namespace, Name: name}]
			if i := slices.IndexFunc(workloads, isWanted); i >= 0 {
				return workloads[i]
			}
		}
		cut := strings.LastIndex(name, "-")
		if cut < 0 {
			return nil
		}
		name = name[:cut]
	}
	return nil
}

// isChecked reports whether Pod Security looks at the pod when the permission is used. It does when a pod is made or
// changed, and then at all of it, but not when somebody only runs a command in it.
func isChecked(h *hit) bool {
	return !slices.ContainsFunc(podCommandProbes, func(p probe) bool { return p.resource == h.probe.resource })
}

// nodeSteps returns the steps that lead over a node. Whoever can run a privileged pod chooses the node, and Pod Security
// stops only those who cannot change the label of the namespace. The others depend on something else, which the note says.
func (r *resolver) nodeSteps(grants []grant, pods *podIndex) (certain, others []step) {
	labels := labelRightsOf(grants)
	var open, relabelled, unsure, intoPods []step
	each := func(hits []hit, visit func(e step, namespace string)) {
		for i := range hits {
			if namespace := grants[hits[i].grant].scope(); namespace != clusterScope {
				visit(step{kind: runPrivilegedStep, hit: hits[i], changesLabel: labels.all || labels.names[namespace]}, namespace)
			}
		}
	}
	each(runPodHits(grants), func(e step, namespace string) {
		forbids, isKnown := r.forbidsHostAccess[namespace]
		switch {
		case isKnown && !forbids:
			open = append(open, e)
		case e.changesLabel:
			relabelled = append(relabelled, e)
		case !isKnown:
			unsure = append(unsure, e)
		}
	})
	each(scan(grants, intoPodProbes), func(e step, namespace string) {
		if isChecked(&e.hit) && r.forbidsHostAccess[namespace] && !e.changesLabel {
			return
		}
		names := grants[e.hit.grant].rule.ResourceNames
		if e.over = pods.first(namespace, names, func(w *kube.Workload) bool { return w.HostAccess != "" }); e.over != nil {
			e.kind = "exec-into"
		} else if e.hit.probe.resource == "pods/ephemeralcontainers" {
			e.over = pods.first(namespace, names, func(*kube.Workload) bool { return true })
		}
		if e.over != nil {
			intoPods = append(intoPods, e)
		}
	})
	return slices.Concat(open, relabelled), slices.Concat(unsure, intoPods)
}

// clusterPodSteps returns the steps over a node through a running pod for the permissions in every namespace, which
// nodeSteps leaves out: they add nothing to the ServiceAccounts that one gets to, but they do to the volumes.
func (r *resolver) clusterPodSteps(grants []grant, uses *claimUses) []step {
	labels := labelRightsOf(grants)
	var out []step
	hits := scan(grants, intoPodProbes)
	for i := range hits {
		g := &grants[hits[i].grant]
		if g.scope() != clusterScope {
			continue
		}
		workloads := uses.running
		if len(g.rule.ResourceNames) > 0 {
			workloads = uses.withPods(g.rule.ResourceNames)
		}
		var over *kube.Workload
		for _, w := range workloads {
			namespace := w.Ref.Namespace
			if isChecked(&hits[i]) && r.forbidsHostAccess[namespace] && !labels.all && !labels.names[namespace] {
				continue
			}
			if w.HostAccess != "" {
				over = w
				break
			}
			if over == nil && hits[i].probe.resource == "pods/ephemeralcontainers" { // a privileged one gets there too
				over = w
			}
		}
		if over == nil {
			continue
		}
		e := step{kind: runPrivilegedStep, hit: hits[i], over: over, changesLabel: labels.all || labels.names[over.Ref.Namespace]}
		if over.HostAccess != "" {
			e.kind = execStep
		}
		out = append(out, e)
	}
	return out
}

// nodeNote says what a step over a node depends on.
func (r *resolver) nodeNote(e *step) string {
	var over string
	switch {
	case e.kind == argoCDStep:
		return "with a privileged pod on its node, unless Pod Security forbids it there"
	case e.over == nil && e.kind != runPrivilegedStep:
		return "with a privileged pod on its node"
	case e.over != nil && e.over.HostAccess != "":
		over = fmt.Sprintf("over %s, whose %s, %s", e.over.Ref, e.over.HostAccess, sameNode)
	case e.over != nil:
		over = fmt.Sprintf("in %s, %s", e.over.Ref, sameNode)
	}
	if !isChecked(&e.hit) {
		return over
	}
	namespace := e.grant.scope()
	if e.over != nil {
		namespace = e.over.Ref.Namespace
	}
	return joinNotes(over, r.labelNote(namespace, e.changesLabel))
}

func (r *resolver) labelNote(namespace string, changesLabel bool) string {
	forbids, isKnown := r.forbidsHostAccess[namespace]
	switch {
	case isKnown && !forbids:
		return ""
	case isKnown:
		return "after changing the Pod Security label of " + namespace
	case changesLabel:
		return "after changing the Pod Security label of " + namespace + ", if that forbids privileged pods"
	default:
		return "unless Pod Security forbids privileged pods in " + namespace + ", whose labels are not known"
	}
}

// throughOwnPod returns the step from a privileged pod of s to another subject. Only the pod can take it, not somebody who
// gets a token of s in another way, so it is not in the graph. then is the step after it, or nil.
func (r *resolver) throughOwnPod(w *kube.Workload, to Subject, then *step) PathStep {
	note := sameNode
	if to.Kind == KindServiceAccount {
		note = joinNotes(note, r.execNote(to, then))
	}
	return r.overOwnPod(w, to.String(), note)
}

func (r *resolver) overOwnPod(w *kube.Workload, to, note string) PathStep {
	return PathStep{
		Kind: privilegedPodStep, To: to, Note: note,
		Evidence: Evidence{Summary: fmt.Sprintf("%s has access to its node: %s", w.Ref, w.HostAccess), Workload: &w.Ref, Source: r.source(w.Ref)},
	}
}

func joinNotes(notes ...string) string {
	return strings.Join(slices.DeleteFunc(notes, func(n string) bool { return n == "" }), "; ")
}

// sameNode is what a step from a pod that runs already depends on.
const sameNode = "if a pod of the next one is on the same node"
