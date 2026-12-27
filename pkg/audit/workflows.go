package audit

import (
	"cmp"
	"slices"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Argo Workflows and Tekton start pods with the containers that an object names, as any ServiceAccount of its namespace that it
// names. So whoever may write one gets what they would get by making the pod.

const (
	workflowStep  = "run-workflow"
	argoWorkflows = "Argo Workflows" // the objects, not the system
)

// workflowTypes are the types whose objects describe such pods.
var workflowTypes = []struct {
	system, group, resource, kind string
	plural                        string // as warnings call them
	canChange                     bool   // the system takes a change of one that is there
}{
	{kube.ArgoWorkflows, "argoproj.io", "workflows", "Workflow", argoWorkflows, true},
	{kube.ArgoWorkflows, "argoproj.io", "cronworkflows", "CronWorkflow", "Argo CronWorkflows", true},
	{kube.Tekton, "tekton.dev", "taskruns", "TaskRun", "Tekton TaskRuns", false},
	{kube.Tekton, "tekton.dev", "pipelineruns", "PipelineRun", "Tekton PipelineRuns", false},
}

// workflowSettings are what can forbid an author to describe pods. They are in ConfigMaps, which are not read.
var workflowSettings = map[string]string{
	kube.ArgoWorkflows: "unless its setting workflowRestrictions allows only templates",
	kube.Tekton:        "unless its setting disable-inline-spec allows only Tasks and Pipelines that are there",
}

// workflowScopes are the namespaces from which the running controllers of each system take objects, sorted, or clusterScope alone.
func (r *resolver) workflowScopes() map[string][]string {
	found := map[string][]string{}
	for _, s := range r.byScope[clusterScope] {
		for _, w := range r.running[s] {
			for _, runner := range w.Workflows {
				found[runner.System] = append(found[runner.System], cmp.Or(runner.Namespace, clusterScope))
			}
		}
	}
	for system, scopes := range found {
		slices.Sort(scopes)
		found[system] = slices.Compact(scopes)
		if slices.Contains(scopes, clusterScope) {
			found[system] = []string{clusterScope}
		}
	}
	return found
}

// takenFrom returns the scopes in which a controller takes the objects that somebody writes in scope.
func takenFrom(scope string, taken []string) []string {
	if len(taken) == 0 || scope == clusterScope {
		return taken
	}
	if _, isTaken := slices.BinarySearch(taken, scope); isTaken || taken[0] == clusterScope {
		return []string{scope}
	}
	return nil
}

// workflowPods is a step that starts pods in these scopes.
type workflowPods struct {
	step
	scopes []string
}

// keys are those of what such pods lead to.
func (p *workflowPods) keys(access *Access) []string {
	keys := make([]string, 0, len(p.scopes))
	for _, scope := range p.scopes {
		keys = append(keys, newPodKeys(scope, access)...)
	}
	return keys
}

// claimKeys are those of the claims that such pods can mount.
func (p *workflowPods) claimKeys() []string {
	keys := make([]string, 0, len(p.scopes))
	for _, scope := range p.scopes {
		keys = append(keys, dataKey(thePods, scope, ""))
	}
	return keys
}

// workflowSteps returns the pods that grants can start through an object of these systems, by a new one and by a change of one that
// is there, and the types of the objects that they can write where no known controller takes them.
func workflowSteps(taken map[string][]string, grants []grant) (made, changed []workflowPods, unknown []string) {
	for _, t := range workflowTypes {
		note := t.system + " starts the pods that a " + t.kind + " describes, as the ServiceAccount that it names, " + workflowSettings[t.system]
		addTo := func(pods *[]workflowPods, hits []hit, note string) {
			for i := range hits {
				g := &grants[hits[i].grant]
				if scopes := takenFrom(g.scope(), taken[t.system]); len(scopes) > 0 {
					*pods = append(*pods, workflowPods{step{kind: workflowStep, hit: hits[i], note: note}, scopes})
					continue
				}
				// Argo CD has the API group of Argo Workflows too, so a rule for all of it is no sign of these.
				isMeant := slices.Contains(hits[i].resources, t.resource) || t.group != argoCDGroup && slices.Contains(hits[i].apiGroups, t.group)
				if isMeant && g.via == "" && !slices.Contains(unknown, t.plural) { // a group has its own warning
					unknown = append(unknown, t.plural)
				}
			}
		}
		addTo(&made, makeHits(grants, probe{group: t.group, resource: t.resource, verbs: createVerb}), note)
		if t.canChange {
			addTo(&changed, scan(grants, []probe{{group: t.group, resource: t.resource, verbs: changeVerbs}}), joinNotes(note, changeNote))
		}
	}
	return made, changed, unknown
}

// withoutArgoCDs leaves out the Workflows that the server of Argo CD can write. Its installer gives it that for a button in the UI,
// also where there is no Argo Workflows, so it is no sign that a controller is missing in the input.
func (r *resolver) withoutArgoCDs(s Subject, unknown []string) []string {
	if !slices.ContainsFunc(r.running[s], func(w *kube.Workload) bool { return w.IsArgoCDServer }) {
		return unknown
	}
	return slices.DeleteFunc(unknown, func(plural string) bool { return plural == argoWorkflows })
}

// newPodKeys are the keys of what a new pod in a scope leads to: its ServiceAccount, and what it can mount.
func newPodKeys(scope string, access *Access) []string {
	keys := []string{accountsOf(scope)}
	if scope == clusterScope || scope == systemNamespace {
		keys = append(keys, GoalSecrets)
	}
	if access != nil && access.isMountedIn(scope) {
		keys = append(keys, theAccess)
	}
	return keys
}
