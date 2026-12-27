package audit

import (
	"fmt"
	"slices"
	"strings"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Argo CD deploys what an Application names, and an ApplicationSet makes Applications. Its application controller does so with
// its own permissions, whoever wrote the object. Only the project (AppProject) of the Application limits that, and who writes
// one in the namespace of Argo CD can choose any project.

const (
	argoCDStep  = "argocd-app"
	argoCDGroup = "argoproj.io"
)

const (
	applicationNote    = "Argo CD deploys what an Application names, with its own permissions, unless its project (AppProject) forbids it"
	applicationSetNote = "an ApplicationSet makes Applications, and Argo CD deploys what they name, with its own permissions, unless their project (AppProject) forbids it"
	limitedArgoCDNote  = "Argo CD may not start pods in its own namespace, so not all of its permissions follow from this"
)

var (
	applicationMaker    = probe{group: argoCDGroup, resource: "applications", verbs: createVerb}
	applicationEdits    = []probe{{group: argoCDGroup, resource: "applications", verbs: changeVerbs}}
	applicationSetMaker = probe{group: argoCDGroup, resource: "applicationsets", verbs: createVerb}
	applicationSetEdits = []probe{{group: argoCDGroup, resource: "applicationsets", verbs: changeVerbs}}
)

// argoCD is a ServiceAccount that a running application controller of Argo CD has.
type argoCD struct {
	account   Subject
	isLimited bool // it cannot start a pod with this ServiceAccount
}

func (r *resolver) argoCDs() []argoCD {
	var found []argoCD
	for _, s := range r.byScope[clusterScope] {
		if slices.ContainsFunc(r.running[s], func(w *kube.Workload) bool { return w.IsArgoCD }) {
			grants := r.grants(s)
			found = append(found, argoCD{account: s, isLimited: reachOf(grants, runPodHits(grants), s.Namespace) != inItsOwn})
		}
	}
	return found
}

// addApplicationSteps adds where grants lead through an Application or an ApplicationSet: to the ServiceAccount of Argo CD.
// It returns the scopes in which grants can write one and no controller runs.
func addApplicationSteps(argoCDs []argoCD, grants []grant, addStep func(proto step, keys ...string)) (unknown []string) {
	made := func(p probe) []hit { return append(scan(grants, []probe{p}), applyHits(grants, p)...) }
	// The search takes the first of several steps, so those that need no object to change come first.
	for _, way := range []struct {
		hits []hit
		note string
	}{
		{made(applicationMaker), applicationNote},
		{made(applicationSetMaker), applicationSetNote},
		{scan(grants, applicationEdits), joinNotes(applicationNote, changeNote)},
		{scan(grants, applicationSetEdits), joinNotes(applicationSetNote, changeNote)},
	} {
		for i := range way.hits {
			h := &way.hits[i]
			scope, isKnown := grants[h.grant].scope(), false
			for _, a := range argoCDs {
				if scope != clusterScope && scope != a.account.Namespace {
					continue
				}
				isKnown = true
				note := way.note
				if a.isLimited {
					note = joinNotes(note, limitedArgoCDNote)
				}
				addStep(step{kind: argoCDStep, hit: *h, note: note}, a.account.String())
			}
			if !isKnown && namesGroup(h, argoCDGroup) && grants[h.grant].via == "" && !slices.Contains(unknown, scope) {
				unknown = append(unknown, scope)
			}
		}
	}
	return unknown
}

// applicationWriters are those who can write an Application or an ApplicationSet where no controller runs.
type applicationWriters struct {
	subjects []Subject
	scopes   []string
}

func (w *applicationWriters) add(s Subject, scopes []string) {
	if len(scopes) > 0 {
		w.subjects, w.scopes = append(w.subjects, s), append(w.scopes, scopes...)
	}
}

// warnings has one for all of them, with every namespace: a role that is bound in many of them would give many. Whether Argo CD takes
// Applications from other namespaces is in its settings and its projects, which are not read.
func (w *applicationWriters) warnings(isRunning bool) []string {
	if len(w.subjects) == 0 {
		return nil
	}
	slices.Sort(w.scopes)
	scopes := slices.Compact(w.scopes)
	where := "namespace " + scopes[0]
	switch {
	case slices.Contains(scopes, clusterScope):
		where = "every namespace"
	case len(scopes) > 1:
		where = "namespaces " + strings.Join(scopes, ", ")
	}
	why := ", but the input has no running Argo CD controller: what they deploy is not known"
	if isRunning {
		why = ", where no Argo CD controller runs: whether Argo CD takes them from there is not known"
	}
	return []string{fmt.Sprintf("%s can write Applications or ApplicationSets of Argo CD in %s%s", w.subjects[0].String()+moreThanOne(len(w.subjects)-1), where, why)}
}
