package audit

import (
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Argo CD deploys what an Application names, and an ApplicationSet makes Applications. Its application controller does so with
// its own permissions, whoever wrote the object. Only the project (AppProject) of the Application limits that. Who writes one in the
// namespace of Argo CD can choose any project, elsewhere only those that name the namespace.

const (
	argoCDStep  = "argocd-app"
	argoCDGroup = "argoproj.io"
)

const (
	applicationNote    = "Argo CD deploys what an Application names, with its own permissions"
	applicationSetNote = "an ApplicationSet makes Applications, and Argo CD deploys what they name, with its own permissions"
	unknownProjectNote = "unless its project (AppProject) forbids it"
	projectNote        = "as far as that is what a project (AppProject) allows"
	globalProjectNote  = "a project (AppProject) allows it only if a global one adds to it"
	projectWriterNote  = "whoever may write it may change the projects (AppProjects) too"
	sourceNote         = "it takes something in a repository that the project allows"
	elsewhereNote      = "if Argo CD is set to take Applications from there"
	limitedArgoCDNote  = "Argo CD may not start pods in its own namespace, so not all of its permissions follow from this"
)

var (
	applicationMaker    = probe{group: argoCDGroup, resource: "applications", verbs: createVerb}
	applicationEdits    = []probe{{group: argoCDGroup, resource: "applications", verbs: changeVerbs}}
	applicationSetMaker = probe{group: argoCDGroup, resource: "applicationsets", verbs: createVerb}
	applicationSetEdits = []probe{{group: argoCDGroup, resource: "applicationsets", verbs: changeVerbs}}
	projectMaker        = probe{group: argoCDGroup, resource: "appprojects", verbs: createVerb}
	projectEdits        = []probe{{group: argoCDGroup, resource: "appprojects", verbs: changeVerbs}}
)

// argoCD is a ServiceAccount that a running application controller of Argo CD has.
type argoCD struct {
	account   Subject
	isLimited bool // it cannot start a pod with this ServiceAccount

	projects       []*kube.AppProject // of its namespace; empty when not known
	isDefaultKnown bool               // that project is one of them, so they seem to be complete
	reaches        []reached          // of each project on its own
	places         *places
	own            appReach            // of an Application in its namespace, which can name any project
	inScope        map[string]appReach // cache of elsewhere
	keysLeft       int                 // see mostKeys
}

// appReach is what an Application gets.
type appReach struct {
	isAll bool     // all that Argo CD may do
	keys  []string // else where it leads; none if nothing is allowed
	note  string   // on the projects
}

func (a *appReach) isNothing() bool { return !a.isAll && len(a.keys) == 0 }

// reached is what projects allow. There can be many projects, namespaces and writers, so it is a set of bits, see places.keys.
type reached struct {
	isAll bool
	bits  big.Int
}

// The input can come from somebody who wants the search to take long. Beyond these, the projects count as open.
const (
	mostProjectWork = 2_000_000_000 // see kube.AppProject.Work
	mostKeys        = 5_000_000     // of all steps through one Argo CD
	workOfNamespace = 5000          // for each Argo CD, in memory rather than time

	longestNamespace = 63 // that Kubernetes allows
)

func (r *resolver) argoCDs(access *Access, uses *claimUses) (found []*argoCD, warnings []string) {
	var names, tooMany []string // the namespaces, once a project needs them, and those of too many projects
	work := 0
	for _, s := range r.byScope[clusterScope] {
		if !slices.ContainsFunc(r.running[s], func(w *kube.Workload) bool { return w.IsArgoCD }) {
			continue
		}
		grants := r.grants(s)
		a := &argoCD{account: s, isLimited: reachOf(grants, runPodHits(grants), s.Namespace) != inItsOwn, inScope: map[string]appReach{}, keysLeft: mostKeys}
		a.own = appReach{isAll: true, note: unknownProjectNote}
		found = append(found, a)
		each := workOfNamespace
		for i := range r.projects {
			if p := &r.projects[i]; p.Namespace == s.Namespace || p.Namespace == "" {
				a.projects = append(a.projects, p)
				a.isDefaultKnown = a.isDefaultKnown || p.Namespace == s.Namespace && p.Name == kube.DefaultAppProject
				each += p.Work()
			}
		}
		if len(a.projects) == 0 {
			continue
		}
		if names == nil {
			names = r.namespacesWith(access)
		}
		if work += each * len(names); work > mostProjectWork {
			a.projects, a.isDefaultKnown, a.keysLeft = nil, false, -1
			tooMany = append(tooMany, s.Namespace)
			continue
		}
		a.places = r.placesOf(s.Namespace, names, grants, access, uses)
		for _, p := range a.projects {
			a.reaches = append(a.reaches, a.places.reachedBy(p))
		}
		if a.isDefaultKnown {
			// The settings of Argo CD, which are not read, can add what one project allows to another one. This is the most that it can give.
			together := a.places.reachedBy(a.projects...)
			a.own = a.reachOf(&together, func(*kube.AppProject) bool { return true })
		}
	}
	if len(tooMany) > 0 {
		warnings = []string{"the projects of Argo CD in namespace " + tooMany[0] + moreThanOne(len(tooMany)-1) + " are too many to compare: they count as open"}
	}
	return found, warnings
}

// namespacesWith returns all namespaces that a way can lead to, sorted.
func (r *resolver) namespacesWith(access *Access) []string {
	found := slices.AppendSeq([]string{systemNamespace}, maps.Keys(r.forbidsHostAccess))
	for i := range r.projects {
		names, _ := r.projects[i].Namespaces()
		found = append(found, names...)
	}
	for namespace := range r.byScope {
		found = append(found, namespace)
	}
	for _, bindings := range r.bindings { // whoever writes Applications there counts for the work
		for _, b := range bindings {
			found = append(found, b.namespace)
		}
	}
	if r.volumes != nil {
		for i := range r.volumes.Claims {
			found = append(found, r.volumes.Claims[i].Namespace)
		}
	}
	if access != nil {
		found = append(found, access.Namespace)
	}
	found = slices.DeleteFunc(found, func(namespace string) bool { return namespace == clusterScope || len(namespace) > longestNamespace })
	slices.Sort(found)
	return slices.Compact(found)
}

// reachOf returns what an Application gets that can name one of the projects that isTaken picks. together is what these give when
// each has what the others allow too, or nil if that is not the question.
func (a *argoCD) reachOf(together *reached, isTaken func(p *kube.AppProject) bool) appReach {
	var each reached
	allowedBy, isAnySource := "", false
	for i, p := range a.projects {
		if !isTaken(p) {
			continue
		}
		if a.reaches[i].isAll {
			allowedBy, isAnySource, each.isAll = p.Name, p.AllowsAnySource(), true
			break
		}
		isAnySource = isAnySource || p.AllowsAnySource()
		each.bits.Or(&each.bits, &a.reaches[i].bits)
	}
	all, note := &each, projectNote
	if together != nil && !each.isAll && (together.isAll || together.bits.Cmp(&each.bits) != 0) {
		all, note = together, globalProjectNote
	}
	if each.isAll {
		note = "the project " + shortName(allowedBy) + " allows it"
	}
	if !isAnySource {
		note = joinNotes(note, sourceNote)
	}
	reach := appReach{isAll: all.isAll, note: note}
	if !reach.isAll {
		reach.keys = a.places.keys(&all.bits)
	}
	return reach
}

// shortName cuts a name that no API server would take, because every step through the project has it.
func shortName(name string) string {
	const longest = 253
	if len(name) <= longest {
		return name
	}
	return strings.ToValidUTF8(name[:longest], "") + "..."
}

// from returns what an Application in the scope gets, and whether that is known.
func (a *argoCD) from(scope string, isThere, writesProjects bool) (reach appReach, isKnown bool) {
	switch {
	case isThere && writesProjects && !a.own.isAll:
		return appReach{isAll: true, note: projectWriterNote}, true
	case isThere && !a.own.isAll && a.keysLeft < 0:
		return appReach{isAll: true, note: unknownProjectNote}, true
	case isThere:
		return a.own, true
	case writesProjects:
		return appReach{isAll: true, note: joinNotes(projectWriterNote, elsewhereNote)}, true
	case a.keysLeft < 0:
		return appReach{isAll: true, note: joinNotes(unknownProjectNote, elsewhereNote)}, true
	case len(a.projects) == 0 || len(scope) > longestNamespace:
		return appReach{}, false
	}
	reach, isCached := a.inScope[scope]
	if !isCached {
		reach = a.reachOf(nil, func(p *kube.AppProject) bool { return p.TakesFrom(scope) })
		reach.note = joinNotes(reach.note, elsewhereNote)
		a.inScope[scope] = reach
		a.keysLeft -= len(reach.keys)
	}
	return reach, a.isDefaultKnown || !reach.isNothing()
}

// addApplicationSteps adds where grants lead through an Application or an ApplicationSet: to the ServiceAccount of Argo CD, or
// only to what the projects allow. It returns the scopes in which grants can write one and it is not known what that gives.
func addApplicationSteps(argoCDs []*argoCD, grants []grant, addStep func(proto step, keys ...string)) (unknown []string) {
	ways := []struct {
		hits []hit
		note string
	}{
		{makeHits(grants, applicationMaker), applicationNote},
		{makeHits(grants, applicationSetMaker), applicationSetNote},
		{scan(grants, applicationEdits), joinNotes(applicationNote, changeNote)},
		{scan(grants, applicationSetEdits), joinNotes(applicationSetNote, changeNote)},
	}
	projectWrites := map[string]bool{} // by scope
	for _, i := range grantsOf(append(makeHits(grants, projectMaker), scan(grants, projectEdits)...)) {
		projectWrites[grants[i].scope()] = true
	}
	// The search takes the first of several steps, so those that depend on no setting come first, and of these the ones that need
	// no object to change.
	for _, isElsewhere := range []bool{false, true} {
		for _, way := range ways {
			for i := range way.hits {
				h := &way.hits[i]
				scope, isKnown := grants[h.grant].scope(), false
				for _, a := range argoCDs {
					isThere := scope == clusterScope || scope == a.account.Namespace
					if isThere == isElsewhere {
						isKnown = isKnown || isThere
						continue
					}
					reach, known := a.from(scope, isThere, projectWrites[clusterScope] || projectWrites[a.account.Namespace])
					isKnown = isKnown || known
					if !reach.isNothing() {
						proto, keys := a.step(h, way.note, &reach)
						addStep(proto, keys...)
					}
				}
				if isElsewhere && !isKnown && namesGroup(h, argoCDGroup) && grants[h.grant].via == "" && !slices.Contains(unknown, scope) {
					unknown = append(unknown, scope)
				}
			}
		}
	}
	return unknown
}

// step returns the step of h, and where it leads.
func (a *argoCD) step(h *hit, note string, reach *appReach) (proto step, keys []string) {
	proto = step{kind: argoCDStep, hit: *h, note: joinNotes(note, reach.note)}
	if !reach.isAll {
		a.keysLeft -= len(reach.keys)
		return proto, reach.keys
	}
	if a.isLimited {
		proto.note = joinNotes(proto.note, limitedArgoCDNote)
	}
	return proto, []string{a.account.String()}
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
// Applications from other namespaces is in its projects, which may not be in the input.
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
