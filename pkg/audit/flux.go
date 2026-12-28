package audit

import (
	"slices"
	"strings"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Flux deploys what a HelmRelease or a Kustomization names, from every namespace, and with its own permissions, whoever wrote the
// object. If it is locked down (--default-service-account), it does so as a ServiceAccount from the namespace of the object, and
// the author chooses which one.

const fluxStep = "flux-apply"

const (
	fluxSourceNote  = "it needs a source to take that from"
	limitedFluxNote = "Flux may not start pods in its own namespace, so not all of its permissions follow from this"
)

// fluxTypes are the types whose objects say what to deploy.
var fluxTypes = []struct{ group, resource, kind string }{
	{"helm.toolkit.fluxcd.io", "helmreleases", "HelmRelease"},
	{"kustomize.toolkit.fluxcd.io", "kustomizations", "Kustomization"},
}

// fluxController is one that runs, with its ServiceAccount.
type fluxController struct {
	kube.FluxController
	account   Subject
	isLimited bool // it cannot start a pod with this ServiceAccount
}

func (r *resolver) fluxControllers() []fluxController {
	var found []fluxController
	for _, s := range r.byScope[clusterScope] {
		var ofAccount []kube.FluxController
		for _, w := range r.running[s] {
			for _, c := range w.Flux {
				if !slices.Contains(ofAccount, c) {
					ofAccount = append(ofAccount, c)
				}
			}
		}
		if len(ofAccount) == 0 {
			continue
		}
		grants := r.grants(s)
		isLimited := reachOf(grants, runPodHits(grants), s.Namespace) != inItsOwn
		for _, c := range ofAccount {
			found = append(found, fluxController{FluxController: c, account: s, isLimited: isLimited})
		}
	}
	return found
}

// addFluxSteps adds where grants lead through a HelmRelease or a Kustomization. It returns the types of the objects that they can
// write and no known controller takes.
func addFluxSteps(controllers []fluxController, grants []grant, addStep func(proto step, keys ...string)) (unknown []string) {
	// The search takes the first of several steps, so those that need no object to change come first.
	for _, isChange := range []bool{false, true} {
		for _, t := range fluxTypes {
			hits, change := makeHits(grants, probe{group: t.group, resource: t.resource, verbs: createVerb}), ""
			if isChange {
				hits, change = scan(grants, []probe{{group: t.group, resource: t.resource, verbs: changeVerbs}}), changeNote
			}
			isKnown := slices.ContainsFunc(controllers, func(c fluxController) bool { return c.Resource == t.resource })
			for i := range hits {
				h := &hits[i]
				for j := range controllers {
					if c := &controllers[j]; c.Resource == t.resource {
						c.addStep(h, grants[h.grant].scope(), t.kind, change, addStep)
					}
				}
				// The role that Flux adds to "edit" allows everything in its groups, also where one of the controllers is not installed.
				isMeant := slices.Contains(h.resources, t.resource) || len(controllers) == 0 && namesGroup(h, t.group)
				if !isKnown && isMeant && grants[h.grant].via == "" && !slices.Contains(unknown, t.kind+"s") { // a group has its own warning
					unknown = append(unknown, t.kind+"s")
				}
			}
		}
	}
	return unknown
}

func (c *fluxController) addStep(h *hit, scope, kind, change string, addStep func(proto step, keys ...string)) {
	if c.OwnNamespaceOnly {
		if scope != clusterScope && scope != c.account.Namespace {
			return
		}
		scope = c.account.Namespace
	}
	if c.IsLockedDown {
		note := "Flux deploys what a " + kind + " names, as any ServiceAccount in its namespace that it names; " + fluxSourceNote
		addStep(step{kind: fluxStep, hit: *h, actsOnly: true, note: joinNotes(note, change)}, accountsOf(scope))
		return
	}
	addStep(step{kind: fluxStep, hit: *h, note: joinNotes(c.note(kind), change)}, c.account.String())
}

// note is for a controller that deploys with its own permissions.
func (c *fluxController) note(kind string) string {
	note := "Flux deploys what a " + kind + " names, with its own permissions; " + fluxSourceNote
	if c.isLimited {
		note = joinNotes(note, limitedFluxNote)
	}
	return note
}

// addFluxControlSteps adds where control of a namespace leads: whoever has it can write the objects of Flux there. The grants do
// not show that, because scan leaves out those for everything, and those that somebody can give themselves are not there yet. A controller that is
// locked down adds nothing: the steps to the ServiceAccounts of the namespace are there anyway.
func addFluxControlSteps(controllers []fluxController, control step, addStep func(proto step, keys ...string)) {
	for i := range controllers {
		c := &controllers[i]
		if c.IsLockedDown || c.OwnNamespaceOnly {
			continue
		}
		for _, t := range fluxTypes {
			if t.resource == c.Resource {
				through := control
				through.note = joinNotes(control.note, "whoever controls a namespace can write a "+t.kind+" there, and "+c.note(t.kind))
				addStep(through, c.account.String())
			}
		}
	}
}

// controlsNamespace reports whether keys have the control of a namespace, and not that of the cluster.
func controlsNamespace(keys []string) bool {
	return slices.Contains(keys, controlOf(someNamespace)) && !slices.Contains(keys, controlOf(clusterScope))
}

// unknownWriters are those who can write objects that no known controller takes, and the types of these.
type unknownWriters struct {
	subjects []Subject
	types    []string
}

func (w *unknownWriters) add(s Subject, types []string) {
	if len(types) > 0 {
		w.subjects, w.types = append(w.subjects, s), append(w.types, types...)
	}
}

// warnings has one for all of them, which ends in what is not known.
func (w *unknownWriters) warnings(end string) []string {
	if len(w.subjects) == 0 {
		return nil
	}
	slices.Sort(w.types)
	return []string{w.subjects[0].String() + moreThanOne(len(w.subjects)-1) + " can write " + strings.Join(slices.Compact(w.types), " or ") + end}
}
