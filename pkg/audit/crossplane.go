package audit

import (
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Crossplane and its providers for Kubernetes and Helm make what others describe, with their own permissions, whoever wrote it.
// Crossplane also runs the packages that its objects name, in one namespace.

const (
	objectStep  = "crossplane-object"
	composeStep = "crossplane-compose"
	packageStep = "crossplane-package"

	composeGroup = "apiextensions.crossplane.io"
	packageGroup = "pkg.crossplane.io"
	operateGroup = "ops.crossplane.io"
)

const (
	compositeUse = "it takes a composite resource that uses the Composition"
	bringsNote   = "a package can bring a Composition, which Crossplane applies with its own permissions; " + compositeUse
	managerNote  = "the RBAC manager of Crossplane lets the ServiceAccount of every Provider do this, and a package can bring one"
	runtimeNote  = "Crossplane runs the package as this ServiceAccount if the package names the same runtime config as the one that does so now"
	configNote   = "Crossplane runs a package as the ServiceAccount that its runtime config names"
	lockNote     = "Crossplane installs the packages that the Lock names as dependencies"
	imageNote    = "an ImageConfig can give Crossplane another image for a package that is installed"
	revisionNote = "Crossplane runs the image that a revision names"
	repointNote  = "Crossplane runs a revision as the ServiceAccount that its runtime config names, until its package names its own again"
)

// providedType is a type that a provider takes.
type providedType struct {
	storeType
	provider string
	// lists is for a type that only makes the provider list objects, with the login of a ProviderConfig, and keep them in Objects.
	lists bool
}

var providedTypes = []providedType{
	{storeType{"kubernetes.crossplane.io", "objects", "Object", true}, kube.CrossplaneKubernetes, false},
	{storeType{"kubernetes.m.crossplane.io", "objects", "Object", false}, kube.CrossplaneKubernetes, false},
	{storeType{"helm.crossplane.io", "releases", "Release", true}, kube.CrossplaneHelm, false},
	{storeType{"helm.m.crossplane.io", "releases", "Release", false}, kube.CrossplaneHelm, false},
	// Last, as they do least: of several steps to one ServiceAccount the first is kept.
	{storeType{"kubernetes.crossplane.io", "observedobjectcollections", "ObservedObjectCollection", true}, kube.CrossplaneKubernetes, true},
	{storeType{"kubernetes.m.crossplane.io", "observedobjectcollections", "ObservedObjectCollection", false}, kube.CrossplaneKubernetes, true},
}

// coreTypes are the types that Crossplane itself takes. The search takes the first of several steps, so those that need less come
// first.
var coreTypes = []storeType{
	{operateGroup, "operations", "Operation", true},
	{operateGroup, "cronoperations", "CronOperation", true},
	{operateGroup, "watchoperations", "WatchOperation", true},
	{composeGroup, "compositions", "Composition", true},
	{composeGroup, "compositionrevisions", "CompositionRevision", true},
	{packageGroup, "configurations", "Configuration", true},
	{packageGroup, "providers", "Provider", true},
	{packageGroup, "functions", "Function", true},
	{packageGroup, "locks", "Lock", true},
	{packageGroup, "configurationrevisions", "ConfigurationRevision", true},
	{packageGroup, "imageconfigs", "ImageConfig", true},
	{packageGroup, "providerrevisions", "ProviderRevision", true},
	{packageGroup, "functionrevisions", "FunctionRevision", true},
	{packageGroup, "deploymentruntimeconfigs", "DeploymentRuntimeConfig", true},
	{packageGroup, "controllerconfigs", "ControllerConfig", true}, // up to version 1
}

// runtimeConfigs are the last two: what says how a package runs.
var runtimeConfigs = coreTypes[len(coreTypes)-2:]

// everyProvider is what the RBAC manager gives to the ServiceAccount of every Provider, besides the types of its own.
var everyProvider = []grant{{rule: rbacv1.PolicyRule{
	APIGroups: []string{"", "coordination.k8s.io"},
	Resources: []string{"secrets", "configmaps", "events", "leases"},
	Verbs:     []string{rbacv1.VerbAll},
}}}

// crossplanePart is one that runs, with its ServiceAccount.
type crossplanePart struct {
	kube.CrossplanePart
	account   Subject
	isLimited bool // it cannot start a pod with this ServiceAccount
}

type crossplane struct {
	parts      []crossplanePart
	hasManager bool

	// The ServiceAccounts of the packages that run, by the keys of their sets. One key for all of a namespace keeps the graph
	// linear where many subjects can write packages and many packages run.
	sets map[Subject][]string

	configs map[string]*providerConfigs // of the providers, by API group; a group is missing when its ones are not known
}

func packagesIn(namespace string) string { return "crossplane packages in " + namespace }

// namedPackagesIn are those whose runtime config names their ServiceAccount. The others have the name of their revision.
func namedPackagesIn(namespace string) string {
	return "crossplane packages with a named account in " + namespace
}

// revisionKeys are the keys of the packages of one kind ("provider" or "function") that run for the revisions with these names,
// or for any revision.
func revisionKeys(kind, namespace string, names []string) []string {
	if len(names) == 0 {
		return []string{"crossplane " + kind + " revisions in " + namespace}
	}
	keys := make([]string, 0, len(names))
	for _, name := range names {
		keys = append(keys, "crossplane "+kind+" revision "+name+" in "+namespace)
	}
	return keys
}

func (r *resolver) crossplane() *crossplane {
	x := &crossplane{sets: map[Subject][]string{}, configs: indexProviderConfigs(r.providerConfigs)}
	for _, s := range r.byScope[clusterScope] {
		first := len(x.parts)
		for _, w := range r.running[s] {
			for _, p := range w.Crossplane {
				x.hasManager = x.hasManager || p.Is == kube.CrossplaneRBACManager
				if !slices.ContainsFunc(x.parts[first:], func(o crossplanePart) bool { return o.CrossplanePart == p }) {
					x.parts = append(x.parts, crossplanePart{CrossplanePart: p, account: s})
				}
			}
			kind := "provider"
			if w.Labels[kube.CrossplaneProviderLabel] == "" {
				if w.Labels[kube.CrossplaneFunctionLabel] == "" {
					continue
				}
				kind = "function"
			}
			revision := w.Labels[kube.CrossplaneRevisionLabel]
			x.sets[s] = append(x.sets[s], packagesIn(s.Namespace))
			x.sets[s] = append(x.sets[s], revisionKeys(kind, s.Namespace, nil)...)
			x.sets[s] = append(x.sets[s], revisionKeys(kind, s.Namespace, []string{revision})...)
			if s.Name != revision {
				x.sets[s] = append(x.sets[s], namedPackagesIn(s.Namespace))
			}
		}
		if len(x.parts) > first {
			grants := r.grants(s)
			isLimited := reachOf(grants, runPodHits(grants), s.Namespace) != inItsOwn
			for i := range x.parts[first:] {
				x.parts[first+i].isLimited = isLimited
			}
		}
	}
	return x
}

// withoutOwn leaves out the objects of providers for Crossplane and its providers, which may change them for their status.
func (x *crossplane) withoutOwn(s Subject, unknown []string) []string {
	if !slices.ContainsFunc(x.parts, func(p crossplanePart) bool { return p.account == s && p.Is != kube.CrossplaneRBACManager }) {
		return unknown
	}
	return slices.DeleteFunc(unknown, func(plural string) bool {
		return slices.ContainsFunc(providedTypes, func(t providedType) bool { return t.kind+"s" == plural })
	})
}

// note adds what follows from the permissions of the part.
func (p *crossplanePart) note(note string) string {
	if p.isLimited {
		return joinNotes(note, "its ServiceAccount may not start pods in its own namespace, so not all of its permissions follow from this")
	}
	return note
}

// crossplaneWay is where one object leads.
type crossplaneWay struct {
	kind, note string
	keys       []string
	named      func(names []string) []string // if set, the keys for a rule that names these objects, or none
	tail       string                        // what the note ends in, after what the ProviderConfigs say, which is the note of an Object
}

// addSteps adds where grants lead through the objects of Crossplane. It returns the types of those that they can write where no
// known part takes them.
func (x *crossplane) addSteps(grants []grant, access *Access, addStep func(proto step, keys ...string)) (unknown []string) {
	writers := configWriters{grants: grants}
	// Only the first step to a ServiceAccount is kept. So of the grants for the objects of a provider, only those with the most
	// login give a step: the note of another one would say less than the subject reaches.
	most := map[string]login{}
	for i := range providedTypes {
		t := &providedTypes[i]
		hits := slices.Concat(t.made(grants), t.changed(grants))
		for j := range hits {
			l, _ := x.loginFor(t, &writers, grants[hits[j].grant].scope())
			if old, isSeen := most[t.provider]; !isSeen || l < old {
				most[t.provider] = l
			}
		}
	}
	add := func(t *storeType, isTaken bool, ways func(isChange bool) []crossplaneWay, isChange bool, provided *providedType) {
		hits, change := t.made(grants), ""
		if isChange {
			hits, change = t.changed(grants), changeNote
		}
		if len(hits) == 0 {
			return
		}
		found := ways(isChange)
		for i := range hits {
			h := &hits[i]
			said := ""
			if provided != nil && isTaken {
				var l login
				if l, said = x.loginFor(provided, &writers, grants[h.grant].scope()); l == loginNone || l != most[provided.provider] {
					continue
				}
			}
			for _, way := range found {
				keys := way.keys
				if way.named != nil {
					keys = way.named(grants[h.grant].rule.ResourceNames)
				}
				addStep(step{kind: way.kind, hit: *h, note: joinNotes(way.note+said, way.tail, change)}, keys...)
			}
			isMeant := slices.Contains(h.resources, t.resource) || slices.Contains(h.apiGroups, t.group)
			if !isTaken && isMeant && grants[h.grant].via == "" { // a group has its own warning
				unknown = append(unknown, t.kind+"s")
			}
		}
	}
	hasCore := slices.ContainsFunc(x.parts, func(p crossplanePart) bool { return p.Is == kube.CrossplaneCore })
	// Whoever can write a package and its runtime config chooses the ServiceAccount of the package.
	configures := false
	for i := range runtimeConfigs {
		configures = configures || len(runtimeConfigs[i].made(grants))+len(runtimeConfigs[i].changed(grants)) > 0
	}
	for _, isChange := range []bool{false, true} {
		for i := range providedTypes {
			t := &providedTypes[i]
			isTaken := slices.ContainsFunc(x.parts, func(p crossplanePart) bool { return p.Is == t.provider })
			add(&t.storeType, isTaken, func(bool) []crossplaneWay { return x.throughProvider(t.provider) }, isChange, t)
		}
		for i := range coreTypes {
			t := &coreTypes[i]
			add(t, hasCore, func(isChange bool) []crossplaneWay { return x.throughCore(t, isChange, configures, access) }, isChange, nil)
		}
	}
	return unknown
}

func (x *crossplane) throughProvider(provider string) []crossplaneWay {
	var ways []crossplaneWay
	for i := range x.parts {
		if p := &x.parts[i]; p.Is == provider {
			ways = append(ways, crossplaneWay{kind: objectStep, tail: p.note(""), keys: []string{p.account.String()}})
		}
	}
	return ways
}

func (x *crossplane) throughCore(t *storeType, isChange, configures bool, access *Access) []crossplaneWay {
	var ways []crossplaneWay
	for i := range x.parts {
		p := &x.parts[i]
		if p.Is != kube.CrossplaneCore {
			continue
		}
		applies := "Crossplane applies what " + withArticle(t.kind) + " describes, with its own permissions; "
		toCore := func(note string) crossplaneWay {
			return crossplaneWay{kind: composeStep, note: p.note(note), keys: []string{p.account.String()}}
		}
		switch {
		case t.group == operateGroup:
			if p.RunsOperations {
				ways = append(ways, toCore(applies+"it takes a function that is installed"))
			}
		case t.resource == "compositionrevisions":
			if !isChange { // what a revision describes cannot change
				ways = append(ways, toCore(applies+"it takes a Composition that this is the newest revision of, and a composite resource that uses it"))
			}
		case t.group == composeGroup:
			ways = append(ways, toCore(applies+compositeUse))
		default:
			ways = append(ways, x.throughPackage(p, t.resource, isChange, configures, access)...)
		}
	}
	return ways
}

// throughPackage are the ways through what decides which packages run, and how.
func (x *crossplane) throughPackage(core *crossplanePart, resource string, isChange, configures bool, access *Access) []crossplaneWay {
	namespace := core.Packages
	way := func(note string, keys ...string) crossplaneWay {
		return crossplaneWay{kind: packageStep, note: note, keys: keys}
	}
	brings := func(note string) crossplaneWay {
		return way(core.note(joinNotes(note, bringsNote)), core.account.String())
	}
	var ways []crossplaneWay
	manager := func(note string) {
		if namespace != "" && x.hasManager {
			ways = append(ways, way(joinNotes(note, managerNote), providerKeys(access)...))
		}
	}
	packages := func(key, note string) { ways = append(ways, way(note, key)) }
	switch resource {
	case "configurations", "providers", "functions":
		manager("")
		packages(namedPackagesIn(namespace), runtimeNote)
		if configures && namespace != "" && resource != "configurations" {
			ways = append(ways, way(configNote+", and the subject can write both", newPodKeys(namespace, access)...))
		}
		return append(ways, brings(""))
	case "locks":
		manager(lockNote)
		return append(ways, brings(lockNote))
	case "configurationrevisions":
		return append(ways, brings("Crossplane installs what the image that a revision names holds"))
	case "imageconfigs":
		manager(imageNote)
		packages(packagesIn(namespace), imageNote+"; up to version 1 it runs as the same ServiceAccount")
		return append(ways, brings(imageNote))
	case "providerrevisions", "functionrevisions":
		if resource == "providerrevisions" {
			manager(revisionNote)
		}
		if !isChange {
			if namespace != "" {
				ways = append(ways, crossplaneWay{kind: packageStep, note: revisionNote + ", as the ServiceAccount that has its name", named: func(names []string) []string {
					return accountKeys(namespace, names)
				}})
			}
			return ways
		}
		kind := strings.TrimSuffix(resource, "revisions")
		ways = append(ways, crossplaneWay{kind: packageStep, note: revisionNote + ", from version 2 also after a change, as the ServiceAccount of the package", named: func(names []string) []string {
			return revisionKeys(kind, namespace, names)
		}})
		// The package writes the runtime config that it names into its revision again, so this holds until then.
		packages(namedPackagesIn(namespace), repointNote)
		if configures && namespace != "" {
			ways = append(ways, way(repointNote+", and the subject can write both", newPodKeys(namespace, access)...))
		}
	case "deploymentruntimeconfigs", "controllerconfigs":
		if isChange && namespace != "" { // a new one does nothing until a package uses it
			ways = append(ways, way(configNote+", if a package uses it", newPodKeys(namespace, access)...))
		}
	}
	return ways
}

// providerKeys are the keys of what every Provider may do.
func providerKeys(access *Access) []string {
	if access != nil && len(access.hits(everyProvider)) > 0 {
		return []string{GoalSecrets, theAccess}
	}
	return []string{GoalSecrets}
}

func withArticle(kind string) string {
	if strings.HasPrefix(kind, "O") {
		return "an " + kind
	}
	return "a " + kind
}
