package audit

import (
	"math/big"
	"slices"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// places are the namespaces that a way can lead to, as the controller of an Argo CD sees them, and what the search is for.
type places struct {
	own          string // the namespace of Argo CD
	namespaces   []placeOfArgoCD
	deploysTo    map[*kube.AppProject]*big.Int // cache of destinationsOf
	isComplete   bool                          // the cluster has no others
	controlsAll  bool                          // the controller may do everything in each namespace
	hasAWSAuth   bool
	access       *Access
	isWriteAsked bool // the access is one that an Application gives directly: to make, change or delete an object
	losesData    bool // the goal is the loss of a claim
}

type placeOfArgoCD struct {
	name                   string
	isControlled           bool // the controller may do everything there
	forbidsHost, hasLabels bool // hasLabels: they are known
	controlKey             string
	podKeys                []string
}

// The bits of a namespace, and those after all namespaces.
const (
	controlBit = iota
	podBit
	bitsOfNamespace
)

const (
	accessBit = iota
	someBit   // control of a namespace that the input may not have
	onNodesBit
	maybeOnNodesBit
	bitsAfter
)

func (r *resolver) placesOf(own string, names []string, controller []grant, access *Access, uses *claimUses) *places {
	l := &places{
		own: own, deploysTo: map[*kube.AppProject]*big.Int{}, isComplete: !r.offline && r.forbidsHostAccess != nil, controlsAll: controls(controller, clusterScope), hasAWSAuth: r.access.setting.hasAWSAuth,
		access: access, losesData: uses != nil,
		isWriteAsked: access != nil && access.Subresource == "" && slices.Contains([]string{"create", "update", "patch", "delete", "deletecollection"}, access.Verb),
	}
	for _, name := range names {
		forbids, hasLabels := r.forbidsHostAccess[name]
		l.namespaces = append(l.namespaces, placeOfArgoCD{
			name: name, isControlled: l.controlsAll || controls(controller, name), forbidsHost: forbids, hasLabels: hasLabels, controlKey: controlOf(name), podKeys: newPodKeys(name, nil),
		})
	}
	return l
}

// controls reports whether grants allow everything in the scope.
func controls(grants []grant, scope string) bool {
	return slices.ContainsFunc(grants, func(g grant) bool {
		return g.isFullWildcard() && (g.scope() == clusterScope || g.scope() == scope)
	})
}

// powersOfProject say what an Application can do in a namespace that its project allows.
type powersOfProject struct {
	control     bool // all of it
	startsPods  bool
	changeLabel bool // and so what Pod Security forbids
	writes      bool // what the access asks for
	awsAuth     bool
}

func (p *powersOfProject) isNone() bool { return !p.control && !p.startsPods && !p.writes }

// reachedBy returns what one project gives that allows all that these do.
func (l *places) reachedBy(projects ...*kube.AppProject) reached {
	kinds, isHere, hasPatterns := kube.Kinds{}, false, false
	for _, p := range projects {
		_, patterns := p.Namespaces()
		kinds, isHere, hasPatterns = kinds.With(p.Allows()), isHere || p.DeploysHere(), hasPatterns || patterns
	}
	allowsAsked := func(isCluster bool) bool {
		return l.isWriteAsked && slices.ContainsFunc(projects, func(p *kube.AppProject) bool { return p.AllowsResource(l.access.Group, l.access.Resource, isCluster) })
	}
	switch {
	case !isHere:
		return reached{}
	case kinds.Cluster || l.losesData && kinds.Namespaces: // without a namespace, so in none that a project could forbid
		return reached{isAll: true}
	}
	var out reached
	isAsked := l.isWriteAsked && l.access.Namespace == "" && allowsAsked(true)
	if isAsked {
		if !l.controlsAll {
			return reached{isAll: true}
		}
		l.set(&out.bits, accessBit)
	}
	powers := powersOfProject{
		control:    kinds.Bindings || l.losesData && (kinds.Pods || kinds.Claims),
		startsPods: kinds.Bindings || kinds.Pods, changeLabel: kinds.Bindings || kinds.Namespaces,
		writes: l.isWriteAsked && !l.access.clusterScoped && allowsAsked(false), awsAuth: kinds.ConfigMaps && l.hasAWSAuth,
	}
	for i := range l.namespaces {
		namespace := l.namespaces[i].name
		if !slices.ContainsFunc(projects, func(p *kube.AppProject) bool { return l.destinationsOf(p).Bit(i) != 0 }) {
			continue
		}
		// The settings of Argo CD are in its own namespace, and so is a pod with its ServiceAccount.
		if namespace == l.own && kinds.Any || !l.addNamespace(&out.bits, i, powers) {
			return reached{isAll: true}
		}
	}
	if hasPatterns && (kinds.Namespaces || !l.isComplete) && !l.addOther(&out.bits, powers) {
		return reached{isAll: true}
	}
	return out
}

// destinationsOf returns a bit for every namespace that the project deploys to.
func (l *places) destinationsOf(p *kube.AppProject) *big.Int {
	bits := l.deploysTo[p]
	if bits == nil {
		bits = &big.Int{}
		for i := range l.namespaces {
			if p.DeploysTo(l.namespaces[i].name) {
				bits.SetBit(bits, i, 1)
			}
		}
		l.deploysTo[p] = bits
	}
	return bits
}

func (l *places) set(bits *big.Int, bit int) {
	bits.SetBit(bits, len(l.namespaces)*bitsOfNamespace+bit, 1)
}

// addNamespace adds what the powers give in that namespace. It returns false if the controller does not control it: nobody says then
// what an Application can do there, so all that the controller may do counts.
func (l *places) addNamespace(bits *big.Int, i int, powers powersOfProject) bool {
	n := &l.namespaces[i]
	isAWSAuth := powers.awsAuth && n.name == systemNamespace
	if powers.isNone() && !isAWSAuth {
		return true
	}
	if !n.isControlled {
		return false
	}
	if powers.control || isAWSAuth {
		bits.SetBit(bits, i*bitsOfNamespace+controlBit, 1)
		l.set(bits, someBit)
	}
	if powers.writes && (l.access.Namespace == "" || l.access.Namespace == n.name) || powers.startsPods && l.access != nil && l.access.isMountedIn(n.name) {
		l.set(bits, accessBit)
	}
	if !powers.startsPods {
		return true
	}
	bits.SetBit(bits, i*bitsOfNamespace+podBit, 1)
	switch {
	case powers.changeLabel || n.hasLabels && !n.forbidsHost:
		l.set(bits, onNodesBit)
	case !n.hasLabels:
		l.set(bits, maybeOnNodesBit)
	}
	return true
}

// addOther adds what the powers give in a namespace that the input does not have, because it is not known or not there yet. It returns
// false as addNamespace does.
func (l *places) addOther(bits *big.Int, powers powersOfProject) bool {
	if powers.isNone() {
		return true
	}
	if !l.controlsAll {
		return false
	}
	if powers.control {
		l.set(bits, someBit)
	}
	if powers.writes && l.access.Namespace == "" {
		l.set(bits, accessBit)
	}
	switch {
	case !powers.startsPods:
	case powers.changeLabel:
		l.set(bits, onNodesBit)
	default:
		l.set(bits, maybeOnNodesBit)
	}
	return true
}

// keys returns where the bits lead.
func (l *places) keys(bits *big.Int) []string {
	var keys []string
	for i := range l.namespaces {
		if bits.Bit(i*bitsOfNamespace+controlBit) != 0 {
			keys = append(keys, l.namespaces[i].controlKey)
		}
		if bits.Bit(i*bitsOfNamespace+podBit) != 0 {
			keys = append(keys, l.namespaces[i].podKeys...)
		}
	}
	after := [bitsAfter]string{accessBit: theAccess, someBit: controlOf(someNamespace), onNodesBit: onNodes, maybeOnNodesBit: maybeOnNodes}
	for i, key := range after {
		if bits.Bit(len(l.namespaces)*bitsOfNamespace+i) != 0 {
			keys = append(keys, key)
		}
	}
	return keys
}
