package audit

import (
	"fmt"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

const (
	kindRole        = "Role"
	kindClusterRole = "ClusterRole"
)

// roleDefinition is a Role or ClusterRole, or the union of its definitions when the files define it more than once.
type roleDefinition struct {
	definitions int
	rules       []rbacv1.PolicyRule
	labels      []labels.Set
	aggregates  []labels.Selector
}

// roleIndex finds the rules behind a roleRef.
type roleIndex struct {
	offline  bool
	roles    map[kube.ObjectRef]*roleDefinition
	resolved map[kube.ObjectRef][]rbacv1.PolicyRule // cache of resolve
	warnings []string
}

func newRoleIndex(snap *kube.Snapshot) (*roleIndex, error) {
	index := &roleIndex{offline: snap.Offline, roles: map[kube.ObjectRef]*roleDefinition{}, resolved: map[kube.ObjectRef][]rbacv1.PolicyRule{}}
	for i := range snap.Roles {
		role := &snap.Roles[i]
		index.add(kube.ObjectRef{Kind: kindRole, Namespace: role.Namespace, Name: role.Name}, role.Rules, nil, nil)
	}
	for i := range snap.ClusterRoles {
		index.addClusterRole(&snap.ClusterRoles[i])
	}
	index.warnAboutDuplicates(snap.Sources)
	if snap.Offline {
		if err := index.addBuiltins(); err != nil {
			return nil, err
		}
	}
	return index, nil
}

func (x *roleIndex) add(ref kube.ObjectRef, rules []rbacv1.PolicyRule, own labels.Set, aggregates []labels.Selector) {
	def := x.roles[ref]
	if def == nil {
		def = &roleDefinition{}
		x.roles[ref] = def
	}
	def.definitions++
	def.rules = append(def.rules, rules...)
	def.labels = append(def.labels, own)
	def.aggregates = append(def.aggregates, aggregates...)
}

func (x *roleIndex) addClusterRole(role *rbacv1.ClusterRole) {
	var aggregates []labels.Selector
	if role.AggregationRule != nil {
		for i := range role.AggregationRule.ClusterRoleSelectors {
			selector, err := metav1.LabelSelectorAsSelector(&role.AggregationRule.ClusterRoleSelectors[i])
			if err != nil {
				x.warnings = append(x.warnings, fmt.Sprintf("ClusterRole %s has an invalid aggregationRule selector, which is ignored: %v", role.Name, err))
				continue
			}
			aggregates = append(aggregates, selector)
		}
	}
	x.add(kube.ObjectRef{Kind: kindClusterRole, Name: role.Name}, role.Rules, role.Labels, aggregates)
}

// addBuiltins adds the default ClusterRoles, also to a definition of the same name in the files: the API server puts
// missing default permissions back at every start, so a manifest cannot shrink cluster-admin, admin, edit or view.
func (x *roleIndex) addBuiltins() error {
	builtins, err := builtinClusterRoles()
	if err != nil {
		return err
	}
	for i := range builtins {
		x.addClusterRole(&builtins[i])
	}
	return nil
}

func (x *roleIndex) warnAboutDuplicates(sources map[kube.ObjectRef]kube.Source) {
	for ref, def := range x.roles {
		if def.definitions == 1 {
			continue
		}
		first := ""
		if source, ok := sources[ref]; ok {
			first = fmt.Sprintf(" (first at %s:%d)", source.File, source.Line)
		}
		x.warnings = append(x.warnings, fmt.Sprintf("%s is defined %d times%s: the rules of all definitions are combined", ref, def.definitions, first))
	}
}

// resolve returns the rules of a role, including those it aggregates from other ClusterRoles.
func (x *roleIndex) resolve(ref kube.ObjectRef) ([]rbacv1.PolicyRule, bool) {
	if x.roles[ref] == nil {
		return nil, false
	}
	if rules, ok := x.resolved[ref]; ok {
		return rules, true
	}
	var rules []rbacv1.PolicyRule
	visited := map[kube.ObjectRef]bool{}
	var collect func(kube.ObjectRef)
	collect = func(ref kube.ObjectRef) {
		if visited[ref] {
			return
		}
		visited[ref] = true
		def := x.roles[ref]
		rules = append(rules, def.rules...)
		if len(def.aggregates) == 0 {
			return
		}
		found := false
		for other, candidate := range x.roles {
			if other.Kind == kindClusterRole && candidate.matchesAny(def.aggregates) {
				found = found || other != ref
				collect(other)
			}
		}
		if x.offline && !found { // a cluster has filled in the rules
			x.warnings = append(x.warnings, fmt.Sprintf("%s aggregates the ClusterRoles that match %s, and none was found: its grants are unknown",
				strings.Replace(ref.String(), "/", " ", 1), joinSelectors(def.aggregates)))
		}
	}
	collect(ref)
	x.resolved[ref] = normalizeRules(rules)
	return x.resolved[ref], true
}

func joinSelectors(selectors []labels.Selector) string {
	out := make([]string, 0, len(selectors))
	for _, s := range selectors {
		out = append(out, s.String())
	}
	return strings.Join(sortedUnique(out), " or ")
}

// matchesAny reports whether one of the selectors can match the role. With more than one definition it is not known which
// labels the role ends up with, so each requirement of a selector may be met by another definition.
func (d *roleDefinition) matchesAny(selectors []labels.Selector) bool {
	isMet := func(r labels.Requirement) bool {
		return slices.ContainsFunc(d.labels, func(l labels.Set) bool { return r.Matches(l) })
	}
	return slices.ContainsFunc(selectors, func(s labels.Selector) bool {
		requirements, selectable := s.Requirements()
		return selectable && !slices.ContainsFunc(requirements, func(r labels.Requirement) bool { return !isMet(r) })
	})
}
