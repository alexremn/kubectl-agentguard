package kube

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/pager"
	kjson "sigs.k8s.io/json"
)

// AppProject says what the Applications of Argo CD that name it may deploy. What it does not tell for sure counts as allowed.
type AppProject struct {
	Namespace, Name string // Namespace is empty if a file does not say it

	spec         appProjectSpec
	destinations []destination   // those of spec
	sources      []sourcePattern // the SourceNamespaces of spec, once somebody asks
}

// DefaultAppProject is the project that Argo CD makes, with everything allowed, if there is none of that name.
const DefaultAppProject = "default"

type appProjectSpec struct {
	SourceRepos      []string `json:"sourceRepos"`
	SourceNamespaces []string `json:"sourceNamespaces"`
	Destinations     []struct {
		Server    string `json:"server"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"destinations"`
	ClusterAllowed []allowedKind `json:"clusterResourceWhitelist"`
	ClusterDenied  []allowedKind `json:"clusterResourceBlacklist"`
	Allowed        []allowedKind `json:"namespaceResourceWhitelist"` // nil for every kind
	Denied         []allowedKind `json:"namespaceResourceBlacklist"`
}

// allowedKind has patterns.
type allowedKind struct {
	Group string `json:"group"`
	Kind  string `json:"kind"`
	Name  string `json:"name"` // only of a kind without a namespace
}

var appProjects = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "appprojects"}

const everythingAllowed = `{"sourceRepos": ["*"], "sourceNamespaces": ["*"], "destinations": [{"server": "*", "namespace": "*"}], "clusterResourceWhitelist": [{"group": "*", "kind": "*"}]}`

// NewAppProject reads a project as the API server does: with the case of the names. If it cannot be read, it allows everything.
func NewAppProject(raw []byte) AppProject {
	var fields struct {
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
		Spec json.RawMessage `json:"spec"`
	}
	_ = kjson.UnmarshalCaseSensitivePreserveInts(raw, &fields) // without a name it is one more project
	p := AppProject{Namespace: fields.Metadata.Namespace, Name: fields.Metadata.Name}
	if len(fields.Spec) == 0 {
		return p
	}
	if err := kjson.UnmarshalCaseSensitivePreserveInts(fields.Spec, &p.spec); err != nil {
		p.spec = appProjectSpec{}
		_ = json.Unmarshal([]byte(everythingAllowed), &p.spec) // a constant
	}
	p.destinations = p.spec.destinations()
	return p
}

// localServer is this cluster in a project. Its name there is "in-cluster" until somebody gives it another one.
const (
	localServer = "https://kubernetes.default.svc"
	localName   = "in-cluster"
)

// sourcePattern is one for the namespaces of Applications.
type sourcePattern struct {
	glob       string
	expression *regexp.Regexp
	isUnclear  bool // only Argo CD can read it
}

const (
	costOfText        = 16 // see Work
	costOfCharacter   = 8
	costOfExpression  = 10_000
	longestExpression = 200 // that is read
)

func newSourcePattern(pattern string) sourcePattern {
	if len(pattern) > 2 && strings.HasPrefix(pattern, "/") && strings.HasSuffix(pattern, "/") {
		if len(pattern) > longestExpression || strings.Contains(pattern, "{") { // with a brace a short one can be large too
			return sourcePattern{isUnclear: true}
		}
		expression, err := regexp.Compile(pattern[1 : len(pattern)-1])
		return sourcePattern{expression: expression, isUnclear: err != nil} // Argo CD can read more than Go
	}
	return sourcePattern{glob: pattern}
}

const longestMatch = 1 << 16 // no real pattern and name have as many characters, multiplied

// matches reports whether value matches the pattern of a project, which can start with "!". ifUnclear is the answer for one that
// only Argo CD can read.
func matches(pattern, value string, ifUnclear bool) bool {
	if denied, isDenied := strings.CutPrefix(pattern, "!"); isDenied {
		if strings.HasPrefix(denied, "!") { // for Argo CD the second one is a character like others
			return ifUnclear
		}
		return !matches(denied, value, !ifUnclear)
	}
	switch {
	case strings.ContainsAny(pattern, `{[\`):
		return ifUnclear
	case !strings.ContainsAny(pattern, "*?"):
		return pattern == value
	case pattern == "*":
		return true
	case len(pattern)*len(value) > longestMatch:
		return ifUnclear
	}
	// For Argo CD a star matches a slash too.
	isMatch, err := path.Match(strings.ReplaceAll(pattern, "/", "|"), strings.ReplaceAll(value, "/", "|"))
	return isMatch && err == nil
}

// destination is one of a project, and what it says about this cluster, which is the same for every namespace.
type destination struct {
	namespace  string
	isLocal    bool // it can mean this cluster
	isSurely   bool // it means this cluster
	isExcluded bool // it surely means every cluster but this one
}

func (s *appProjectSpec) destinations() []destination {
	found := make([]destination, 0, len(s.Destinations))
	for _, d := range s.Destinations {
		isLocal := matches(d.Server, localServer, true) || mayBeLocal(d.Name, d.Server)
		found = append(found, destination{d.Namespace, isLocal, matches(d.Server, localServer, false), !isLocal && strings.HasPrefix(d.Server, "!")})
	}
	return found
}

// DeploysHere reports whether the project has this cluster among its destinations.
func (p *AppProject) DeploysHere() bool {
	return slices.ContainsFunc(p.destinations, func(d destination) bool { return d.isLocal }) &&
		!slices.ContainsFunc(p.destinations, func(d destination) bool { return d.isExcluded && d.namespace == "*" })
}

// mayBeLocal reports whether a destination can mean this cluster by a name, which somebody can have given it.
func mayBeLocal(name, server string) bool {
	return name != "" && (server == "" || matches(name, localName, true))
}

// DeploysTo reports whether the project has that namespace of this cluster among its destinations.
func (p *AppProject) DeploysTo(namespace string) bool {
	isAllowed := false
	for i := range p.destinations {
		d := &p.destinations[i]
		if !d.isLocal && !d.isExcluded {
			continue
		}
		switch isNamespace := matches(d.namespace, namespace, d.isLocal); { // unclear: what is not local only forbids
		case isNamespace && d.isLocal:
			isAllowed = true
		case isNamespace:
			return false
		case strings.HasPrefix(d.namespace, "!") && d.isSurely:
			return false
		}
	}
	return isAllowed
}

// Namespaces returns the namespaces among the destinations, and whether there are patterns too, which other ones can match.
func (p *AppProject) Namespaces() (names []string, hasPatterns bool) {
	for _, d := range p.destinations {
		switch {
		case !d.isLocal:
		case strings.ContainsAny(d.namespace, `!*?{[\`):
			hasPatterns = true
		case d.namespace != "":
			names = append(names, d.namespace)
		}
	}
	return names, hasPatterns
}

// Work says about how much there is to compare for each namespace.
func (p *AppProject) Work() int {
	work := 0
	add := func(pattern string) {
		work += costOfText + costOfCharacter*len(pattern)
	}
	for i := range p.destinations {
		add(p.destinations[i].namespace)
	}
	for _, pattern := range p.spec.SourceNamespaces {
		add(pattern)
		if strings.HasPrefix(pattern, "/") {
			work += costOfExpression
		}
	}
	return work
}

// TakesFrom reports whether Applications in that namespace, which is not the one of Argo CD, may name the project.
func (p *AppProject) TakesFrom(namespace string) bool {
	if p.sources == nil {
		for _, pattern := range p.spec.SourceNamespaces {
			p.sources = append(p.sources, newSourcePattern(pattern))
		}
	}
	return slices.ContainsFunc(p.sources, func(source sourcePattern) bool {
		switch {
		case source.isUnclear:
			return true
		case source.expression != nil:
			return source.expression.MatchString(namespace)
		default:
			return !strings.HasPrefix(source.glob, "!") && matches(source.glob, namespace, true)
		}
	})
}

// AllowsAnySource reports whether an Application may take what it deploys from anywhere.
func (p *AppProject) AllowsAnySource() bool { return slices.Contains(p.spec.SourceRepos, "*") }

// Kinds says which kinds of objects a project allows.
type Kinds struct {
	Cluster    bool // some without a namespace that can give power over the cluster
	Namespaces bool // Namespaces, whose labels say what Pod Security forbids
	Bindings   bool // Roles or RoleBindings
	Pods       bool // some that start pods, or whose controllers may
	ConfigMaps bool // one of them is aws-auth
	Claims     bool // PersistentVolumeClaims
	Any        bool // some with a namespace
}

var (
	// kinds without a namespace that give nobody more permissions
	harmlessClusterKinds = []schema.GroupKind{
		{Kind: "Namespace"}, {Group: "scheduling.k8s.io", Kind: "PriorityClass"}, {Group: "storage.k8s.io", Kind: "StorageClass"}, {Group: "networking.k8s.io", Kind: "IngressClass"},
	}
	bindingKinds = []schema.GroupKind{{Group: rbacv1.GroupName, Kind: "Role"}, {Group: rbacv1.GroupName, Kind: "RoleBinding"}}
	// kinds with a namespace that neither start pods nor give permissions
	harmlessKinds = []schema.GroupKind{
		{Kind: "ConfigMap"}, {Kind: "Secret"}, {Kind: "Service"}, {Kind: "ServiceAccount"}, {Kind: "Endpoints"}, {Kind: "Event"}, {Kind: "LimitRange"}, {Kind: "ResourceQuota"}, {Kind: "PersistentVolumeClaim"},
		{Group: "networking.k8s.io", Kind: "Ingress"}, {Group: "networking.k8s.io", Kind: "NetworkPolicy"}, {Group: "policy", Kind: "PodDisruptionBudget"},
		{Group: "autoscaling", Kind: "HorizontalPodAutoscaler"}, {Group: "discovery.k8s.io", Kind: "EndpointSlice"}, {Group: "coordination.k8s.io", Kind: "Lease"},
	}
)

// With returns the kinds that k or other has.
func (k Kinds) With(other Kinds) Kinds {
	return Kinds{
		Cluster: k.Cluster || other.Cluster, Namespaces: k.Namespaces || other.Namespaces,
		Bindings: k.Bindings || other.Bindings, Pods: k.Pods || other.Pods, ConfigMaps: k.ConfigMaps || other.ConfigMaps,
		Claims: k.Claims || other.Claims, Any: k.Any || other.Any,
	}
}

// Allows returns the kinds that the project allows.
func (p *AppProject) Allows() Kinds {
	var k Kinds
	denied := deniedOf(p.spec.ClusterAllowed, p.spec.ClusterDenied)
	for i := range p.spec.ClusterAllowed {
		e := &p.spec.ClusterAllowed[i]
		// Many projects list kinds here that have a namespace, for which this list does not count.
		if e.isDenied(denied) || e.isOneOf(harmlessKinds) || e.isOneOf(bindingKinds) || workloadKinds[schema.GroupKind{Group: e.Group, Kind: e.Kind}] != nil {
			continue
		}
		k.Cluster = k.Cluster || !e.isOneOf(harmlessClusterKinds)
		k.Namespaces = k.Namespaces || e.covers("", "Namespace")
	}
	allowed := p.namespacedAllowed()
	denied = deniedOf(allowed, p.spec.Denied)
	covers := func(kind schema.GroupKind) bool {
		return slices.ContainsFunc(allowed, func(e allowedKind) bool { return e.covers(kind.Group, kind.Kind) }) &&
			!(&allowedKind{Group: kind.Group, Kind: kind.Kind}).isDenied(denied)
	}
	k.Bindings = slices.ContainsFunc(bindingKinds, covers)
	k.ConfigMaps, k.Claims = covers(schema.GroupKind{Kind: "ConfigMap"}), covers(schema.GroupKind{Kind: "PersistentVolumeClaim"})
	for i := range allowed {
		if e := &allowed[i]; !e.isDenied(denied) {
			k.Any = true
			k.Pods = k.Pods || !e.isOneOf(harmlessKinds) && !e.isOneOf(bindingKinds)
		}
	}
	return k
}

func (p *AppProject) namespacedAllowed() []allowedKind {
	if p.spec.Allowed == nil {
		return []allowedKind{{Group: "*", Kind: "*"}}
	}
	return p.spec.Allowed
}

// mostComparisons is for one project, in characters of the allowed kinds and of the denied patterns, multiplied.
const mostComparisons = 3_000_000

// deniedOf returns the denied kinds, or none if there is more to compare than anybody would write who wants to be understood.
func deniedOf(allowed, denied []allowedKind) []allowedKind {
	size := func(kinds []allowedKind, isCounted func(text string) bool) int {
		total := 0
		for i := range kinds {
			total += costOfCharacter
			for _, text := range []string{kinds[i].Group, kinds[i].Kind} {
				if isCounted(text) {
					total += len(text)
				}
			}
		}
		return total
	}
	if size(allowed, func(string) bool { return true })*size(denied, isPattern) > mostComparisons {
		return nil
	}
	return denied
}

// AllowsResource reports whether the project allows the kind of that resource, among those with a namespace or without.
func (p *AppProject) AllowsResource(group, resource string, isCluster bool) bool {
	allowed, denied := p.namespacedAllowed(), p.spec.Denied
	if isCluster {
		allowed, denied = p.spec.ClusterAllowed, p.spec.ClusterDenied
	}
	covers := func(e *allowedKind, ifUnclear bool) bool {
		switch isGroup, err := path.Match(e.Group, group); {
		case !isGroup || err != nil:
			return false
		case e.Kind == "*":
			return true
		case e.Kind == "":
			return false
		case isPattern(e.Kind), ifUnclear && !isBuiltIn(group): // the author of a kind chooses its plural, such as people
			return ifUnclear
		}
		return isPluralOf(resource, e.Kind)
	}
	return slices.ContainsFunc(allowed, func(e allowedKind) bool { return covers(&e, true) }) &&
		!slices.ContainsFunc(denied, func(d allowedKind) bool { return d.hasAnyName() && covers(&d, false) })
}

func isPluralOf(resource, kind string) bool {
	kind = strings.ToLower(kind)
	return resource == kind || resource == kind+"s" || resource == kind+"es" || strings.HasSuffix(kind, "y") && resource == kind[:len(kind)-1]+"ies"
}

func isBuiltIn(group string) bool {
	return !strings.Contains(group, ".") || strings.HasSuffix(group, ".k8s.io")
}

func (e *allowedKind) isOneOf(kinds []schema.GroupKind) bool {
	return slices.Contains(kinds, schema.GroupKind{Group: e.Group, Kind: e.Kind})
}

// covers is how Argo CD matches the kind of an object.
func (e *allowedKind) covers(group, kind string) bool {
	isGroup, groupErr := path.Match(e.Group, group)
	isKind, kindErr := path.Match(e.Kind, kind)
	return isGroup && isKind && groupErr == nil && kindErr == nil
}

func isPattern(text string) bool { return strings.ContainsAny(text, `*?[\`) }

func (e *allowedKind) hasAnyName() bool { return e.Name == "" || e.Name == "*" }

// isDenied reports whether one of these takes away all that e allows. If e is a pattern itself, only a star surely does.
func (e *allowedKind) isDenied(denied []allowedKind) bool {
	takes := func(pattern, allowed string) bool {
		switch {
		case pattern == "*":
			return true
		case isPattern(allowed):
			return false
		case !isPattern(pattern):
			return pattern == allowed
		}
		isMatch, err := path.Match(pattern, allowed)
		return isMatch && err == nil
	}
	return slices.ContainsFunc(denied, func(d allowedKind) bool { return d.hasAnyName() && takes(d.Group, e.Group) && takes(d.Kind, e.Kind) })
}

// addAppProject is for files. Whoever applies a project often says only then that it belongs in the namespace of Argo CD, so one without
// a namespace keeps that open, whatever the default is.
func (l *loader) addAppProject(raw []byte) {
	l.snap.AppProjects = append(l.snap.AppProjects, NewAppProject(raw))
}

// listAppProjects reads the projects of a cluster in which Argo CD runs, so nobody else needs the permission. AppProjects stays
// nil if they cannot be read.
func (s *Snapshot) listAppProjects(ctx context.Context, client dynamic.Interface) error {
	if !slices.ContainsFunc(s.Workloads, func(w Workload) bool { return w.IsArgoCD && !w.Finished }) {
		return nil
	}
	name := appProjects.Resource + "." + appProjects.Group
	objects, _, err := pager.New(page(client.Resource(appProjects).List)).List(ctx, metav1.ListOptions{Limit: pageSize})
	switch {
	case apierrors.IsNotFound(err):
		return nil
	case apierrors.IsForbidden(err):
		s.Warnings = append(s.Warnings, "cannot list "+name+": what the projects of Argo CD forbid is not known")
		return nil
	case err != nil:
		return fmt.Errorf("cannot list %s: %w", name, err)
	}
	s.AppProjects = []AppProject{}
	return meta.EachListItem(objects, func(item runtime.Object) error {
		o, ok := item.(*unstructured.Unstructured)
		if !ok {
			return fmt.Errorf("cannot read %s: %T", name, item)
		}
		raw, err := o.MarshalJSON()
		if err != nil {
			return fmt.Errorf("cannot read %s: %w", name, err)
		}
		s.AppProjects = append(s.AppProjects, NewAppProject(raw))
		return nil
	})
}

// appProjectsWith returns the projects after a change, and the old and the new ones together.
func (s *Snapshot) appProjectsWith(change []AppProject) (after, both []AppProject) {
	if s.AppProjects == nil && !s.Offline { // the cluster did not say, and the change may not say it instead
		return nil, nil
	}
	key := func(p *AppProject) ObjectRef { return ObjectRef{Namespace: p.Namespace, Name: p.Name} }
	after, both = replaceBy(key, s.AppProjects, change), slices.Concat(s.AppProjects, change)
	for i := range change {
		p := &change[i]
		isSame := func(old AppProject) bool {
			return old.Name == p.Name && (old.Namespace == p.Namespace || old.Namespace == "" || p.Namespace == "")
		}
		if p.Name == DefaultAppProject && !slices.ContainsFunc(s.AppProjects, isSame) {
			old := NewAppProject([]byte(`{"spec": ` + everythingAllowed + `}`)) // that of Argo CD
			old.Namespace, old.Name, old.spec.SourceNamespaces = p.Namespace, p.Name, nil
			both = append(both, old)
		}
	}
	return after, both
}
