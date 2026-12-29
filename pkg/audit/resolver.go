package audit

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

const (
	kindRoleBinding        = "RoleBinding"
	kindClusterRoleBinding = "ClusterRoleBinding"
)

// Groups that the API server adds to every identity of a kind.
const (
	groupServiceAccounts = "system:serviceaccounts"
	groupAuthenticated   = "system:authenticated"
	groupUnauthenticated = "system:unauthenticated"
	groupMasters         = "system:masters"
	userAnonymous        = "system:anonymous"
)

const clusterAdmin = "cluster-admin"

// resolver answers what each subject of a snapshot holds and where it runs.
type resolver struct {
	offline   bool
	subjects  []Subject // the universe, sorted
	bindings  map[Subject][]*binding
	accounts  map[Subject][]*corev1.ServiceAccount
	workloads map[Subject][]*kube.Workload
	running   map[Subject][]*kube.Workload // those of workloads that have not finished
	sources   map[kube.ObjectRef]kube.Source

	forbidsHostAccess map[string]bool // see kube.Snapshot
	namespacesListed  bool            // see kube.Snapshot
	volumes           *kube.Volumes
	projects          []kube.AppProject
	providerConfigs   map[string][]kube.ProviderConfig
	custom            []CustomRule

	iam        map[Subject][]eks.Violation   // what AG007 reports on whom
	admin      map[Subject][]eks.Violation   // what AG009 reports on whom
	adminRoles map[*eks.Role][]eks.Violation // what CheckAdmin finds in the policies of a role itself
	powers     map[Subject]powers            // cache of powersOf
	targets    map[string][]target           // cache of targetsIn
	placeIDs   map[string]int                // see placeID
	gains      map[[2]string]gain            // cache of gainIn, by scope and holdings
	highest    map[string]Severity           // cache of highestIn
	byScope    map[string][]Subject          // the ServiceAccounts of a namespace, and all of them under clusterScope
	warnings   []string

	access clusterAccess // see addClusterAccess: empty unless paths asked for it
}

// binding is a RoleBinding or ClusterRoleBinding with the rules of its role.
type binding struct {
	ref       kube.ObjectRef
	namespace string // "" for a ClusterRoleBinding
	bootstrap bool   // labelled as a default binding of Kubernetes
	role      kube.ObjectRef
	rules     []rbacv1.PolicyRule
}

// newResolver indexes snap. The ServiceAccounts of iam's Pod Identity associations are subjects too. iam may be nil.
func newResolver(snap *kube.Snapshot, iam *eks.Inventory, custom ...CustomRule) (*resolver, error) {
	roles, err := newRoleIndex(snap)
	if err != nil {
		return nil, err
	}
	r := &resolver{
		offline:  snap.Offline,
		custom:   custom,
		bindings: map[Subject][]*binding{}, accounts: map[Subject][]*corev1.ServiceAccount{}, workloads: map[Subject][]*kube.Workload{}, running: map[Subject][]*kube.Workload{},
		sources: snap.Sources, forbidsHostAccess: snap.ForbidsHostAccess, namespacesListed: snap.NamespacesListed, volumes: snap.Volumes, projects: snap.AppProjects, providerConfigs: snap.ProviderConfigs, powers: map[Subject]powers{}, targets: map[string][]target{}, placeIDs: map[string]int{}, gains: map[[2]string]gain{}, highest: map[string]Severity{}, byScope: map[string][]Subject{},
	}
	universe := map[Subject]bool{}
	for i := range snap.ServiceAccounts {
		sa := &snap.ServiceAccounts[i]
		subject := Subject{Kind: KindServiceAccount, Namespace: sa.Namespace, Name: sa.Name}
		r.accounts[subject] = append(r.accounts[subject], sa)
		universe[subject] = true
	}
	if iam != nil {
		for i := range iam.Associations {
			if subject, ok := associatedAccount(&iam.Associations[i]); ok {
				universe[subject] = true
			}
		}
	}
	for i := range snap.Workloads {
		w := &snap.Workloads[i]
		subject := Subject{Kind: KindServiceAccount, Namespace: w.Ref.Namespace, Name: w.ServiceAccount}
		r.workloads[subject] = append(r.workloads[subject], w)
		if !w.Finished {
			r.running[subject] = append(r.running[subject], w)
		}
		if _, isValid := newServiceAccount(subject.Namespace, subject.Name); isValid { // also without a manifest of its own
			universe[subject] = true
		}
	}
	for i := range snap.RoleBindings {
		b := &snap.RoleBindings[i]
		r.addBinding(roles, kube.ObjectRef{Kind: kindRoleBinding, Namespace: b.Namespace, Name: b.Name}, b.Labels, b.RoleRef, b.Subjects)
	}
	for i := range snap.ClusterRoleBindings {
		b := &snap.ClusterRoleBindings[i]
		r.addBinding(roles, kube.ObjectRef{Kind: kindClusterRoleBinding, Name: b.Name}, b.Labels, b.RoleRef, b.Subjects)
	}
	for subject := range r.bindings {
		universe[subject] = true
	}
	r.subjects = slices.SortedFunc(maps.Keys(universe), compareSubjects)
	for _, s := range r.subjects {
		if s.Kind == KindServiceAccount {
			r.byScope[s.Namespace] = append(r.byScope[s.Namespace], s)
			r.byScope[clusterScope] = append(r.byScope[clusterScope], s)
		}
	}
	r.warnings = append(r.warnings, roles.warnings...)
	r.iam, r.admin = r.iamViolations(iam), r.adminViolations(iam)
	return r, nil
}

func (r *resolver) addBinding(roles *roleIndex, ref kube.ObjectRef, labels map[string]string, roleRef rbacv1.RoleRef, subjects []rbacv1.Subject) {
	b := &binding{
		ref: ref, namespace: ref.Namespace, bootstrap: labels["kubernetes.io/bootstrapping"] == "rbac-defaults",
		role: kube.ObjectRef{Kind: roleRef.Kind, Name: roleRef.Name},
	}
	if roleRef.Kind == kindRole {
		b.role.Namespace = ref.Namespace
	}
	name := strings.TrimPrefix(ref.String(), ref.Kind+"/")
	var found bool
	if b.rules, found = roles.resolve(b.role); !found {
		r.warnings = append(r.warnings, fmt.Sprintf("%s %s references %s %s, which was not found: its grants are unknown",
			ref.Kind, name, roleRef.Kind, roleRef.Name))
	}
	for _, s := range subjects {
		subject, problem := normalizeSubject(s, ref.Namespace)
		if problem != "" {
			r.warnings = append(r.warnings, fmt.Sprintf("%s %s names %s: subject ignored", ref.Kind, name, problem))
			continue
		}
		if b.isDefaultMastersBinding() && subject == (Subject{Kind: KindGroup, Name: groupMasters}) {
			continue
		}
		if !slices.Contains(r.bindings[subject], b) { // one binding may name a subject twice
			r.bindings[subject] = append(r.bindings[subject], b)
		}
	}
}

// isDefaultMastersBinding recognizes the binding that gives system:masters its power in every cluster.
func (b *binding) isDefaultMastersBinding() bool {
	return b.ref == kube.ObjectRef{Kind: kindClusterRoleBinding, Name: clusterAdmin} && b.isToClusterAdmin()
}

func (b *binding) isToClusterAdmin() bool {
	return b.role == kube.ObjectRef{Kind: kindClusterRole, Name: clusterAdmin}
}

// normalizeSubject gives every identity one form, the way the API server compares them. A non-empty problem says why
// the API server would never match s.
func normalizeSubject(s rbacv1.Subject, bindingNamespace string) (subject Subject, problem string) {
	switch s.Kind {
	case rbacv1.ServiceAccountKind:
		namespace := cmp.Or(s.Namespace, bindingNamespace)
		if namespace == "" {
			return Subject{}, fmt.Sprintf("ServiceAccount %q without a namespace", s.Name)
		}
		subject, ok := newServiceAccount(namespace, s.Name)
		if !ok {
			return Subject{}, fmt.Sprintf("ServiceAccount %q in namespace %q, which is not a valid name", s.Name, namespace)
		}
		return subject, ""
	case rbacv1.UserKind:
		if subject, ok := serviceAccountFromUsername(s.Name); ok {
			return subject, ""
		}
		return Subject{Kind: KindUser, Name: s.Name}, ""
	case rbacv1.GroupKind:
		return Subject{Kind: KindGroup, Name: s.Name}, ""
	default:
		return Subject{}, fmt.Sprintf("%q of unknown kind %q", s.Name, s.Kind)
	}
}

func (r *resolver) has(subject Subject) bool {
	_, found := slices.BinarySearchFunc(r.subjects, subject, compareSubjects)
	return found
}

// grants returns everything subject holds: directGrants and inheritedGrants, sorted together.
func (r *resolver) grants(subject Subject) []grant {
	all := slices.Concat(r.directGrants(subject), r.inheritedGrants(subject), r.access.grants[subject])
	slices.SortFunc(all, compareGrants)
	return all
}

// directGrants returns the grants of the bindings that name subject.
func (r *resolver) directGrants(subject Subject) []grant { return r.grantsNaming(subject, "") }

// inheritedGrants returns the grants subject has as a member of a group, with via set.
func (r *resolver) inheritedGrants(subject Subject) []grant {
	groups := builtinGroups(subject)
	lists := make([][]grant, 0, len(groups))
	for _, name := range groups {
		group := Subject{Kind: KindGroup, Name: name}
		lists = append(lists, r.grantsNaming(group, group.String()))
	}
	all := slices.Concat(lists...)
	slices.SortFunc(all, compareGrants)
	return all
}

func (r *resolver) grantsNaming(subject Subject, via string) []grant {
	var out []grant
	for _, b := range r.bindings[subject] {
		for _, rule := range b.rules {
			out = append(out, grant{
				binding: b.ref, role: b.role, namespace: b.namespace, via: via, rule: rule,
				roleSource: r.source(b.role), bindingSource: r.source(b.ref),
			})
		}
	}
	slices.SortFunc(out, compareGrants)
	return slices.CompactFunc(out, func(a, b grant) bool { return compareGrants(a, b) == 0 })
}

// builtinGroups lists the groups that the API server puts subject in, or the members of subject when it is a group. Other
// memberships are not visible in RBAC objects.
func builtinGroups(subject Subject) []string {
	switch {
	case subject.Kind == KindServiceAccount:
		return []string{groupServiceAccounts, groupServiceAccounts + ":" + subject.Namespace, groupAuthenticated}
	case subject.Kind == KindUser && subject.Name == userAnonymous:
		return []string{groupUnauthenticated}
	case subject.Kind == KindGroup && strings.HasPrefix(subject.Name, groupServiceAccounts+":"):
		return []string{groupServiceAccounts, groupAuthenticated}
	case subject.Kind == KindGroup && (subject.Name == groupAuthenticated || subject.Name == groupUnauthenticated):
		return nil
	case subject.Kind == KindUser, subject.Kind == KindGroup:
		return []string{groupAuthenticated}
	default:
		return nil
	}
}

func (r *resolver) source(ref kube.ObjectRef) *kube.Source {
	if source, ok := r.sources[ref]; ok {
		return &source
	}
	return nil
}
