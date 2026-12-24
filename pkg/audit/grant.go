package audit

import (
	"cmp"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// clusterScope is the scope of a grant that reaches every namespace.
const clusterScope = "*"

// grant is one rule of one role that one subject holds through one binding.
type grant struct {
	binding       kube.ObjectRef
	role          kube.ObjectRef
	namespace     string // "" = cluster-wide
	via           string // the group it is inherited through, as Subject.String writes it; "" when the binding names the subject
	rule          rbacv1.PolicyRule
	roleSource    *kube.Source
	bindingSource *kube.Source
}

func (g *grant) scope() string { return cmp.Or(g.namespace, clusterScope) }

// isFullWildcard reports whether the rule allows everything. A rule limited to resourceNames does not.
func (g *grant) isFullWildcard() bool {
	return slices.Contains(g.rule.Verbs, rbacv1.VerbAll) && slices.Contains(g.rule.APIGroups, rbacv1.APIGroupAll) &&
		slices.Contains(g.rule.Resources, rbacv1.ResourceAll) && len(g.rule.ResourceNames) == 0
}

// compareGrants orders grants by everything that reaches output, so equal grants are duplicates.
func compareGrants(a, b grant) int {
	return cmp.Or(
		cmp.Compare(a.scope(), b.scope()),
		compareRefs(a.binding, b.binding),
		compareRefs(a.role, b.role),
		cmp.Compare(a.via, b.via),
		compareRules(a.rule, b.rule),
	)
}

func compareRefs(a, b kube.ObjectRef) int {
	return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
}

func compareRules(a, b rbacv1.PolicyRule) int {
	return cmp.Or(
		slices.Compare(a.APIGroups, b.APIGroups),
		slices.Compare(a.Resources, b.Resources),
		slices.Compare(a.Verbs, b.Verbs),
		slices.Compare(a.ResourceNames, b.ResourceNames),
		slices.Compare(a.NonResourceURLs, b.NonResourceURLs),
	)
}

// normalizeRules returns copies of rules with every list sorted, without exact duplicates.
func normalizeRules(rules []rbacv1.PolicyRule) []rbacv1.PolicyRule {
	out := make([]rbacv1.PolicyRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, rbacv1.PolicyRule{
			Verbs: sortedUnique(r.Verbs), APIGroups: sortedUnique(r.APIGroups), Resources: sortedUnique(r.Resources),
			ResourceNames: sortedUnique(r.ResourceNames), NonResourceURLs: sortedUnique(r.NonResourceURLs),
		})
	}
	slices.SortFunc(out, compareRules)
	return slices.CompactFunc(out, func(a, b rbacv1.PolicyRule) bool { return compareRules(a, b) == 0 })
}

func sortedUnique(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func subjectRank(kind string) int {
	return slices.Index([]string{KindServiceAccount, KindUser, KindGroup, KindIAMRole, KindIAMPolicy, KindIAMUser}, kind)
}

func compareSubjects(a, b Subject) int {
	return cmp.Or(cmp.Compare(subjectRank(a.Kind), subjectRank(b.Kind)), cmp.Compare(a.Namespace, b.Namespace), strings.Compare(a.Name, b.Name))
}
