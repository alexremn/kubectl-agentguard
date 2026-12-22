package audit

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Suggest returns least-privilege roles that keep what the rules do not flag in the subject's direct grants. iam may be
// nil; then AG010 does not see the IAM roles of the ServiceAccounts that the subject can run pods as, and the notes say so.
// The error wraps ErrSubjectNotFound when snap does not contain the subject.
func Suggest(snap *kube.Snapshot, iam *eks.Inventory, subject Subject, custom ...CustomRule) (*Suggestion, error) {
	r, err := newResolver(snap, iam, custom...)
	if err != nil {
		return nil, err
	}
	if !r.has(subject) {
		return nil, fmt.Errorf("%w: %s", ErrSubjectNotFound, subject)
	}
	direct, inherited := r.directGrants(subject), r.inheritedGrants(subject)
	candidate, notes := candidateOf(direct)
	n, err := newNarrowing(r, subject, inherited)
	if err != nil {
		return nil, err
	}
	kept, remaining, err := n.run(candidate)
	if err != nil {
		return nil, err
	}
	s := &Suggestion{
		Subject: subject, Removed: n.sortedRemovals(),
		Notes:    slices.Concat(bindingNotes(snap, subject, direct), notes, remainingPathNotes(kept, iam != nil), inheritanceNotes(inherited, remaining)),
		Warnings: r.collectWarnings(snap, iam, r.iamWarnings(iam, r.reachedByPods(slices.Concat(kept, inherited)))),
	}
	s.Roles, s.ClusterRoles = rolesOf(subject, kept)
	return s, nil
}

// candidateOf reduces grants to what has an effect: a scope and a rule that the API server accepts in a role. A rule
// for nonResourceURLs has none through a RoleBinding, and a Role cannot even hold one; the notes name those.
func candidateOf(grants []grant) (candidate []grant, notes []string) {
	for i := range grants {
		rule := grants[i].rule
		if len(rule.Verbs) == 0 {
			continue
		}
		if urls := rule.NonResourceURLs; len(urls) > 0 && grants[i].namespace != "" {
			notes = append(notes, fmt.Sprintf("Left out: %s on nonResourceURLs %s in namespace %s. A RoleBinding grants no nonResourceURLs, so the rule has no effect.",
				strings.Join(rule.Verbs, ", "), strings.Join(urls, ", "), grants[i].namespace))
		} else if len(urls) > 0 {
			verbs := rule.Verbs
			if slices.Contains(verbs, rbacv1.VerbAll) {
				verbs = []string{"get"}
				notes = append(notes, fmt.Sprintf("Narrowed: * on nonResourceURLs %s became get.", strings.Join(urls, ", ")))
			}
			candidate = append(candidate, grant{rule: rbacv1.PolicyRule{Verbs: verbs, NonResourceURLs: urls}})
		}
		if len(rule.APIGroups) > 0 && len(rule.Resources) > 0 {
			rule.NonResourceURLs = nil
			candidate = append(candidate, grant{namespace: grants[i].namespace, rule: rule})
		}
	}
	slices.SortFunc(candidate, compareGrants)
	return slices.CompactFunc(candidate, func(a, b grant) bool { return compareGrants(a, b) == 0 }), sortedUnique(notes)
}

// bindingNotes says what to do with every binding behind grants, which must be sorted.
func bindingNotes(snap *kube.Snapshot, subject Subject, grants []grant) []string {
	if len(grants) == 0 {
		return []string{"No binding that names the subject grants it anything, so there is nothing to narrow."}
	}
	roles := map[kube.ObjectRef]kube.ObjectRef{}
	for i := range grants {
		roles[grants[i].binding] = grants[i].role
	}
	var notes []string
	for _, ref := range slices.SortedFunc(maps.Keys(roles), compareRefs) {
		advice := "Delete it."
		if namesOthers(snap, ref, subject) {
			advice = "It also names other subjects: take this subject out of it instead of deleting it."
		}
		notes = append(notes, fmt.Sprintf("Replaced by this proposal: %s (to %s). %s", ref, roles[ref], advice))
	}
	return notes
}

// namesOthers reads the binding itself, because the resolver leaves out the subjects that it does not audit.
func namesOthers(snap *kube.Snapshot, ref kube.ObjectRef, subject Subject) bool {
	isOther := func(s rbacv1.Subject) bool {
		named, _ := normalizeSubject(s, ref.Namespace)
		return named != subject
	}
	if ref.Kind == kindRoleBinding {
		return slices.ContainsFunc(snap.RoleBindings, func(b rbacv1.RoleBinding) bool {
			return b.Namespace == ref.Namespace && b.Name == ref.Name && slices.ContainsFunc(b.Subjects, isOther)
		})
	}
	return slices.ContainsFunc(snap.ClusterRoleBindings, func(b rbacv1.ClusterRoleBinding) bool {
		return b.Name == ref.Name && slices.ContainsFunc(b.Subjects, isOther)
	})
}

// remainingPathNotes names the ways to act beyond the suggested permissions that no rule flags and that are therefore
// still in them, with the permissions that open each.
func remainingPathNotes(kept []grant, hasIAM bool) []string {
	kept = slices.SortedFunc(slices.Values(kept), compareGrants)
	paths := escalationPaths(kept)
	notes := make([]string, 0, len(paths))
	for i := range paths {
		hits := hitsOf(paths[i].Kind, paths[i].Scope, kept)
		items := itemsOf(kept, hits)
		through := make([]string, 0, len(items))
		for j := range items {
			it := &items[j]
			access := strings.Join(it.Verbs, ", ") + " on " + strings.Join(it.Resources, ", ")
			if len(it.ResourceNames) > 0 {
				access += " named " + nameList(it.ResourceNames)
			}
			through = append(through, access)
		}
		note := fmt.Sprintf("Still possible with these roles: %s (%s). No rule flags it on its own; remove it if the agent does not need it.",
			paths[i].Description, strings.Join(sortedUnique(through), "; "))
		changesPods := slices.ContainsFunc(hits, func(h hit) bool { return h.probe.resource == "pods" }) // which AG010 looks at too
		if !hasIAM && (paths[i].Kind == "run-as" || changesPods) {
			note += " The IAM roles of those ServiceAccounts were not checked: give --iam-dir."
		}
		notes = append(notes, note)
	}
	return notes
}

// reachedByPods returns the ServiceAccounts that grants can run pods as, or change the pods of.
func (r *resolver) reachedByPods(grants []grant) []Subject {
	scopes := map[string]bool{}
	for _, hits := range [][]hit{runPodHits(grants), scan(grants, podImageProbes), fullWildcards(grants)} {
		for i := range hits {
			scopes[grants[hits[i].grant].scope()] = true
		}
	}
	if scopes[clusterScope] { // has the accounts of every namespace
		return r.byScope[clusterScope]
	}
	var reached []Subject
	for _, scope := range slices.Sorted(maps.Keys(scopes)) {
		reached = append(reached, r.byScope[scope]...)
	}
	return reached
}

// hitsOf returns the permissions behind the escalation path of one kind and scope.
func hitsOf(kind, scope string, grants []grant) []hit {
	for _, e := range escalations {
		if e.kind == kind {
			return slices.DeleteFunc(e.find(grants), func(h hit) bool { return grants[h.grant].scope() != scope })
		}
	}
	return nil
}

// inheritanceNotes says what the proposal does not change; remaining are the rules that the subject breaks even with it.
func inheritanceNotes(inherited []grant, remaining []string) []string {
	if len(inherited) == 0 {
		return nil
	}
	groups := make([]string, 0, len(inherited))
	for i := range inherited {
		groups = append(groups, inherited[i].via)
	}
	note := "The subject also inherits permissions from " + strings.Join(sortedUnique(groups), ", ") +
		". Replacing its bindings does not change them: see the suggestions for the groups."
	if len(remaining) > 0 {
		note += " With them, the audit still reports " + strings.Join(remaining, ", ") + " for the subject."
	}
	return []string{note}
}

// rolesOf packs grants into one Role per namespace and one ClusterRole.
func rolesOf(subject Subject, grants []grant) ([]rbacv1.Role, []rbacv1.ClusterRole) {
	roles, clusterRoles := []rbacv1.Role{}, []rbacv1.ClusterRole{}
	rules := map[string][]rbacv1.PolicyRule{}
	for i := range grants {
		rules[grants[i].namespace] = append(rules[grants[i].namespace], grants[i].rule)
	}
	managed := map[string]string{"app.kubernetes.io/managed-by": "kubectl-agentguard"}
	for _, namespace := range slices.Sorted(maps.Keys(rules)) {
		compacted := compactRules(rules[namespace])
		if namespace == "" {
			name := roleName(subject.Namespace+"-"+subject.Name, subject)
			clusterRoles = append(clusterRoles, rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: managed}, Rules: compacted})
			continue
		}
		meta := metav1.ObjectMeta{Namespace: namespace, Name: roleName(subject.Name, subject), Labels: managed}
		roles = append(roles, rbacv1.Role{ObjectMeta: meta, Rules: compacted})
	}
	return roles, clusterRoles
}

// roleName makes a DNS-1123 label of at most 63 characters from readable, for a role of subject. The hash keeps apart
// the subjects that share the readable part: applying one proposal must not replace the role of another.
func roleName(readable string, subject Subject) string {
	const maxLength = 63
	hash := sha256.Sum256([]byte(subject.Kind + "\x00" + subject.Namespace + "\x00" + subject.Name))
	unique := hex.EncodeToString(hash[:4]) + "-least-privilege"
	name := strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			return c
		}
		return '-'
	}, strings.ToLower(readable))
	name = strings.Trim(name, "-")
	name = strings.TrimRight(name[:min(len(name), maxLength-len("-")-len(unique))], "-")
	if name == "" {
		return unique
	}
	return name + "-" + unique
}

// compactRules sorts rules and merges the resources of those that are otherwise equal.
func compactRules(rules []rbacv1.PolicyRule) []rbacv1.PolicyRule {
	var out []rbacv1.PolicyRule
	for _, rule := range normalizeRules(rules) {
		same := slices.IndexFunc(out, func(other rbacv1.PolicyRule) bool {
			other.Resources = rule.Resources
			return compareRules(other, rule) == 0
		})
		if same < 0 {
			out = append(out, rule)
			continue
		}
		out[same].Resources = append(out[same].Resources, rule.Resources...)
	}
	return normalizeRules(out)
}

func compareRemovals(a, b Removal) int {
	return cmp.Or(
		cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Scope, b.Scope), slices.Compare(a.APIGroups, b.APIGroups),
		slices.Compare(a.Resources, b.Resources), slices.Compare(a.Verbs, b.Verbs), slices.Compare(a.ResourceNames, b.ResourceNames),
	)
}
