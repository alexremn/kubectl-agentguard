package audit

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
)

// readOnlyRole is the default ClusterRole that stands in for wildcards: it reads workloads and configuration, no Secrets.
const readOnlyRole = "system:aggregate-to-view"

// maxPasses bounds narrowing.run. Two passes change something (wildcards, then everything else) and a third one finds
// nothing left; more means a defect.
const maxPasses = 5

// narrowing takes away from a subject's grants what rbacRules, AG010 and the custom rules flag, and records it. It asks the rules
// what that is and has no opinion of its own.
type narrowing struct {
	r           *resolver // for AG010, which looks at the other ServiceAccounts
	subject     Subject
	inherited   []grant  // not narrowed, but a rule can fire on them together with the subject's own grants
	secretNames []string // the Secrets that the subject's workloads read, all in its own namespace
	readOnly    []rbacv1.PolicyRule
	removed     []Removal
}

func newNarrowing(r *resolver, subject Subject, inherited []grant) (*narrowing, error) {
	builtins, err := builtinClusterRoles()
	if err != nil {
		return nil, err
	}
	n := &narrowing{r: r, subject: subject, inherited: inherited}
	for i := range builtins {
		if builtins[i].Name == readOnlyRole {
			n.readOnly = builtins[i].Rules
		}
	}
	for _, w := range r.workloads[subject] {
		n.secretNames = append(n.secretNames, w.SecretNames...)
	}
	n.secretNames = sortedUnique(n.secretNames)
	return n, nil
}

// run narrows candidate until no rule fires on it, also not together with the inherited grants. remaining are the rules
// that still fire on the inherited grants themselves.
func (n *narrowing) run(candidate []grant) (kept []grant, remaining []string, err error) {
	for range maxPasses {
		all := evaluateRBAC(n.subject, slices.Concat(candidate, n.inherited), n.r.custom)
		findings := slices.DeleteFunc(slices.Clone(all), func(f rbacFinding) bool { return !f.restsOnFirst(len(candidate)) })
		if len(findings) == 0 { // AG010 last: it compares with what the subject keeps
			grants, own := slices.Concat(candidate, n.inherited), powers{iam: n.r.powersOf(n.subject).iam}
			for i := range all {
				own.rbac = append(own.rbac, all[i].Finding)
			}
			if runAs := n.r.runAsFinding(n.subject, grants, own); runAs != nil {
				all = append(all, *runAs)
				if !runAs.restsOnFirst(len(candidate)) {
					n.addOwnHalves(runAs, candidate, own)
				}
				if runAs.restsOnFirst(len(candidate)) {
					findings = []rbacFinding{*runAs}
				}
			}
		}
		if len(findings) == 0 {
			for i := range all {
				remaining = append(remaining, all[i].RuleID)
			}
			return candidate, sortedUnique(remaining), nil
		}
		// Wildcards first: what they stand for is only known once they are gone.
		if i := slices.IndexFunc(findings, func(f rbacFinding) bool { return f.RuleID == "AG003" }); i >= 0 {
			candidate = n.replaceWildcards(candidate, &findings[i])
		} else {
			candidate = n.removeFlagged(candidate, findings)
		}
	}
	return nil, nil, errors.New("internal error: the suggested roles still have findings")
}

// addOwnHalves adds to f, which names only inherited grants, the grants of candidate that complete them: create of a pod or
// Job that is limited to a name allows nothing without patch on that name, see applyHits.
func (n *narrowing) addOwnHalves(f *rbacFinding, candidate []grant, own powers) {
	scopes := map[string]bool{}
	for i := range f.Evidence {
		scopes[f.Evidence[i].Scope] = true
	}
	if inherited := n.r.runAsFinding(n.subject, n.inherited, own); inherited != nil { // reaches some of them by itself
		for i := range inherited.Evidence {
			delete(scopes, inherited.Evidence[i].Scope)
		}
	}
	if len(scopes) == 0 {
		return
	}
	scopes[clusterScope] = true // a grant for the whole cluster is one for these too
	for _, p := range runPodProbes {
		if !slices.Equal(p.verbs, createVerb) {
			continue
		}
		for i := range candidate {
			unnamed := candidate[i]
			unnamed.rule.ResourceNames = nil
			h, ok := probe{group: p.group, resource: p.resource, verbs: []string{"create", "patch"}}.match(&unnamed)
			if ok && scopes[candidate[i].scope()] {
				h.grant = i
				it := itemsOf(candidate, []hit{h})[0]
				f.Evidence, f.grants = append(f.Evidence, it.Evidence), append(f.grants, i)
			}
		}
	}
}

// restsOnFirst reports whether one of the first n grants is flagged, and not only named as context.
func (f *rbacFinding) restsOnFirst(n int) bool {
	for i, from := range f.grants {
		if from < n && !f.Evidence[i].Context {
			return true
		}
	}
	return false
}

func (n *narrowing) replaceWildcards(candidate []grant, wildcards *rbacFinding) []grant {
	var out []grant
	for i := range candidate {
		if !slices.Contains(wildcards.grants, i) {
			out = append(out, candidate[i])
		}
	}
	for i, flagged := range wildcards.grants {
		if flagged >= len(candidate) { // inherited
			continue
		}
		rules, replacement := n.withoutWildcards(candidate[flagged].rule)
		for _, rule := range rules {
			out = append(out, grant{namespace: candidate[flagged].namespace, rule: rule})
		}
		n.record(wildcards, i, replacement)
	}
	return out
}

// withoutWildcards returns the reading part of a rule with a wildcard, and says what it is.
func (n *narrowing) withoutWildcards(rule rbacv1.PolicyRule) (rules []rbacv1.PolicyRule, replacement string) {
	if !slices.Contains(rule.Resources, rbacv1.ResourceAll) && !slices.Contains(rule.APIGroups, rbacv1.APIGroupAll) {
		rule.Verbs = readVerbs
		return []rbacv1.PolicyRule{rule}, strings.Join(readVerbs, ", ") + " on the same resources"
	}
	// Only what the rule allowed itself: the proposal must not grant anything new.
	for _, readable := range n.readOnly {
		part := rbacv1.PolicyRule{
			APIGroups:     allowedBy(rule.APIGroups, readable.APIGroups, apiGroupMatches),
			Resources:     allowedBy(rule.Resources, readable.Resources, resourceMatches),
			Verbs:         allowedBy(rule.Verbs, readable.Verbs, verbMatches),
			ResourceNames: rule.ResourceNames,
		}
		if len(part.APIGroups) > 0 && len(part.Resources) > 0 && len(part.Verbs) > 0 {
			rules = append(rules, part)
		}
	}
	if len(rules) == 0 {
		return nil, ""
	}
	return rules, "what ClusterRole " + readOnlyRole + " allows of it (read-only, without secrets)"
}

// allowedBy returns the requested entries that at least one entry of a rule matches.
func allowedBy(ruleEntries, requested []string, matches func(ruleEntry, requested string) bool) []string {
	return matching(requested, func(r string) bool {
		return slices.ContainsFunc(ruleEntries, func(entry string) bool { return matches(entry, r) })
	})
}

// removeFlagged subtracts the evidence of every finding from the rules it came from.
func (n *narrowing) removeFlagged(candidate []grant, findings []rbacFinding) []grant {
	rest := make([][]rbacv1.PolicyRule, len(candidate))
	for i := range candidate {
		rest[i] = []rbacv1.PolicyRule{candidate[i].rule}
	}
	var scoped []grant
	for i := range findings {
		f := &findings[i]
		keepsApproval := f.RuleID == "AG012" && approvesOtherSigners(f, candidate)
		for j := range f.Evidence {
			e, from := &f.Evidence[j], f.grants[j]
			if e.Context || from >= len(candidate) || keepsApproval && !slices.Contains(e.Resources, "signers") {
				continue
			}
			rest[from] = subtract(rest[from], e)
			replacement := ""
			if f.RuleID == "AG005" && slices.Contains(e.Verbs, "get") && n.readsSecretsIn(candidate[from].namespace) {
				scoped = append(scoped, n.namedSecrets())
				replacement = fmt.Sprintf("get on secrets named %s in namespace %s", strings.Join(n.secretNames, ", "), n.subject.Namespace)
			}
			if others := otherSigners(e.ResourceNames); f.RuleID == "AG012" && len(others) > 0 {
				scoped = append(scoped, grant{rule: rbacv1.PolicyRule{
					APIGroups: []string{certificatesGroup}, Resources: []string{"signers"}, ResourceNames: others, Verbs: []string{"approve"},
				}})
				replacement = "approve on signers named " + strings.Join(others, ", ")
			}
			n.record(f, j, replacement)
		}
	}
	for i := range candidate {
		for _, rule := range rest[i] {
			scoped = append(scoped, grant{namespace: candidate[i].namespace, rule: rule})
		}
	}
	return scoped
}

// approvesOtherSigners reports whether the subject keeps a use for approving certificates once the grants of candidate that
// f, an AG012, names no longer reach a client signer. An inherited signer stays, so then the approval has to go.
func approvesOtherSigners(f *rbacFinding, candidate []grant) bool {
	for i := range f.Evidence {
		if f.grants[i] >= len(candidate) && slices.Contains(f.Evidence[i].Resources, "signers") {
			return false
		}
	}
	return slices.ContainsFunc(scan(candidate, signerProbes), func(h hit) bool { return len(otherSigners(candidate[h.grant].rule.ResourceNames)) > 0 })
}

// readsSecretsIn reports whether a grant in namespace ("" = cluster-wide) covers Secrets that the subject's workloads
// are known to read, and that no custom rule takes away.
func (n *narrowing) readsSecretsIn(namespace string) bool {
	return len(n.secretNames) > 0 && (namespace == "" || namespace == n.subject.Namespace) &&
		len(evaluateRBAC(n.subject, []grant{n.namedSecrets()}, n.r.custom)) == 0
}

func (n *narrowing) namedSecrets() grant {
	return grant{namespace: n.subject.Namespace, rule: rbacv1.PolicyRule{
		APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: n.secretNames, Verbs: []string{"get"},
	}}
}

// subtract removes every combination of e's API groups, resources and verbs from rules. A rule that loses only a part
// is split into the rules for the rest.
func subtract(rules []rbacv1.PolicyRule, e *Evidence) []rbacv1.PolicyRule {
	var out []rbacv1.PolicyRule
	for _, rule := range rules {
		groups, otherGroups := partition(rule.APIGroups, e.APIGroups)
		resources, otherResources := partition(rule.Resources, e.Resources)
		verbs, otherVerbs := partition(rule.Verbs, e.Verbs)
		if len(groups) == 0 || len(resources) == 0 || len(verbs) == 0 {
			out = append(out, rule)
			continue
		}
		for _, part := range []struct{ groups, resources, verbs []string }{
			{otherGroups, rule.Resources, rule.Verbs},
			{groups, otherResources, rule.Verbs},
			{groups, resources, otherVerbs},
		} {
			if len(part.groups) > 0 && len(part.resources) > 0 && len(part.verbs) > 0 {
				out = append(out, rbacv1.PolicyRule{
					APIGroups: part.groups, Resources: part.resources, Verbs: part.verbs, ResourceNames: rule.ResourceNames,
				})
			}
		}
	}
	return out
}

// partition splits entries into those that are in named and the others.
func partition(entries, named []string) (in, others []string) {
	for _, entry := range entries {
		if slices.Contains(named, entry) {
			in = append(in, entry)
		} else {
			others = append(others, entry)
		}
	}
	return in, others
}

// record notes that the i-th evidence entry of f is taken away.
func (n *narrowing) record(f *rbacFinding, i int, replacement string) {
	e := &f.Evidence[i]
	n.removed = append(n.removed, Removal{
		RuleID: f.RuleID, Scope: e.Scope, APIGroups: e.APIGroups, Resources: e.Resources, Verbs: e.Verbs, ResourceNames: e.ResourceNames,
		Reason: f.Title, Replacement: replacement,
	})
}

// sortedRemovals returns what was recorded, never nil.
func (n *narrowing) sortedRemovals() []Removal {
	slices.SortFunc(n.removed, compareRemovals)
	return append([]Removal{}, slices.CompactFunc(n.removed, func(a, b Removal) bool { return compareRemovals(a, b) == 0 })...)
}
