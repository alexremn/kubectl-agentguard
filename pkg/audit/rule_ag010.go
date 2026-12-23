package audit

import (
	"fmt"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
)

// powers are a subject's own findings, those of rbacRules, AG007, AG009 and the custom rules, inherited ones included. AG010 is not among them, so
// that it looks one step ahead only.
type powers struct {
	rbac []Finding // rbacRules and the custom rules
	iam  []Finding // AG007 and AG009
}

// powersOf evaluates subject once.
func (r *resolver) powersOf(subject Subject) powers {
	p, known := r.powers[subject]
	if !known {
		rbac := evaluateRBAC(subject, r.grants(subject), r.custom)
		for i := range rbac {
			p.rbac = append(p.rbac, rbac[i].Finding)
		}
		if violations := r.iam[subject]; len(violations) > 0 {
			p.iam = append(p.iam, iamFinding(subject, violations))
		}
		if violations := r.admin[subject]; len(violations) > 0 {
			p.iam = append(p.iam, adminFinding(subject, violations))
		}
		r.powers[subject] = p
	}
	return p
}

// placesOf are where a finding applies that evidence e is for, and the wider places that cover it: the same rule or full
// control in a wider scope. The first one is its own. An IAM role is covered by itself alone.
func placesOf(part string, e *Evidence) []string {
	const fullControl = " all " // starts like no ID of a custom rule
	all, inCluster := fullControl+e.Scope, fullControl+clusterScope
	switch {
	case e.IAM != nil:
		return []string{part + " role " + e.IAM.Role}
	case slices.Contains(e.APIGroups, "*") && slices.Contains(e.Resources, "*") && slices.Contains(e.Verbs, "*") && len(e.ResourceNames) == 0:
		return []string{all, inCluster} // as grant.isFullWildcard
	}
	return []string{part + " " + e.Scope, all, inCluster, part + " " + clusterScope}
}

// partsOf are the parts of a rule that e is for, where AG010 does not take one permission of the rule for all of them:
// whoever writes admission policies does not have the rest of AG004.
func partsOf(ruleID string, e *Evidence) []string {
	if ruleID != "AG004" {
		return []string{ruleID}
	}
	g := grant{rule: rbacv1.PolicyRule{APIGroups: e.APIGroups, Resources: e.Resources, Verbs: e.Verbs, ResourceNames: e.ResourceNames}}
	if e.Scope != clusterScope {
		g.namespace = e.Scope
	}
	matches := func(p probe) bool {
		_, ok := p.match(&g)
		return ok
	}
	var parts []string
	if slices.ContainsFunc(rbacBypassProbe, matches) || slices.ContainsFunc(impersonationProbes, matches) || slices.ContainsFunc(webhookProbes, matches) {
		parts = append(parts, ruleID)
	}
	if slices.ContainsFunc(admissionPolicyProbes, matches) {
		parts = append(parts, ruleID+" admission policies")
	}
	return parts
}

// placeID numbers the places, so that comparing many subjects with many targets needs no strings.
func (r *resolver) placeID(place string) int {
	id, known := r.placeIDs[place]
	if !known {
		id = len(r.placeIDs)
		r.placeIDs[place] = id
	}
	return id
}

// offer is a finding that a pod running as some ServiceAccount would have, in one place.
type offer struct {
	ruleID   string
	severity Severity
	rank     int
	places   []int  // the IDs of placesOf
	via      string // the group that the ServiceAccount has it from
}

// target is a ServiceAccount with what it offers.
type target struct {
	subject Subject
	offers  []offer
}

// offersOf leaves out the findings below HIGH, which only a custom rule can have: they make no account a privileged one.
func (r *resolver) offersOf(p powers) []offer {
	var offers []offer
	for _, findings := range [][]Finding{p.rbac, p.iam} {
		for i := range findings {
			f := &findings[i]
			if !f.Severity.AtLeast(SeverityHigh) {
				continue
			}
			for j := range f.Evidence {
				e := &f.Evidence[j]
				if e.Context {
					continue
				}
				for _, part := range partsOf(f.RuleID, e) {
					o := offer{ruleID: f.RuleID, severity: f.Severity, rank: f.Severity.Rank(), via: e.Via}
					for _, place := range placesOf(part, e) {
						o.places = append(o.places, r.placeID(place))
					}
					offers = append(offers, o)
				}
			}
		}
	}
	return offers
}

// targetsIn returns the ServiceAccounts of a scope that offer anything, in order.
func (r *resolver) targetsIn(scope string) []target {
	targets, known := r.targets[scope]
	if !known {
		for _, s := range r.byScope[scope] {
			if offers := r.offersOf(r.powersOf(s)); len(offers) > 0 {
				targets = append(targets, target{s, offers})
			}
		}
		r.targets[scope] = targets
	}
	return targets
}

// gain is what a subject gets from the ServiceAccounts of a scope.
type gain struct {
	count int     // of the ServiceAccounts that offer something new
	first *target // the first one with the highest severity
	rank  int     // of that severity
}

// gainIn is gainFrom for the ServiceAccounts of a scope, once for all subjects with the same holdings. That a subject
// is no target of itself makes no difference to the others: it holds everything that it offers.
func (r *resolver) gainIn(scope, heldIDs string, subject Subject, held *holdings) gain {
	key := [2]string{scope, heldIDs}
	g, known := r.gains[key]
	if !known {
		g = gainFrom(r.targetsIn(scope), subject, held)
		r.gains[key] = g
	}
	return g
}

// gainFrom looks at every target. held are the places that subject has.
// ponytail: subjects with different holdings are each compared with every target of their scopes, at a few nanoseconds each.
func gainFrom(targets []target, subject Subject, held *holdings) gain {
	var g gain
	for i := range targets {
		t, rank := &targets[i], -1
		for j := range t.offers {
			if o := &t.offers[j]; o.rank > rank && o.isNew(held) {
				rank = o.rank
			}
		}
		if rank < 0 || t.subject == subject {
			continue
		}
		g.count++
		if g.first == nil || rank > g.rank {
			g.first, g.rank = t, rank
		}
	}
	return g
}

// holdings are the places that a subject has, by their IDs.
type holdings struct {
	subject string
	now     []bool
	before  []bool // of a group: those of its permissions as they are, when now is about narrower ones
}

// isNew reports whether h lacks what o offers. What a member has only through the group is no gain for the group.
func (o *offer) isNew(h *holdings) bool {
	if o.via == h.subject && h.before != nil && h.before[o.places[0]] {
		return false
	}
	for _, id := range o.places {
		if h.now[id] {
			return false
		}
	}
	return true
}

// runAsItems are the grants that run pods as a chosen ServiceAccount or change the image of pods, and the scopes of the
// former. Unlike other rules, AG010 counts full wildcards too: they leave the RBAC findings to AG003, but cluster-admin can
// still run pods as an account that has an IAM role.
func runAsItems(grants []grant) (items []item, canRun map[string]bool) {
	hits := runPodHits(grants)
	wildcards := fullWildcards(grants)
	canRun = map[string]bool{}
	for _, found := range [][]hit{hits, wildcards} {
		for i := range found {
			canRun[grants[found[i].grant].scope()] = true
		}
	}
	items = itemsOf(grants, mergeVerbs(append(hits, scan(grants, podImageProbes)...)))
	for j := range wildcards {
		i := wildcards[j].grant
		it := newItem(grants, i, grants[i].rule.APIGroups, grants[i].rule.Resources, grants[i].rule.Verbs)
		it.Summary = describeAccess(&it.Evidence)
		items = append(items, it)
	}
	slices.SortStableFunc(items, compareItems)
	return items, canRun
}

// mergeVerbs makes one hit of those of one grant on one resource, so that evidence names the grant once.
func mergeVerbs(hits []hit) []hit {
	type key struct {
		grant           int
		group, resource string
	}
	at := map[key]int{}
	var merged []hit
	for i := range hits {
		h := hits[i]
		k := key{h.grant, h.probe.group, h.probe.resource}
		first, known := at[k]
		if !known {
			at[k] = len(merged)
			merged = append(merged, h)
			continue
		}
		merged[first].verbs = sortedUnique(slices.Concat(merged[first].verbs, h.verbs))
	}
	return merged
}

// runAsFinding returns AG010 when subject can run pods as a ServiceAccount, or change the image of its pods, that has
// powers which subject lacks, or nil. The evidence is the grants that reach such an account.
func (r *resolver) runAsFinding(subject Subject, grants []grant, own powers) *rbacFinding {
	items, canRun := runAsItems(grants)
	if len(items) == 0 {
		return nil
	}

	mine := r.offersOf(own)
	var before []offer
	if subject.Kind == KindGroup {
		before = r.offersOf(r.powersOf(subject))
	}
	for i := range items {
		r.targetsIn(items[i].Scope) // numbers the places
	}
	marked := func(offers []offer) []bool {
		places := make([]bool, len(r.placeIDs))
		for i := range offers {
			places[offers[i].places[0]] = true
		}
		return places
	}
	held := &holdings{subject: subject.String(), now: marked(mine)}
	if before != nil {
		held.before = marked(before)
	}
	ids := make([]int, 0, len(mine))
	for i := range mine {
		ids = append(ids, mine[i].places[0])
	}
	slices.Sort(ids)
	heldIDs := fmt.Sprint(slices.Compact(ids))
	gains := map[string]gain{}
	var total gain
	var evidence []item
	for i := range items {
		scope := items[i].Scope
		g, known := gains[scope]
		if !known {
			g = r.gainIn(scope, heldIDs, subject, held)
			gains[scope] = g
			total = total.with(g)
		}
		if g.count > 0 {
			evidence = append(evidence, items[i])
		}
	}
	if total.count == 0 {
		return nil
	}
	if everywhere, known := gains[clusterScope]; known { // has the accounts of every namespace
		total = everywhere
	}

	ability := "can change the image of pods that run as "
	if canRun[clusterScope] || canRun[total.first.subject.Namespace] {
		ability = "can run pods as "
	}
	var rules []string
	var severity Severity
	for i := range total.first.offers {
		if o := &total.first.offers[i]; o.isNew(held) {
			rules, severity = append(rules, o.ruleID), maxSeverity(o.severity, severity)
		}
	}
	ability += total.first.subject.String() + " and so get its " + strings.Join(sortedUnique(rules), ", ") + andMore(total.count-1, "ServiceAccount")
	f := &rbacFinding{Finding: r.findingOnOthers("AG010", subject, message(ability, evidence))}
	f.Severity = severity
	for i := range evidence {
		f.Evidence = append(f.Evidence, evidence[i].Evidence)
		f.grants = append(f.grants, evidence[i].grant)
	}
	return f
}

// with adds the gain from another namespace.
func (g gain) with(other gain) gain {
	if g.first == nil || other.first != nil && (other.rank > g.rank || other.rank == g.rank && compareSubjects(other.first.subject, g.first.subject) < 0) {
		g.first, g.rank = other.first, other.rank
	}
	g.count += other.count
	return g
}
