package audit

import (
	"cmp"
	"slices"
	"strings"
)

// powers are a subject's own findings, AG001 to AG007 and AG009, inherited ones included. AG010 is not among them, so
// that it looks one step ahead only.
type powers struct {
	rbac []Finding // AG001 to AG006
	iam  []Finding // AG007 and AG009
}

// powersOf evaluates subject once.
func (r *resolver) powersOf(subject Subject) powers {
	p, known := r.powers[subject]
	if !known {
		rbac := evaluateRBAC(subject, r.grants(subject))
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

// places are the rules of p with where each applies: a namespace, "*" for the cluster, or an IAM role.
func (p powers) places() map[string]bool {
	out := map[string]bool{}
	all := slices.Concat(p.rbac, p.iam)
	for j := range all {
		f := &all[j]
		for i := range f.Evidence {
			if e := &f.Evidence[i]; !e.Context {
				out[place(f.RuleID, e)] = true
			}
		}
	}
	return out
}

// place is where a finding applies: an IAM role, a scope, or everything in a scope for a full wildcard.
func place(ruleID string, e *Evidence) string {
	switch {
	case e.IAM != nil:
		return ruleID + " role " + e.IAM.Role
	case slices.Contains(e.APIGroups, "*") && slices.Contains(e.Resources, "*") && slices.Contains(e.Verbs, "*") && len(e.ResourceNames) == 0:
		return "all " + e.Scope // as grant.isFullWildcard
	}
	return ruleID + " " + e.Scope
}

// offer is a finding that a pod running as target would have, in one place.
type offer struct {
	target   Subject
	ruleID   string
	scope    string // of an RBAC finding; "" for an IAM role
	severity Severity
}

// offersIn indexes, once per scope, the findings of its ServiceAccounts by place.
func (r *resolver) offersIn(scope string) map[string][]offer {
	offers, known := r.offers[scope]
	if !known {
		offers = map[string][]offer{}
		for _, target := range r.byScope[scope] {
			p := r.powersOf(target)
			all := slices.Concat(p.rbac, p.iam)
			for j := range all {
				f := &all[j]
				for i := range f.Evidence {
					if e := &f.Evidence[i]; !e.Context {
						key := place(f.RuleID, e)
						if n := len(offers[key]); n == 0 || offers[key][n-1].target != target {
							offers[key] = append(offers[key], offer{target, f.RuleID, rbacScope(e), f.Severity})
						}
					}
				}
			}
		}
		r.offers[scope] = offers
	}
	return offers
}

func rbacScope(e *Evidence) string {
	if e.IAM != nil {
		return ""
	}
	return e.Scope
}

// covers reports whether mine, the places of a subject, include o: the same place, or the same rule or everything at a
// wider scope.
func covers(mine map[string]bool, key string, o offer) bool {
	if mine[key] || o.scope == "" {
		return mine[key]
	}
	return mine["all "+o.scope] || mine["all "+clusterScope] || !strings.HasPrefix(key, "all ") && mine[o.ruleID+" "+clusterScope]
}

// runAsItems are the grants that create pods or workloads. Unlike other rules, AG010 counts full wildcards too: they
// leave the RBAC findings to AG003, but cluster-admin can still run pods as an account that has an IAM role.
func runAsItems(grants []grant) []item {
	items := itemsOf(grants, scan(grants, runPodProbes))
	wildcards := fullWildcards(grants)
	for j := range wildcards {
		i := wildcards[j].grant
		it := newItem(grants, i, grants[i].rule.APIGroups, grants[i].rule.Resources, grants[i].rule.Verbs)
		it.Summary = describeAccess(&it.Evidence)
		items = append(items, it)
	}
	slices.SortStableFunc(items, compareItems)
	return items
}

// runAsFinding returns AG010 when subject can create pods or workloads where a ServiceAccount has powers that subject
// lacks, or nil. The evidence is the grants that reach such an account.
// ponytail: work grows with the accounts that offer something new; fine while those are few, cap the list if not.
func (r *resolver) runAsFinding(subject Subject, grants []grant, own powers) *rbacFinding {
	type reach struct {
		target   Subject
		rules    []string
		severity Severity
	}
	mine := own.places()
	byTarget := map[Subject]*reach{}
	var evidence []item
	items := runAsItems(grants)
	for j := range items {
		it := &items[j]
		gains := false
		for key, offers := range r.offersIn(it.Scope) {
			if covers(mine, key, offers[0]) {
				continue
			}
			for _, o := range offers {
				if o.target == subject {
					continue
				}
				gains = true
				if byTarget[o.target] == nil {
					byTarget[o.target] = &reach{target: o.target}
				}
				to := byTarget[o.target]
				to.rules, to.severity = append(to.rules, o.ruleID), maxSeverity(to.severity, o.severity)
			}
		}
		if gains {
			evidence = append(evidence, *it)
		}
	}
	if len(byTarget) == 0 {
		return nil
	}
	reached := make([]reach, 0, len(byTarget))
	for _, to := range byTarget {
		reached = append(reached, reach{to.target, sortedUnique(to.rules), to.severity})
	}
	slices.SortFunc(reached, func(a, b reach) int {
		return cmp.Or(cmp.Compare(b.severity.Rank(), a.severity.Rank()), compareSubjects(a.target, b.target))
	})
	first := reached[0]
	ability := "can run pods as " + first.target.String() + " and so get its " + strings.Join(first.rules, ", ") + andMore(len(reached)-1, "ServiceAccount")
	f := &rbacFinding{Finding: newFinding("AG010", subject, message(ability, evidence))}
	f.Severity = first.severity
	for i := range evidence {
		f.Evidence = append(f.Evidence, evidence[i].Evidence)
		f.grants = append(f.grants, evidence[i].grant)
	}
	return f
}
