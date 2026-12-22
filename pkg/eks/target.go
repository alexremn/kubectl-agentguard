package eks

import (
	"slices"
	"strings"
)

// associationTarget is the target_role_arn of a Pod Identity association. EKS assumes the target from the role of the
// association and gives the pod the credentials of the target.
type associationTarget struct {
	from   []*Role
	target roleTarget
	label  string // for warnings
}

// linkTargets finds the targets of the associations. Most steps to one need nothing more, because the policies of both
// roles show them. Where the files do not have the policy that allows the step, the association proves that there is one.
func (inv *Inventory) linkTargets() {
	if len(inv.targets) == 0 {
		return
	}
	graph := newRoleGraph(inv, everySession)
	check := newAdminCheck(inv.Managed)
	assumed := map[*Role][]*Role{}
	worthReaching := map[*Role]bool{}
	isPowerful := func(role *Role) bool {
		worth, known := worthReaching[role]
		if !known {
			worth = graph.trusts[0].account[role] && isWorthReaching(graph, check, role)
			worthReaching[role] = worth
		}
		return worth
	}
	for n := range inv.targets {
		t := &inv.targets[n]
		var found, possible []*Role
		pattern := t.target.pattern()
		if t.target.address != "" || strings.HasPrefix(pattern, "role/") && !strings.ContainsAny(pattern, "*?") {
			var named []*Role
			named, possible = graph.named(t.target)
			// A target with the name of the role itself is the role of that name in another account.
			found = slices.DeleteFunc(slices.Clone(named), func(role *Role) bool { return slices.Contains(t.from, role) })
		}
		if len(found) == 0 {
			inv.warnf("%s: target_role_arn is not statically known or names no role of --iam-dir; the target role is not assessed", t.label)
		}
		i := slices.IndexFunc(possible, func(role *Role) bool { return isPowerful(role) && !slices.Contains(t.from, role) })
		if i >= 0 && len(found) > 0 && !slices.ContainsFunc(found, isPowerful) {
			inv.warnf("%s: target_role_arn is %s; not followed", t.label, couldBe(t.target, possible[i]))
		}
		for _, from := range t.from {
			for _, role := range found {
				if !slices.Contains(graph.assumableBy(from, false), role) && !slices.Contains(assumed[from], role) {
					assumed[from] = append(assumed[from], role)
				}
			}
		}
	}
	inv.assumed = assumed
}
