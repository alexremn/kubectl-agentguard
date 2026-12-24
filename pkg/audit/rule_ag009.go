package audit

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
)

// maxNamedActions is how many actions a message names; the evidence has all of them.
const maxNamedActions = 3

// adminViolations groups what eks.CheckAdmin finds in iam, which may be nil, by the subject that reports it, as
// iamViolations does for AG007. A role without a ServiceAccount counts only if a pod could get it.
func (r *resolver) adminViolations(iam *eks.Inventory) map[Subject][]eks.Violation {
	if iam == nil {
		return nil
	}
	violations := eks.CheckAdmin(iam)
	r.adminRoles = map[*eks.Role][]eks.Violation{}
	for i := range violations {
		if v := &violations[i]; v.Role != nil && len(v.Via) == 0 {
			r.adminRoles[v.Role] = append(r.adminRoles[v.Role], *v)
		}
	}
	return r.byOwner(iam, violations)
}

func adminFinding(subject Subject, violations []eks.Violation) Finding {
	f := newFinding("AG009", subject, "")
	sorted := sortViolations(violations)
	for i := range sorted {
		f.Evidence = append(f.Evidence, adminEvidence(&sorted[i]))
	}
	f.Message = iamMessage(&f)
	return f
}

func adminEvidence(v *eks.Violation) Evidence {
	e := iamEvidence(v)
	e.Summary = adminSummary(v)
	return e
}

func adminSummary(v *eks.Violation) string {
	trust := "not linked to a role"
	if v.Role != nil {
		trust = "role trust policy: " + v.Trust
	}
	statement := ""
	if v.Sid != "" {
		statement = " (statement " + v.Sid + ")"
	}
	named := v.Actions[:min(len(v.Actions), maxNamedActions)]
	return fmt.Sprintf("policy %s%s allows %s%s, which is or leads to administrator access (%s)",
		v.Policy, statement, strings.Join(named, ", "), andMore(len(v.Actions)-len(named), "action"), trust)
}

// iamRoles returns the IAM roles that subject is linked to, sorted, and whether iam has them. The link of EKS Pod
// Identity is known only from iam.
func (r *resolver) iamRoles(iam *eks.Inventory, subject Subject) []IAMRole {
	roles := map[string]IAMRole{}
	for _, arn := range r.roleARNs(subject) {
		role := IAMRole{Name: annotatedRole(arn)}
		switch {
		case iam == nil:
			role.Reason = "--iam-dir was not given"
		case !hasRole(iam, role.Name):
			role.Reason = "--iam-dir does not contain it"
		default:
			role.Assessed = true
		}
		roles[role.Name] = role
	}
	if iam != nil {
		for i := range iam.Associations {
			a := &iam.Associations[i]
			if owner, ok := associatedAccount(a); ok && owner == subject && a.Role != nil {
				roles[iamRoleName(a.Role)] = IAMRole{Name: iamRoleName(a.Role), Assessed: true}
			}
		}
	}
	out := make([]IAMRole, 0, len(roles))
	for _, name := range slices.Sorted(maps.Keys(roles)) {
		out = append(out, roles[name])
	}
	return out
}
