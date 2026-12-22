package audit

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// iamViolations groups the violations of iam, which may be nil, by the subject that reports them: every ServiceAccount linked to the IAM role,
// else the role or the unattached policy itself. For a role that is reached through others, the first of them counts.
func (r *resolver) iamViolations(iam *eks.Inventory) map[Subject][]eks.Violation {
	if iam == nil {
		return nil
	}
	return r.byOwner(iam, eks.Check(iam))
}

// byOwner groups violations by the subject that reports them. It leaves out roles that no ServiceAccount is linked to and
// no pod could get.
func (r *resolver) byOwner(iam *eks.Inventory, violations []eks.Violation) map[Subject][]eks.Violation {
	out := map[Subject][]eks.Violation{}
	owners := map[*eks.Role][]Subject{}
	for i := range violations {
		v := &violations[i]
		if v.Role == nil {
			policy := Subject{Kind: KindIAMPolicy, Name: v.Policy}
			out[policy] = append(out[policy], *v)
			continue
		}
		start := v.Role
		if len(v.Via) > 0 {
			start = v.Via[0]
		}
		if owners[start] == nil {
			owners[start] = r.iamOwners(iam, start)
		}
		for _, owner := range owners[start] {
			if owner.Kind != KindIAMRole || start.AdmitsPods() {
				out[owner] = append(out[owner], *v)
			}
		}
	}
	return out
}

// iamOwners returns the ServiceAccounts that are linked to the role, else the role itself. There is always one.
func (r *resolver) iamOwners(iam *eks.Inventory, role *eks.Role) []Subject {
	var owners []Subject
	for i := range iam.Associations {
		a := &iam.Associations[i]
		sameRole := a.Role == role || a.Role != nil && a.Role.Name != "" && a.Role.Name == role.Name
		if subject, ok := associatedAccount(a); ok && sameRole {
			owners = append(owners, subject)
		}
	}
	for _, subject := range r.subjects {
		for _, arn := range r.roleARNs(subject) {
			if role.Name != "" && eks.RoleNameFromARN(arn) == role.Name {
				owners = append(owners, subject)
			}
		}
	}
	if len(owners) == 0 {
		return []Subject{{Kind: KindIAMRole, Name: iamRoleName(role)}}
	}
	slices.SortFunc(owners, compareSubjects)
	return slices.Compact(owners)
}

func iamRoleName(role *eks.Role) string { return cmp.Or(role.Name, role.Address) }

func iamRoleNames(roles []*eks.Role) []string {
	names := make([]string, 0, len(roles))
	for _, role := range roles {
		names = append(names, iamRoleName(role))
	}
	return names
}

// associatedAccount returns the ServiceAccount of a Pod Identity association, unless Terraform computes it.
func associatedAccount(a *eks.Association) (Subject, bool) {
	if strings.Contains(a.Namespace+a.ServiceAccount, eks.Unknown) {
		return Subject{}, false
	}
	return newServiceAccount(a.Namespace, a.ServiceAccount)
}

// roleARNs returns the IAM roles a ServiceAccount is annotated with (IRSA): one, unless the files define it twice.
func (r *resolver) roleARNs(subject Subject) []string {
	var arns []string
	for _, sa := range r.accounts[subject] {
		if arn := sa.Annotations[eks.RoleARNAnnotation]; arn != "" {
			arns = append(arns, arn)
		}
	}
	return sortedUnique(arns)
}

// sortViolations sorts, and drops exact repetitions: a role that was read from several files starts the same way several times.
func sortViolations(violations []eks.Violation) []eks.Violation {
	sorted := slices.SortedFunc(slices.Values(violations), compareViolations)
	return slices.CompactFunc(sorted, func(a, b eks.Violation) bool { return len(a.Via) > 0 && compareViolations(a, b) == 0 })
}

func iamFinding(subject Subject, violations []eks.Violation) Finding {
	sorted := sortViolations(violations)
	f := newFinding("AG007", subject, "")
	for i := range sorted {
		f.Evidence = append(f.Evidence, iamEvidence(&sorted[i]))
	}
	f.Message = iamMessage(&f)
	return f
}

// iamMessage is the first evidence of an AG007 or AG009 finding, and how the subject gets the role.
func iamMessage(f *Finding) string {
	first := &f.Evidence[0]
	message := first.Summary + andMore(len(f.Evidence)-1, "statement")
	switch {
	case len(first.IAM.Via) > 0:
		return "can assume IAM role " + first.IAM.Role + ", through " + strings.Join(first.IAM.Via, ", ") + ": " + message
	case f.Subject.Kind == KindServiceAccount:
		return "can assume IAM role " + first.IAM.Role + ": " + message
	default:
		return message
	}
}

func compareViolations(a, b eks.Violation) int {
	address := func(v *eks.Violation) string {
		if v.Role == nil {
			return ""
		}
		return iamRoleName(v.Role)
	}
	return cmp.Or(
		cmp.Compare(len(a.Via), len(b.Via)), slices.Compare(iamRoleNames(a.Via), iamRoleNames(b.Via)),
		cmp.Compare(address(&a), address(&b)), cmp.Compare(a.Policy, b.Policy), cmp.Compare(a.Source.File, b.Source.File),
		cmp.Compare(a.Source.Line, b.Source.Line), cmp.Compare(a.Sid, b.Sid), slices.Compare(a.Actions, b.Actions),
		slices.Compare(a.Resources, b.Resources), slices.Compare(a.Conditions, b.Conditions), slices.Compare(a.Denies, b.Denies),
		slices.Compare(a.Missing, b.Missing), slices.Compare(trustTexts(&a), trustTexts(&b)),
	)
}

// trustTexts writes the trust policy of the role, and those of the roles that lead to it with their name in front.
func trustTexts(v *eks.Violation) []string {
	if v.Role == nil {
		return nil
	}
	texts := slices.Clone(v.Role.Trust.Texts())
	for _, role := range v.Via { // who gets into the first one gets to the last one
		for _, text := range role.Trust.Texts() {
			texts = append(texts, iamRoleName(role)+": "+text)
		}
	}
	return texts
}

func iamEvidence(v *eks.Violation) Evidence {
	iam := &IAMEvidence{Policy: v.Policy, Sid: v.Sid, Actions: append([]string{}, v.Actions...), Missing: append([]string{}, v.Missing...), Trust: v.Trust,
		Resources: slices.Clone(v.Resources), Conditions: slices.Clone(v.Conditions), Denies: slices.Clone(v.Denies)}
	trust := "not linked to a role"
	if v.Role != nil {
		iam.Role, iam.Via = iamRoleName(v.Role), iamRoleNames(v.Via)
		trust = "role trust policy: " + v.Trust
		iam.TrustPolicy = trustTexts(v)
	}
	statement := ""
	if v.Sid != "" {
		statement = " (statement " + v.Sid + ")"
	}
	e := Evidence{IAM: iam, Summary: fmt.Sprintf("policy %s%s allows %s without a condition on %s (%s)",
		v.Policy, statement, strings.Join(v.Actions, ", "), strings.Join(v.Missing, ", "), trust)}
	if v.Source.File != "" {
		source := kube.Source(v.Source)
		e.Source = &source
	}
	return e
}

// iamWarnings says which IRSA bindings AG007 and AG009 could not judge. Without an inventory that is every annotated
// account of subjects; with one, the accounts whose role it does not contain.
func (r *resolver) iamWarnings(iam *eks.Inventory, subjects []Subject) []string {
	if iam == nil {
		annotated := slices.DeleteFunc(slices.Clone(subjects), func(s Subject) bool { return len(r.roleARNs(s)) == 0 })
		if len(annotated) == 0 {
			return nil
		}
		if len(annotated) == 1 {
			return []string{fmt.Sprintf("1 ServiceAccount is bound to an IAM role (%s) but --iam-dir was not given: AG007 and AG009 not evaluated (%s/%s)",
				eks.RoleARNAnnotation, annotated[0].Namespace, annotated[0].Name)}
		}
		return []string{fmt.Sprintf("%d ServiceAccounts are bound to IAM roles (%s) but --iam-dir was not given: AG007 and AG009 not evaluated (first: %s/%s)",
			len(annotated), eks.RoleARNAnnotation, annotated[0].Namespace, annotated[0].Name)}
	}
	var warnings []string
	for _, s := range subjects {
		for _, arn := range r.roleARNs(s) {
			if name := annotatedRole(arn); !hasRole(iam, name) {
				warnings = append(warnings, fmt.Sprintf("ServiceAccount %s/%s is bound to IAM role %s, which --iam-dir does not contain: AG007 and AG009 not evaluated for it",
					s.Namespace, s.Name, name))
			}
		}
	}
	return warnings
}

// annotatedRole is the name in a role ARN of an annotation, or the annotation itself when it is not a role ARN.
func annotatedRole(arn string) string { return cmp.Or(eks.RoleNameFromARN(arn), arn) }

func hasRole(iam *eks.Inventory, name string) bool {
	return slices.ContainsFunc(iam.Roles, func(role *eks.Role) bool { return role.Name == name })
}
