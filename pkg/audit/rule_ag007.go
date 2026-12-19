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
// else the role or the unattached policy itself.
func (r *resolver) iamViolations(iam *eks.Inventory) map[Subject][]eks.Violation {
	out := map[Subject][]eks.Violation{}
	if iam == nil {
		return out
	}
	violations := eks.Check(iam)
	for i := range violations {
		for _, owner := range r.iamOwners(iam, &violations[i]) {
			out[owner] = append(out[owner], violations[i])
		}
	}
	return out
}

func (r *resolver) iamOwners(iam *eks.Inventory, v *eks.Violation) []Subject {
	if v.Role == nil {
		return []Subject{{Kind: KindIAMPolicy, Name: v.Policy}}
	}
	var owners []Subject
	for i := range iam.Associations {
		a := &iam.Associations[i]
		sameRole := a.Role == v.Role || a.Role != nil && a.Role.Name != "" && a.Role.Name == v.Role.Name
		if subject, ok := associatedAccount(a); ok && sameRole {
			owners = append(owners, subject)
		}
	}
	for _, subject := range r.subjects {
		for _, arn := range r.roleARNs(subject) {
			if v.Role.Name != "" && eks.RoleNameFromARN(arn) == v.Role.Name {
				owners = append(owners, subject)
			}
		}
	}
	if len(owners) == 0 {
		return []Subject{{Kind: KindIAMRole, Name: iamRoleName(v.Role)}}
	}
	slices.SortFunc(owners, compareSubjects)
	return slices.Compact(owners)
}

func iamRoleName(role *eks.Role) string { return cmp.Or(role.Name, role.Address) }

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

func iamFinding(subject Subject, violations []eks.Violation) Finding {
	sorted := slices.SortedFunc(slices.Values(violations), compareViolations)
	f := newFinding("AG007", subject, "")
	for i := range sorted {
		f.Evidence = append(f.Evidence, iamEvidence(&sorted[i]))
	}
	first := &f.Evidence[0]
	f.Message = first.Summary + andMore(len(f.Evidence)-1, "statement")
	if subject.Kind == KindServiceAccount {
		f.Message = "can assume IAM role " + first.IAM.Role + ": " + f.Message
	}
	return f
}

func compareViolations(a, b eks.Violation) int {
	address := func(v *eks.Violation) string {
		if v.Role == nil {
			return ""
		}
		return iamRoleName(v.Role)
	}
	return cmp.Or(
		cmp.Compare(address(&a), address(&b)), cmp.Compare(a.Policy, b.Policy), cmp.Compare(a.Source.File, b.Source.File),
		cmp.Compare(a.Source.Line, b.Source.Line), cmp.Compare(a.Sid, b.Sid), slices.Compare(a.Actions, b.Actions),
	)
}

func iamEvidence(v *eks.Violation) Evidence {
	iam := &IAMEvidence{Policy: v.Policy, Sid: v.Sid, Actions: append([]string{}, v.Actions...), Missing: append([]string{}, v.Missing...), Trust: v.Trust}
	trust := "not linked to a role"
	if v.Role != nil {
		iam.Role = iamRoleName(v.Role)
		trust = "role trust policy: " + v.Trust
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
