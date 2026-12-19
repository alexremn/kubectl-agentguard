package eks

import (
	"slices"
	"strings"
)

// escalation is an action whose holder is an administrator, or can become one.
type escalation struct {
	action string
	target string // the type of IAM object it changes; "" when one named object is as bad as all of them
}

// escalations are the well-known ways from some IAM permissions to all of them, and from IAM into a cluster. Sorted.
// iam:PassRole and eks:CreatePodIdentityAssociation are left to Check: what they lead to depends on other permissions.
var escalations = []escalation{
	{"eks:AssociateAccessPolicy", ""}, // the resource is the cluster, and the agent runs in one
	{"eks:CreateAccessEntry", ""},
	{"eks:UpdateAccessEntry", ""},
	{"iam:AddUserToGroup", "group"},
	{"iam:AttachGroupPolicy", "group"},
	{"iam:AttachRolePolicy", "role"},
	{"iam:AttachUserPolicy", "user"},
	{"iam:CreateAccessKey", "user"},
	{"iam:CreateLoginProfile", "user"},
	{"iam:CreatePolicyVersion", "policy"},
	{"iam:PutGroupPolicy", "group"},
	{"iam:PutRolePolicy", "role"},
	{"iam:PutUserPolicy", "user"},
	{"iam:SetDefaultPolicyVersion", "policy"},
	{"iam:UpdateAssumeRolePolicy", "role"},
	{"iam:UpdateLoginProfile", "user"},
}

// policyKeys are the condition keys that name the policy which an escalation hands out, or the boundary of who gets more
// permissions. tagKeys are the prefixes of those that name a tag of the object it changes. All other keys say who may
// use the permission, when and from where, or what the files cannot judge, such as the groups of an access entry.
var (
	policyKeys = []string{"iam:policyarn", "iam:permissionsboundary", "eks:policyarn"}
	tagKeys    = []string{"aws:resourcetag/", "iam:resourcetag/"}
)

// administrativePolicies are the AWS policies that a wildcard in a condition must not match. In a condition that names
// one policy, whatever managedPolicy knows is judged too.
var administrativePolicies = []string{
	":iam::aws:policy/AdministratorAccess",
	":iam::aws:policy/IAMFullAccess",
	":iam::aws:policy/PowerUserAccess",
	":eks::aws:cluster-access-policy/AmazonEKSAdminPolicy",
	":eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
}

var partitions = []string{"aws", "aws-cn", "aws-us-gov"}

// CheckAdmin returns the statements of inv that make their holder an administrator of AWS or of a cluster, or let it
// become one. Unlike Check it does not ask who can get the role, or the next one with sts:AssumeRole: whoever does can be
// hijacked. It leaves out the policies that only users and groups have, such as those of the administrators of the account.
// The Actions of a Violation are the entries of the statement, or the actions that its NotAction leaves in.
func CheckAdmin(inv *Inventory) []Violation {
	var violations []Violation
	attached := map[*Document]bool{}
	for _, role := range inv.Roles {
		trust, _ := classifyTrust(role.Trust)
		for _, document := range slices.Concat(role.Policies, role.Attached) {
			attached[document] = true
			violations = append(violations, adminStatements(document, role, trust, inv.Managed)...)
		}
	}
	for _, r := range reachedRoles(inv.Roles, everySession) {
		if r.previous == nil {
			continue
		}
		trust, _ := classifyTrust(r.role.Trust)
		for _, document := range slices.Concat(r.role.Policies, r.role.Attached) {
			found := adminStatements(document, r.role, trust, inv.Managed)
			for i := range found {
				found[i].Via = r.via()
			}
			violations = append(violations, found...)
		}
	}
	for _, document := range inv.Unattached {
		if !attached[document] && !document.ForPeople {
			violations = append(violations, adminStatements(document, nil, trustNone, inv.Managed)...)
		}
	}
	return violations
}

// adminStatements checks one document. managed has the customer managed policies that a condition may name.
func adminStatements(document *Document, role *Role, trust string, managed map[string][]*Document) []Violation {
	var violations []Violation
	possible := slices.DeleteFunc(slices.Clone(escalations), func(e escalation) bool { return denies(document, e.action) })
	for i := range document.Statements {
		s := &document.Statements[i]
		if s.Effect != "Allow" {
			continue
		}
		allowed := slices.DeleteFunc(slices.Clone(possible), func(e escalation) bool {
			return !covers(s, e.action) || !reaches(s.Resources, e, role) || isLimited(s, e, managed)
		})
		if len(allowed) > 0 {
			violations = append(violations, Violation{
				Role: role, Policy: document.Name, Sid: s.Sid, Actions: entriesFor(s, allowed), Trust: trust, Source: s.Source,
			})
		}
	}
	return violations
}

// entriesFor returns the Action entries that allow one of the escalations, or with NotAction the escalations.
func entriesFor(s *Statement, allowed []escalation) []string {
	if len(s.NotActions) > 0 {
		actions := make([]string, 0, len(allowed))
		for _, e := range allowed {
			actions = append(actions, e.action)
		}
		return actions
	}
	entries := slices.DeleteFunc(slices.Clone(s.Actions), func(entry string) bool {
		return !slices.ContainsFunc(allowed, func(e escalation) bool { return covers(&Statement{Actions: []string{entry}}, e.action) })
	})
	slices.Sort(entries)
	return slices.Compact(entries)
}

// reaches reports whether the resources of a statement leave the escalation open: every object of its type, or the role
// that holds the policy. Without a Resource, or with NotResource, they are not limited.
func reaches(resources []string, e escalation, role *Role) bool {
	return len(resources) == 0 || slices.ContainsFunc(resources, func(resource string) bool {
		return coversEvery(resource, e) || role != nil && coversOwnRole(resource, e, role.Name)
	})
}

// coversEvery reports whether a Resource entry stands for every object that the escalation could change: "*",
// "arn:aws:iam::123456789012:*" or "arn:aws:iam::123456789012:role/*".
func coversEvery(resource string, e escalation) bool {
	service, object, ok := splitARN(resource)
	actionService, _, _ := strings.Cut(e.action, ":")
	if !ok || !matchWildcard(service, actionService) {
		return false
	}
	kind, name, hasName := strings.Cut(object, "/")
	if e.target == "" {
		return matchWildcard(kind, "cluster") || matchWildcard(kind, "access-entry")
	}
	if !hasName {
		return strings.TrimRight(kind, "*?") != kind && matchWildcard(kind, e.target)
	}
	return matchWildcard(kind, e.target) && name != "" && strings.Trim(name, "*?/") == ""
}

// coversOwnRole reports whether a Resource entry stands for the role itself, which can then add to its own permissions.
// The path of a role is not known, so a name matches behind any path, but "role/team/*" does not.
func coversOwnRole(resource string, e escalation, role string) bool {
	if role == "" || e.action != "iam:AttachRolePolicy" && e.action != "iam:PutRolePolicy" {
		return false
	}
	_, object, _ := splitARN(resource)
	name, isRole := strings.CutPrefix(object, "role/")
	return isRole && (matchWildcard(name, role) || !matchesAnything(name) && matchWildcard(name[strings.LastIndex(name, "/")+1:], role))
}

// splitARN returns the service and the object of an ARN pattern. AWS completes one with too few fields with wildcards.
func splitARN(resource string) (service, object string, ok bool) {
	const fields, serviceField = 6, 2 // arn:partition:service:region:account:object
	parts := strings.SplitN(resource, ":", fields)
	if !matchWildcard(parts[0], "arn") && !strings.HasPrefix(resource, "*") {
		return "", "", false
	}
	for len(parts) < fields {
		parts = append(parts, "*")
	}
	return parts[serviceField], parts[fields-1], true
}

// isLimited reports whether a condition keeps the escalation from leading to administrator access. Next to a condition
// of which nothing is known none does, for the reason that pinsTag gives.
func isLimited(s *Statement, e escalation, managed map[string][]*Document) bool {
	return !slices.ContainsFunc(s.Conditions, func(c Condition) bool { return c.Operator == Unknown && c.Key == Unknown }) &&
		slices.ContainsFunc(s.Conditions, func(c Condition) bool { return limits(c, e, managed) })
}

// limits reports whether the condition holds only for harmless targets of the escalation. It must be false for a request
// without the key, and one value that lets in more is enough to spoil it.
func limits(c Condition, e escalation, managed map[string][]*Document) bool {
	operator := strings.TrimPrefix(strings.ToLower(c.Operator), "foranyvalue:")
	if !isPositive(operator) && operator != "arnequals" && operator != "arnlike" || len(c.Values) == 0 {
		return false
	}
	key := strings.ToLower(c.Key)
	isTag := slices.ContainsFunc(tagKeys, func(prefix string) bool { return strings.HasPrefix(key, prefix) })
	switch {
	case slices.Contains(policyKeys, key):
		return !slices.ContainsFunc(c.Values, func(v string) bool { return mayBeAdministrative(v, managed) })
	case isTag && e.target != "": // a tag of a cluster or an access entry leaves that one open
		// The value of a policy variable can be the one that the role itself is tagged with.
		return !slices.ContainsFunc(c.Values, func(v string) bool { return matchesAnything(v) || strings.Contains(v, "${") })
	default:
		return false
	}
}

// mayBeAdministrative reports whether the value of a condition can match a policy that gives administrative power. A
// customer managed policy that is not in managed counts as harmless if the value has at least the start of its name. So
// does a policy whose name is not statically known, for which unknownTarget warns.
func mayBeAdministrative(value string, managed map[string][]*Document) bool {
	if matchesAnything(value) || strings.Contains(value, "${") {
		return true
	}
	if !isKnown(value[strings.LastIndex(value, "/")+1:]) {
		return false
	}
	pattern := strings.ToLower(strings.ReplaceAll(value, Unknown, "*"))
	for _, policy := range administrativePolicies {
		if slices.ContainsFunc(partitions, func(partition string) bool {
			return matchWildcard(pattern, strings.ToLower("arn:"+partition+policy))
		}) {
			return true
		}
	}
	// Without managed: a policy may name itself, as the boundary of whom it creates.
	isAdministrative := func(document *Document) bool { return len(adminStatements(document, nil, trustNone, nil)) > 0 }
	for arn, documents := range managed {
		if matchWildcard(pattern, strings.ToLower(arn)) && slices.ContainsFunc(documents, isAdministrative) {
			return true
		}
	}
	document := managedPolicy(value, Source{})
	return document != nil && isAdministrative(document)
}

// unknownTarget returns the first escalation that an identity policy would leave open if what is not known of its
// Resource and Condition values were a wildcard, or "".
func unknownTarget(s *Statement) string {
	if s.Effect != "Allow" || s.Principals != nil {
		return ""
	}
	widen := func(values []string) []string {
		out := slices.Clone(values)
		for i, v := range out {
			out[i] = strings.ReplaceAll(v, Unknown, "*")
		}
		return out
	}
	widest := *s
	widest.Resources = widen(s.Resources)
	widest.Conditions = slices.Clone(s.Conditions)
	for i := range widest.Conditions {
		widest.Conditions[i].Values = widen(s.Conditions[i].Values)
	}
	isOpen := func(s *Statement, e escalation) bool { return reaches(s.Resources, e, nil) && !isLimited(s, e, nil) }
	for _, e := range escalations {
		if covers(s, e.action) && !isOpen(s, e) && isOpen(&widest, e) {
			return e.action
		}
	}
	return ""
}

// AdmitsPods reports whether a pod may get the role, as far as its trust policy tells.
func (r *Role) AdmitsPods() bool {
	return r.Trust == nil || r.Trust.Incomplete || slices.ContainsFunc(r.Trust.Statements, func(s Statement) bool {
		kind, _ := classifyTrustStatement(&s)
		return s.Effect == "Allow" && (kind != trustOther || mayTrustEKS(&s))
	})
}

// linkCustomerPolicies links the customer managed policies of JSON files to the roles that have them, for CheckAdmin, and
// marks those that only users and groups have.
func (s *scope) linkCustomerPolicies() {
	for _, a := range s.attachments {
		for _, role := range rolesNamed(s.roles, a.role) {
			role.Attached = append(role.Attached, s.policyARNs[a.arn]...)
		}
	}
	for arn, documents := range s.policyARNs {
		s.inv.Managed[arn] = append(s.inv.Managed[arn], documents...)
	}
	for arn := range s.peoplesARNs {
		// Without an ARN, in a plan that creates the policy, it is not known which one this is.
		if arn == "" || slices.ContainsFunc(s.attachments, func(a attachment) bool { return a.arn == arn }) {
			continue
		}
		for _, document := range s.policyARNs[arn] {
			document.ForPeople = true
		}
	}
}
