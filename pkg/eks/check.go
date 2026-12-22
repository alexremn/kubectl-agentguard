package eks

import (
	"cmp"
	"slices"
	"strings"
)

// The session tags of EKS Pod Identity that limit a role to one cluster and one namespace.
const (
	clusterTag    = "eks-cluster-name"
	clusterARNTag = "eks-cluster-arn" // stricter than the name, so accepted in its place
	namespaceTag  = "kubernetes-namespace"
)

// The condition keys of a session tag: in an identity policy, and in the trust policy that lets the session in.
const (
	principalTagPrefix = "aws:PrincipalTag/"
	requestTagPrefix   = "aws:RequestTag/"
)

// podIdentityPrincipal is the service that assumes the roles of EKS Pod Identity.
const podIdentityPrincipal = "pods.eks.amazonaws.com"

// Values of Violation.Trust.
const (
	trustPodIdentity = "pod-identity"
	trustIRSA        = "irsa"
	trustOther       = "other"
	trustNone        = "none"
)

// dangerousActions can hand out an IAM role. Sorted.
var dangerousActions = []string{"eks:CreatePodIdentityAssociation", "iam:PassRole"}

// Check returns the statements of inv that allow iam:PassRole or eks:CreatePodIdentityAssociation without
// conditions on the EKS cluster and namespace session tags, sorted by position. It leaves out the policies that only users
// and groups have: no pod gets their permissions.
func Check(inv *Inventory) []Violation {
	var violations []Violation
	graph := newRoleGraph(inv, unpinned)
	for _, role := range graph.origins() {
		trust, _ := classifyTrust(role.Trust)
		violations = append(violations, checkPolicies(role.Policies, role, trust)...) // the Attached ones are in Unattached
	}
	violations = append(violations, graph.furtherViolations(func(role *Role) []Violation {
		trust, _ := classifyTrust(role.Trust)
		return checkPolicies(slices.Concat(role.Policies, role.Attached), role, trust)
	})...)
	for _, document := range inv.Unattached {
		if document.ForPeople {
			continue
		}
		violations = append(violations, checkPolicies([]*Document{document}, nil, trustNone)...)
	}
	slices.SortStableFunc(violations, func(a, b Violation) int {
		return cmp.Or(
			cmp.Compare(a.Source.File, b.Source.File),
			cmp.Compare(a.Source.Line, b.Source.Line),
			cmp.Compare(a.Policy, b.Policy),
			cmp.Compare(a.Sid, b.Sid),
		)
	})
	return violations
}

// checkPolicies checks the policies of one role, or one that has no role. A Deny covers only its own document: whether
// the role really has another one cannot be told from the files (count, a file that is not deployed, another account).
func checkPolicies(policies []*Document, role *Role, trust string) []Violation {
	var violations []Violation
	for _, document := range policies {
		possible := slices.DeleteFunc(slices.Clone(dangerousActions), func(action string) bool { return denies(document, action) })
		for i := range document.Statements {
			s := &document.Statements[i]
			missing := missingTags(s)
			if s.Effect != "Allow" || len(missing) == 0 {
				continue
			}
			allowed := slices.DeleteFunc(slices.Clone(possible), func(action string) bool { return !covers(s, action) })
			if len(allowed) == 0 {
				continue
			}
			violations = append(violations, Violation{
				Role: role, Policy: document.Name, Sid: s.Sid, Actions: allowed, Missing: missing, Trust: trust, Source: s.Source,
				Resources: s.resourceTexts(), Conditions: s.conditionTexts(), Denies: document.denyTexts(allowed),
			})
		}
	}
	return violations
}

// denies reports whether the document denies the action always and everywhere. In one that is not known completely,
// another statement may override the Deny.
func denies(document *Document, action string) bool {
	return !document.Incomplete && slices.ContainsFunc(document.Statements, func(s Statement) bool {
		everywhere := s.Resources == nil || slices.Contains(s.Resources, "*")
		return s.Effect == "Deny" && len(s.Conditions) == 0 && everywhere && covers(&s, action)
	})
}

// covers reports whether the statement is about the action, by Action or by NotAction.
func covers(s *Statement, action string) bool {
	matches := func(pattern string) bool { return matchWildcard(strings.ToLower(pattern), strings.ToLower(action)) }
	if len(s.NotActions) > 0 {
		return !slices.ContainsFunc(s.NotActions, matches)
	}
	return slices.ContainsFunc(s.Actions, matches)
}

// matchWildcard matches text against a pattern in which * is any text and ? any one character.
func matchWildcard(pattern, text string) bool {
	p, t := 0, 0
	star, resume := -1, 0 // the last * seen, and where its match ends so far
	for t < len(text) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, resume = p, t
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == text[t]):
			p++
			t++
		case star >= 0:
			resume++
			p, t = star+1, resume
		default:
			return false
		}
	}
	return strings.Trim(pattern[p:], "*") == ""
}

// missingTags returns the required session tags that the statement does not pin, sorted.
func missingTags(s *Statement) []string {
	var missing []string
	if !pinsTag(s, clusterTag) && !pinsTag(s, clusterARNTag) {
		missing = append(missing, clusterTag)
	}
	if !pinsTag(s, namespaceTag) {
		missing = append(missing, namespaceTag)
	}
	return missing
}

// pinsTag reports whether the statement applies only to sessions with a certain value of the tag: by a
// condition on the tag, or by the policy variable of the tag in another condition or in the resources. IAM needs
// only one of the values or resources to match, so every one of them must have the variable.
//
// Next to a condition of which nothing is known (a dynamic block) only the resources count: the Terraform
// provider merges conditions with the same operator and key, so the unknown one could add values to a literal one.
func pinsTag(s *Statement, tag string) bool {
	allHaveVariable := func(values []string) bool {
		return len(values) > 0 && !slices.ContainsFunc(values, func(v string) bool { return !limitedByVariable(v, tag) })
	}
	if allHaveVariable(s.Resources) {
		return true
	}
	if hasUnknownCondition(s) {
		return false
	}
	if requiresKey(s, principalTagPrefix+tag) {
		return true
	}
	return slices.ContainsFunc(s.Conditions, func(c Condition) bool {
		return isPositive(c.Operator) && !isChosenByCaller(c.Key) && allHaveVariable(c.Values)
	})
}

// hasUnknownCondition reports whether the statement has a condition of which nothing is known.
func hasUnknownCondition(s *Statement) bool {
	return slices.ContainsFunc(s.Conditions, func(c Condition) bool { return c.Operator == Unknown && c.Key == Unknown })
}

// limitedByVariable reports whether value contains the policy variable of the tag, and nowhere with a wildcard
// next to it: "*${aws:PrincipalTag/kubernetes-namespace}*" matches far more than that namespace. Text that is not
// statically known could be a wildcard.
func limitedByVariable(value, tag string) bool {
	value = strings.ReplaceAll(value, Unknown, "*")
	parts := strings.Split(strings.ToLower(value), "${"+strings.ToLower(principalTagPrefix)+tag+"}")
	for i, part := range parts {
		wildcardAfter := i > 0 && strings.TrimLeft(part, "*?") != part
		wildcardBefore := i < len(parts)-1 && strings.TrimRight(part, "*?") != part
		if wildcardAfter || wildcardBefore {
			return false
		}
	}
	return len(parts) > 1
}

// requiresKey reports whether a condition requires the key to have a certain value.
func requiresKey(s *Statement, key string) bool {
	return slices.ContainsFunc(s.Conditions, func(c Condition) bool { return strings.EqualFold(c.Key, key) && requiresValue(c) })
}

// requiresValue reports whether the condition is true only for certain fixed values of its key. A value with a
// policy variable is not fixed: it may be the very value it is compared with.
func requiresValue(c Condition) bool {
	return isPositive(c.Operator) && len(c.Values) > 0 && !slices.ContainsFunc(c.Values, func(value string) bool {
		return matchesAnything(value) || strings.Contains(value, "${")
	})
}

// possibleWildcards returns the keys of the StringLike conditions that count as a pin although their pattern
// could be a wildcard: session tags of which the start of the name is not known, and the subjects of an OIDC provider
// with a namespace that is not completely known.
func possibleWildcards(s *Statement) []string {
	var keys []string
	for _, c := range s.Conditions {
		if s.Effect == "Allow" && strings.EqualFold(c.Operator, "StringLike") && requiresNamespace(c) &&
			slices.ContainsFunc(c.Values, func(subject string) bool { return !isKnown(subjectNamespace(subject)) }) {
			keys = append(keys, c.Key)
			continue
		}
		isTagKey := slices.ContainsFunc([]string{clusterTag, clusterARNTag, namespaceTag}, func(tag string) bool {
			return strings.EqualFold(c.Key, principalTagPrefix+tag) || strings.EqualFold(c.Key, requestTagPrefix+tag)
		})
		isPattern := strings.HasSuffix(strings.ToLower(c.Operator), "stringlike")
		if s.Effect == "Allow" && isTagKey && isPattern && requiresValue(c) && slices.ContainsFunc(c.Values, func(value string) bool {
			return !isKnown(value) && matchesAnything(strings.ReplaceAll(value, Unknown, "*"))
		}) {
			keys = append(keys, c.Key)
		}
	}
	return keys
}

// isChosenByCaller reports whether a condition key is about the session or the request and not about the resource. The
// session always matches its own tags, and the caller sets the tags and headers of a request.
func isChosenByCaller(key string) bool {
	key = strings.ToLower(key)
	return slices.Contains([]string{"aws:useragent", "aws:referer", "aws:tagkeys"}, key) ||
		strings.HasPrefix(key, strings.ToLower(principalTagPrefix)) || strings.HasPrefix(key, strings.ToLower(requestTagPrefix))
}

// isPositive reports whether a condition operator is false for a request without the key. The IfExists,
// ForAllValues and Not variants are true for it, and Null does not look at the value.
func isPositive(operator string) bool {
	switch strings.TrimPrefix(strings.ToLower(operator), "foranyvalue:") {
	case "stringequals", "stringequalsignorecase", "stringlike":
		return true
	default:
		return false
	}
}

// matchesAnything reports whether the name in a tag value starts with a wildcard: "*", "*a*" (which matches
// nearly every namespace), or "arn:aws:eks:*:*:cluster/*" for a cluster ARN.
func matchesAnything(value string) bool {
	name := value[strings.LastIndex(value, "/")+1:]
	return strings.HasPrefix(name, "*") || strings.HasPrefix(name, "?")
}

// classifyTrust returns the kind of a trust policy and whether the policies of its role need no check. That is so
// when no statement trusts EKS (no pod gets the role, and the session tags exist only there), or when every
// Allow statement lets in only named clusters and namespaces: any of them is enough to get the role. Neither can
// be said of a document with unknown parts. The kind is the one of the first statement that lets in more.
func classifyTrust(trust *Document) (kind string, accepted bool) {
	if trust == nil {
		return trustNone, false
	}
	trustsEKS := false
	var openKind, pinnedKind string
	for i := range trust.Statements {
		s := &trust.Statements[i]
		if s.Effect != "Allow" {
			continue
		}
		statementKind, pinned := classifyTrustStatement(s)
		trustsEKS = trustsEKS || statementKind != trustOther || mayTrustEKS(s)
		if pinned {
			pinnedKind = cmp.Or(pinnedKind, statementKind)
		} else {
			openKind = cmp.Or(openKind, statementKind)
		}
	}
	kind = cmp.Or(openKind, pinnedKind, trustNone)
	return kind, !trust.Incomplete && (!trustsEKS || openKind == "")
}

// mayTrustEKS reports whether a pod may get the role by a statement that does not name EKS: everybody may, or
// the principals are not known well enough to rule it out.
func mayTrustEKS(s *Statement) bool {
	if requiresCIToken(s) {
		return false
	}
	if len(s.Principals) == 0 { // NotPrincipal
		return true
	}
	for principalType, identifiers := range s.Principals {
		var isPossible func(identifier string) bool
		switch principalType {
		case "AWS":
			isPossible = func(id string) bool { return id == "*" }
		case "CanonicalUser":
			continue
		case "Service":
			isPossible = func(id string) bool {
				// EC2 is what trusts a node role, and a pod can get that role from the instance metadata service.
				return strings.HasPrefix(id, "ec2.") || matchWildcard(strings.ReplaceAll(id, Unknown, "*"), podIdentityPrincipal)
			}
		case "Federated": // trustsOIDC knows an OIDC provider by the action
			isPossible = func(id string) bool { return !isKnown(id) && !isCIProvider(id) && countUnknown(s.Actions) > 0 }
		default:
			return true
		}
		if slices.ContainsFunc(identifiers, isPossible) {
			return true
		}
	}
	return false
}

func classifyTrustStatement(s *Statement) (kind string, pinned bool) {
	switch {
	case slices.Contains(s.Principals["Service"], podIdentityPrincipal):
		// Any other principal in the statement could choose the request tags itself.
		return trustPodIdentity, trustsOnlyPodIdentity(s) && pinsRequestTags(s)
	case trustsOIDC(s):
		return trustIRSA, pinsSubject(s)
	default:
		return trustOther, false
	}
}

func trustsOnlyPodIdentity(s *Statement) bool {
	return len(s.Principals) == 1 && slices.Equal(s.Principals["Service"], []string{podIdentityPrincipal})
}

// pinsRequestTags reports whether a Pod Identity trust statement names the cluster and the namespace.
func pinsRequestTags(s *Statement) bool {
	return requiresKey(s, requestTagPrefix+namespaceTag) &&
		(requiresKey(s, requestTagPrefix+clusterTag) || requiresKey(s, requestTagPrefix+clusterARNTag))
}

const oidcProvider = "oidc-provider/" // in the ARN of one, before its host

// ciProviders are the hosts of CI services that issue OIDC tokens to their own jobs only, never to a pod.
var ciProviders = []string{
	"token.actions.githubusercontent.com", "gitlab.com", "app.terraform.io", "oidc.circleci.com", "agent.buildkite.com", "api.bitbucket.org",
}

func isCIProvider(provider string) bool {
	_, url, _ := strings.Cut(provider, oidcProvider)
	host, _, _ := strings.Cut(url, "/")
	return slices.Contains(ciProviders, host)
}

// requiresCIToken reports whether the statement holds only for a token of a CI service: it requires a value for one of
// the keys that only such a token has. It tells when the provider is a reference to a Terraform resource.
func requiresCIToken(s *Statement) bool {
	return slices.ContainsFunc(s.Conditions, func(c Condition) bool {
		host, claim, _ := strings.Cut(strings.ToLower(c.Key), ":")
		return isPositive(c.Operator) && len(c.Values) > 0 && claim != "" && slices.Contains(ciProviders, host)
	})
}

// trustsOIDC reports whether the statement trusts an OIDC provider that could be the one of a cluster. A provider
// that Terraform creates in the same run has no static ARN; the web-identity action then tells it from a SAML provider.
func trustsOIDC(s *Statement) bool {
	return !requiresCIToken(s) && slices.ContainsFunc(s.Principals["Federated"], func(provider string) bool {
		return !isCIProvider(provider) && (strings.Contains(provider, oidcProvider) ||
			(!isKnown(provider) && covers(s, "sts:AssumeRoleWithWebIdentity")))
	})
}

// pinsSubject reports whether an IRSA trust statement names the namespaces of its ServiceAccounts. The OIDC
// provider already stands for the cluster.
func pinsSubject(s *Statement) bool { return slices.ContainsFunc(s.Conditions, requiresNamespace) }

// requiresNamespace reports whether the condition is true only for OIDC subjects of certain namespaces.
func requiresNamespace(c Condition) bool {
	return (strings.EqualFold(c.Operator, "StringEquals") || strings.EqualFold(c.Operator, "StringLike")) &&
		strings.HasSuffix(strings.ToLower(c.Key), ":sub") &&
		len(c.Values) > 0 && !slices.ContainsFunc(c.Values, func(subject string) bool {
		namespace := subjectNamespace(subject)
		return namespace == "" || strings.ContainsAny(namespace, "*?")
	})
}

// subjectNamespace returns the namespace of an OIDC subject system:serviceaccount:<namespace>:<name>, or "".
func subjectNamespace(subject string) string {
	rest, ok := strings.CutPrefix(subject, "system:serviceaccount:")
	namespace, name, _ := strings.Cut(rest, ":")
	if !ok || name == "" {
		return ""
	}
	return namespace
}
