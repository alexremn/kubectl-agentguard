// Package eks reads AWS IAM policies from Terraform and JSON files and checks whether the permissions that
// can hand out IAM roles are tied to one EKS cluster and namespace.
package eks

import "strings"

// Source is where an IAM object was defined, with the same meaning as kube.Source. JSON inputs use Line 1.
type Source struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// Unknown replaces a value Terraform would compute at plan time.
const Unknown = "\x00unknown"

// RoleARNAnnotation is the ServiceAccount annotation that binds it to an IAM role (IRSA).
const RoleARNAnnotation = "eks.amazonaws.com/role-arn"

// Condition is one operator/key pair of a statement's Condition block.
type Condition struct {
	Operator, Key string
	Values        []string
}

// Statement is one statement of an IAM policy document.
type Statement struct {
	Sid        string
	Effect     string // "Allow" or "Deny"
	Actions    []string
	NotActions []string
	Resources  []string // Resource entries only

	// The entries of NotResource and NotPrincipal as texts. No rule reads them, but changing them changes what is allowed.
	NotResources, NotPrincipals []string

	Principals map[string][]string // principal type ("Service", "Federated", "AWS", "*") -> identifiers; nil for identity policies
	Conditions []Condition
	Source     Source

	// The addresses of the Terraform roles that the entries of Resources and Principals["AWS"] refer to, by their index.
	resourceRoles, principalRoles []string
}

// Document is one IAM policy document.
type Document struct {
	Name       string // Terraform address ("aws_iam_policy.agent", "data.aws_iam_policy_document.x") or "<file>#<json path>"
	Statements []Statement
	Incomplete bool // a part of the document is not in Statements, because it is not statically known or not readable
	ForPeople  bool // the input shows that users or groups have it, and no role
	Source     Source
}

// Role is an IAM role with the policies linked to it.
type Role struct {
	Name     string      // IAM role name when statically known, else ""
	Path     string      // "/team/", or "" when not known
	Account  string      // the number of its AWS account, or "" when not known
	ID       string      // "AROA...", which AWS shows in trust policies at times, or "" when not known
	Address  string      // Terraform address or "" for JSON
	Trust    *Document   // assume-role policy; nil when not found
	Policies []*Document // identity policies linked to the role

	namePattern string // what is known of a Name that is "": "*-agent" for "${var.env}-agent"

	Attached []*Document // customer managed policies of JSON files that the role has; Check audits them on their own, from Unattached
	Source   Source
}

// Association is an EKS Pod Identity association: the ServiceAccount that gets the role's credentials.
type Association struct {
	ClusterName, Namespace, ServiceAccount string
	Role                                   *Role
	Source                                 Source
}

// Inventory is everything Load found.
type Inventory struct {
	Roles        []*Role
	Unattached   []*Document            // identity policies not linked to any role
	Managed      map[string][]*Document // the customer managed policies of JSON files, by ARN
	Associations []Association
	Warnings     []string

	Access         []ClusterAccess
	AccessWarnings []string // about Access; they do not concern who reads only the policies

	targets []associationTarget       // what Load found, for linkTargets
	assumed map[*Role][]*Role         // the targets of associations by their role, where the files do not show what allows the step
	tags    map[*Document]sessionTags // what the associations of a role, by its trust policy, say about its sessions
}

// Violation is one Allow statement that Check or CheckAdmin reports. The comments on Actions, Missing and Trust are about
// Check: CheckAdmin has its own Actions, no Missing, and reports pinned roles too.
type Violation struct {
	Role    *Role    // nil for an unattached policy
	Via     []*Role  // the roles from which, one after the other, a pod gets to Role with sts:AssumeRole; nil when it gets Role itself
	Policy  string   // Document.Name
	Sid     string   // the statement's Sid, if any
	Actions []string // which of "iam:PassRole", "eks:CreatePodIdentityAssociation" the statement allows (canonical spelling, sorted)
	Missing []string // subset of "eks-cluster-name", "kubernetes-namespace" that no accepted condition pins, sorted
	Trust   string   // "pod-identity", "irsa", "other" or "none": what the role's trust policy is; never pinned when a Violation exists
	Source  Source

	Resources  []string // of the statement, as texts
	Conditions []string // of the statement, as texts: none of them limits it enough
	Denies     []string // the Deny statements of the policy about the same actions, as texts: they leave some of it open
}

// RoleNameFromARN returns the role name of an IAM role ARN without its path:
// "arn:aws:iam::123456789012:role/path/agent" gives "agent". It returns "" when arn is not a role ARN.
func RoleNameFromARN(arn string) string {
	const arnFields = 6 // arn:partition:service:region:account:resource
	parts := strings.SplitN(arn, ":", arnFields)
	if len(parts) != arnFields || parts[0] != "arn" || parts[2] != "iam" {
		return ""
	}
	path, ok := strings.CutPrefix(parts[5], "role/")
	if !ok {
		return ""
	}
	return path[strings.LastIndex(path, "/")+1:]
}
