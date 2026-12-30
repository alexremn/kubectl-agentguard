// Package audit resolves RBAC grants, evaluates the AG001-AG015 rules against them, and explains or narrows
// the permissions of one subject.
package audit

import (
	"errors"
	"fmt"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Severity ranks a finding, and the blast radius of a subject.
type Severity string

// The severities, in ascending order.
const (
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// ParseSeverity parses low, medium, high or critical in any letter case.
func ParseSeverity(s string) (Severity, error) {
	severity := Severity(strings.ToUpper(s))
	if severity.Rank() == 0 {
		return "", fmt.Errorf("invalid severity %q: want low|medium|high|critical", s)
	}
	return severity, nil
}

// Rank orders severities from LOW (1) to CRITICAL (4). An unknown severity ranks 0.
func (s Severity) Rank() int {
	switch s {
	case SeverityLow:
		return 1
	case SeverityMedium:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	default:
		return 0
	}
}

// AtLeast reports whether s is as severe as o or more.
func (s Severity) AtLeast(o Severity) bool { return s.Rank() >= o.Rank() }

// The kinds of Subject. The IAM kinds stand for IAM roles and policies that are not linked to a ServiceAccount.
const (
	KindServiceAccount = "ServiceAccount"
	KindUser           = "User"
	KindGroup          = "Group"
	KindIAMRole        = "IAMRole"
	KindIAMPolicy      = "IAMPolicy"
	KindIAMUser        = "IAMUser"
)

// Subject is an identity that holds permissions.
type Subject struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"` // ServiceAccount only
	Name      string `json:"name"`
}

// String returns "Kind/namespace/name", or "Kind/name" when Namespace is empty.
func (s Subject) String() string {
	return kube.ObjectRef(s).String()
}

// ErrSubjectNotFound is returned for a subject that is neither a ServiceAccount of the snapshot nor named by a binding.
var ErrSubjectNotFound = errors.New("subject not found")

// ParseSubject parses a subject given on the command line: "ns/name", "sa:ns/name", "serviceaccount:ns/name"
// or "system:serviceaccount:ns:name" for a ServiceAccount, "user:NAME" or "group:NAME" for the others in Kubernetes, and
// "iamrole:NAME" or "iamuser:NAME" for a principal of AWS, which only Paths knows.
// Kind prefixes are case-insensitive. A user name that denotes a ServiceAccount gives that ServiceAccount.
func ParseSubject(s string) (Subject, error) {
	if subject, ok := serviceAccountFromUsername(s); ok {
		return subject, nil
	}
	prefix, name, hasPrefix := strings.Cut(s, ":")
	if !hasPrefix {
		prefix, name = "sa", s
	}
	switch strings.ToLower(prefix) {
	case "sa", "serviceaccount":
		namespace, account, _ := strings.Cut(name, "/")
		if subject, ok := newServiceAccount(namespace, account); ok {
			return subject, nil
		}
	case "user":
		if subject, ok := serviceAccountFromUsername(name); ok {
			return subject, nil
		}
		if name != "" {
			return Subject{Kind: KindUser, Name: name}, nil
		}
	case "group":
		if name != "" {
			return Subject{Kind: KindGroup, Name: name}, nil
		}
	case "iamrole":
		if name != "" {
			return Subject{Kind: KindIAMRole, Name: name}, nil
		}
	case "iamuser":
		if name != "" {
			return Subject{Kind: KindIAMUser, Name: name}, nil
		}
	}
	return Subject{}, fmt.Errorf("invalid subject %q: want <namespace>/<name>, sa:<namespace>/<name>, serviceaccount:<namespace>/<name>, "+
		"system:serviceaccount:<namespace>:<name>, user:<name> or group:<name>, and for paths also iamrole:<name> or iamuser:<name>", s)
}

// serviceAccountFromUsername returns the ServiceAccount that the API server authenticates under username,
// "system:serviceaccount:<namespace>:<name>".
func serviceAccountFromUsername(username string) (Subject, bool) {
	rest, ok := strings.CutPrefix(username, "system:serviceaccount:")
	if !ok {
		return Subject{}, false
	}
	namespace, name, _ := strings.Cut(rest, ":")
	return newServiceAccount(namespace, name)
}

// newServiceAccount rejects empty parts and the separators of the subject syntax, which no object name contains.
func newServiceAccount(namespace, name string) (Subject, bool) {
	if namespace == "" || name == "" || strings.ContainsAny(namespace+name, ":/") {
		return Subject{}, false
	}
	return Subject{Kind: KindServiceAccount, Namespace: namespace, Name: name}, true
}

// Rule is the static description of one detection rule.
type Rule struct {
	ID                            string
	Severity                      Severity
	Title, Rationale, Remediation string
}

// Rules returns the detection rules, AG001 to AG015 in order.
func Rules() []Rule {
	return []Rule{
		{
			ID: "AG001", Severity: SeverityCritical,
			Title: "Container injection into running pods",
			Rationale: "Writing to pods/dynamic (Kubernetes 1.38+) or pods/ephemeralcontainers adds a container to a pod that is already running. " +
				"A prompt-injected or buggy agent can use it to run code of its choice inside existing pods.",
			Remediation: "Remove create, patch and update on pods/dynamic and pods/ephemeralcontainers from the role, " +
				"including wildcard entries such as */dynamic that match them.",
		},
		{
			ID: "AG002", Severity: SeverityCritical,
			Title: "Pod exec/attach/port-forward combined with secret access or multi-namespace scope",
			Rationale: "The subject can run commands in, attach to or open connections to running pods, and it can also read Secrets or do so in more than one namespace. " +
				"A prompt-injected or buggy agent can use that to take credentials or to act inside workloads that are not its own.",
			Remediation: "Remove create and get on pods/exec, pods/attach and pods/portforward. " +
				"If the agent needs one of them, grant it through a RoleBinding in a single namespace and remove get, list and watch on secrets from the same subject.",
		},
		{
			ID: "AG003", Severity: SeverityCritical,
			Title: "Wildcard permissions or cluster-admin",
			Rationale: "A * in verbs, resources or API groups grants everything it matches, including what is added to the cluster later, so a prompt-injected or buggy agent is not limited to what its task needs. " +
				"cluster-admin has * in all three: full control of the cluster, or of one namespace when a RoleBinding grants it.",
			Remediation: "Replace every * with the exact verbs, resources and API groups the agent needs, " +
				"and replace a binding to cluster-admin with a binding to a role written that way.",
		},
		{
			ID: "AG004", Severity: SeverityCritical,
			Title: "RBAC privilege escalation or control over admission",
			Rationale: "bind and escalate lift the check that stops a subject from granting permissions it does not hold, and impersonate lets it act as another identity, so a prompt-injected or buggy agent can go beyond its own role. " +
				"Write access to admission webhook configurations or admission policies lets it intercept, reject or alter API requests, or switch off the checks that they enforce.",
			Remediation: "Remove the bind, escalate and impersonate verbs; let a person or a deployment pipeline with its own identity create the bindings instead. " +
				"Remove create, update, patch, delete and deletecollection on mutatingwebhookconfigurations, validatingwebhookconfigurations, " +
				"mutatingadmissionpolicies, validatingadmissionpolicies and the bindings of these policies.",
		},
		{
			ID: "AG005", Severity: SeverityHigh,
			Title: "Unscoped secret access or ServiceAccount token minting",
			Rationale: "get, list or watch on secrets without resourceNames lets a prompt-injected or buggy agent read any Secret in the scope of the grant, not only its own. " +
				"create on serviceaccounts/token lets it obtain tokens for other ServiceAccounts and act with their permissions.",
			Remediation: "Grant only get on secrets, with resourceNames listing the Secrets the agent needs, and remove list and watch. " +
				"Remove create on serviceaccounts/token.",
		},
		{
			ID: "AG006", Severity: SeverityHigh,
			Title: "Destructive access to stateful workloads or namespaces",
			Rationale: "delete or deletecollection on StatefulSets, PersistentVolumeClaims, namespaces, CustomResourceDefinitions or database custom resources lets a prompt-injected or buggy agent remove stateful workloads and their data. " +
				"Deleting a namespace deletes everything in it, and deleting a CustomResourceDefinition deletes every object of that kind.",
			Remediation: "Remove delete and deletecollection on these resources from the role. " +
				"If a task needs such a deletion, run it under a separate identity that the agent cannot use.",
		},
		{
			ID: "AG007", Severity: SeverityHigh,
			Title: "EKS IAM role can pass roles or create Pod Identity associations without session-tag conditions",
			Rationale: "An IAM policy allows iam:PassRole or eks:CreatePodIdentityAssociation, and neither the policy nor a role trust policy ties that permission to one EKS cluster and namespace. " +
				"A prompt-injected or buggy agent that holds the role can hand other IAM roles to AWS services or to ServiceAccounts.",
			Remediation: "Remove the action, or for EKS Pod Identity add StringEquals conditions on aws:PrincipalTag/eks-cluster-name and aws:PrincipalTag/kubernetes-namespace to the statement, or on the same aws:RequestTag keys to the role's trust policy. " +
				"For IRSA, whose sessions carry no session tags, restrict the :sub condition of the trust policy to ServiceAccounts in named namespaces.",
		},
		{
			ID: "AG008", Severity: SeverityMedium,
			Title: "Privileged ServiceAccount token is automounted into workloads",
			Rationale: "The ServiceAccount has at least one finding from AG001 to AG006 or AG011 to AG015 and its token is mounted into the pods that run as it, so a prompt-injected or buggy agent in such a pod can use those permissions. " +
				"Whether the workload uses the token cannot be determined statically.",
			Remediation: "If the workload does not call the Kubernetes API, set automountServiceAccountToken: false in its pod spec. " +
				"If it does, reduce the ServiceAccount's permissions as the other findings describe.",
		},
		{
			ID: "AG009", Severity: SeverityCritical,
			Title: "IAM permissions that are or lead to administrator access",
			Rationale: "An IAM policy allows every action, or actions with which the holder can give itself any permission in AWS or in an EKS cluster, such as iam:AttachRolePolicy or eks:AssociateAccessPolicy. " +
				"A trust policy that names one ServiceAccount does not help: it limits who gets the role, not what a prompt-injected or buggy agent does with it.",
			Remediation: "Replace the policy with one that lists the actions and resources the agent needs. " +
				"If it must manage IAM, name the roles, users or policies in Resource, and never its own role, or require a permissions boundary with a condition on iam:PermissionsBoundary.",
		},
		{
			// The highest that a finding can have: GitHub ranks the results of a rule by the severity of the rule.
			ID: "AG010", Severity: SeverityCritical,
			Title: "Creating pods or workloads gives the power of a more privileged ServiceAccount",
			Rationale: "The subject can create pods, Deployments, Jobs or other workloads, or change existing ones, where a ServiceAccount has findings from AG001 to AG007, AG009 or AG011 to AG015 that the subject does not have. " +
				"A pod can run as any ServiceAccount of its namespace, so a prompt-injected or buggy agent can start one as that account and use its permissions in Kubernetes and AWS. " +
				"The finding takes the severity of the highest finding it reaches.",
			Remediation: "Run the agent's workloads in a namespace without privileged ServiceAccounts, or reduce the permissions of the ServiceAccounts that the finding names. " +
				"An admission policy that restricts serviceAccountName also closes the path, but the audit does not read admission policies.",
		},
		{
			ID: "AG011", Severity: SeverityCritical,
			Title: "Access to the kubelet API through nodes/proxy",
			Rationale: "nodes/proxy opens the API of the kubelet, which runs commands in every container of the node. get is enough for that, so it is not a read-only permission. " +
				"A prompt-injected or buggy agent can use it to act inside the workloads of all namespaces, past admission control and the audit log of the API server.",
			Remediation: "Remove every verb on nodes/proxy, including wildcard entries such as */proxy that match it. " +
				"For monitoring grant get on nodes/metrics, nodes/stats or nodes/log instead, whichever the agent reads, and where the kubelet has the feature KubeletFineGrainedAuthz also nodes/healthz, nodes/configz or nodes/pods.",
		},
		{
			ID: "AG012", Severity: SeverityCritical,
			Title: "Approving client certificates for the API server",
			Rationale: "The subject can approve CertificateSigningRequests of a signer whose certificates the API server accepts from clients. " +
				"Whoever gets a request approved there can log in under the name in it, which can be that of a component of the cluster, so a prompt-injected or buggy agent can hand out identities with more power than its own. " +
				"Such a certificate cannot be revoked before it expires.",
			Remediation: "Remove update and patch on certificatesigningrequests/approval, or approve on signers. " +
				"If the agent must approve certificates, limit approve with resourceNames to a signer of your own, such as example.com/internal.",
		},
		{
			ID: "AG013", Severity: SeverityHigh,
			Title: "Changing or deleting nodes",
			Rationale: "The labels and taints of a node decide which pods run there, also those that keep sensitive workloads apart, and deleting the Node object removes its pods. " +
				"A prompt-injected or buggy agent can move workloads to a node of its choice or take capacity away from the whole cluster.",
			Remediation: "Remove update, patch, delete and deletecollection on nodes from the role. " +
				"Leave labels, taints and the removal of nodes to the autoscaler or a pipeline with its own identity.",
		},
		{
			ID: "AG014", Severity: SeverityCritical,
			Title: "Writing Velero Backups, Restores or Schedules",
			Rationale: "A Backup names commands that Velero runs in pods, a Schedule makes Backups, and a Restore starts pods with the containers that it names. " +
				"Velero does this with its own permissions, not with those of whoever wrote the object, and its installer makes it cluster-admin, so a prompt-injected or buggy agent can act in the workloads of all namespaces. " +
				"Velero looks only at the objects in its own namespace: in another one the grant has no effect, and no use.",
			Remediation: "Remove create, patch and update on backups, restores and schedules of velero.io from the role. " +
				"Leave backups to the Schedules that an administrator wrote and restores to a person; an agent that reports on backups needs get, list and watch only.",
		},
		{
			ID: "AG015", Severity: SeverityHigh,
			Title: "Downloading Velero backups",
			Rationale: "Velero answers a DownloadRequest with a signed URL for a backup, which it writes into the status of the request. " +
				"Whoever can create a request and read it, also as the answer to a patch or a delete, gets the backup with the Secrets of the namespaces that it covers, whatever RBAC says about those Secrets, so a prompt-injected or buggy agent can take them out of the cluster. " +
				"Velero looks only at the requests in its own namespace.",
			Remediation: "Remove create on downloadrequests of velero.io from the role. " +
				"Reading them alone still shows the URLs of the requests that others make until they expire, so remove get, list, watch, patch and delete too unless the agent needs them.",
		},
	}
}

// RulesWith returns Rules and then the custom ones. AG008 and AG010 rest on the findings of other rules, so with custom
// rules their text names those too.
func RulesWith(custom []Rule) []Rule {
	rules := Rules()
	if len(custom) == 0 {
		return rules
	}
	text := strings.NewReplacer(" or AG011 to AG015 ", ", AG011 to AG015 or your own rules ")
	for i := range rules {
		rules[i].Rationale = text.Replace(rules[i].Rationale)
	}
	return append(rules, custom...)
}

// RuleByID returns the rule with the given ID.
func RuleByID(id string) (Rule, bool) {
	for _, r := range Rules() {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// Evidence is one fact behind a finding. Exactly one of Role, Workload, IAM is set.
type Evidence struct {
	Summary string `json:"summary"` // one line, human readable, built from the fields below

	// RBAC grant (AG001-AG006, AG010-AG015)
	Binding       *kube.ObjectRef `json:"binding,omitempty"`
	Role          *kube.ObjectRef `json:"role,omitempty"`
	Scope         string          `json:"scope,omitempty"`         // namespace, or "*" for cluster-wide
	Via           string          `json:"via,omitempty"`           // "Group/system:serviceaccounts" when the grant is inherited through a group; "" when direct
	APIGroups     []string        `json:"apiGroups,omitempty"`     // literal entries of the role rule that matched ("*" stays "*")
	Resources     []string        `json:"resources,omitempty"`     // literal entries that matched ("*/exec" stays "*/exec")
	Verbs         []string        `json:"verbs,omitempty"`         // literal entries that matched
	ResourceNames []string        `json:"resourceNames,omitempty"` // the rule's resourceNames, if any
	Context       bool            `json:"context,omitempty"`       // supporting fact (AG002: the secrets grant), not the grant to remove

	Workload *kube.ObjectRef `json:"workload,omitempty"` // AG008, and the step privileged-pod of a path
	IAM      *IAMEvidence    `json:"iam,omitempty"`      // AG007, AG009

	Source        *kube.Source `json:"source,omitempty"`        // where the role, workload or IAM statement is defined
	BindingSource *kube.Source `json:"bindingSource,omitempty"` // where the binding is defined
}

// IAMEvidence is the IAM statement behind an AG007 or AG009 finding. Missing is about AG007 only.
type IAMEvidence struct {
	Role    string   `json:"role,omitempty"`
	Via     []string `json:"via,omitempty"` // the roles that lead to Role with sts:AssumeRole, the one of the pod first
	Policy  string   `json:"policy"`
	Sid     string   `json:"sid,omitempty"`
	Actions []string `json:"actions"`
	Missing []string `json:"missing"`
	Trust   string   `json:"trust"`

	Resources  []string `json:"resources,omitempty"`  // of the statement
	Conditions []string `json:"conditions,omitempty"` // of the statement: none of them limits it enough
	Denies     []string `json:"denies,omitempty"`     // the Deny statements of the policy about the same actions: they leave some of it open
	// The statements of the trust policy of Role, and those of the roles in Via with their name in front.
	TrustPolicy []string `json:"trustPolicy,omitempty"`
}

// Finding is one rule that fired for one subject, with every fact that made it fire.
type Finding struct {
	RuleID      string     `json:"ruleId"`
	Severity    Severity   `json:"severity"`
	Title       string     `json:"title"`
	Subject     Subject    `json:"subject"`
	Message     string     `json:"message"`     // one line: what this subject can do and through what
	Rationale   string     `json:"rationale"`   // from the Rule
	Remediation string     `json:"remediation"` // from the Rule
	Evidence    []Evidence `json:"evidence"`
}

// SubjectResult summarizes one audited subject.
type SubjectResult struct {
	Subject     Subject  `json:"subject"`
	BlastRadius Severity `json:"blastRadius"`
	Findings    int      `json:"findings"`
}

// Report is the result of Audit.
type Report struct {
	Findings []Finding       `json:"findings"` // sorted: severity desc, subject (kind order SA, User, Group, IAMRole, IAMPolicy; namespace; name), rule ID
	Subjects []SubjectResult `json:"subjects"` // every audited subject, same subject order
	Skipped  int             `json:"skipped"`  // subjects seen but not selected
	Warnings []string        `json:"warnings"`

	SkippedByName int    `json:"-"` // those of Skipped that AllSubjects would select
	CustomRules   []Rule `json:"-"` // those that Audit evaluated besides Rules
}

// Permission is one rule of one role, reached through one binding.
type Permission struct {
	Scope           string         `json:"scope"`
	Binding         kube.ObjectRef `json:"binding"`
	Role            kube.ObjectRef `json:"role"`
	Via             string         `json:"via,omitempty"`
	APIGroups       []string       `json:"apiGroups,omitempty"`
	Resources       []string       `json:"resources,omitempty"`
	ResourceNames   []string       `json:"resourceNames,omitempty"`
	NonResourceURLs []string       `json:"nonResourceURLs,omitempty"`
	Verbs           []string       `json:"verbs"`
}

// Target is a privileged subject that an escalation path reaches.
type Target struct {
	Subject     Subject  `json:"subject"`
	BlastRadius Severity `json:"blastRadius"`
}

// EscalationPath is one way for a subject to act beyond its own permissions.
type EscalationPath struct {
	Kind        string         `json:"kind"`  // full-control | run-as | exec-into | mint-token | impersonate | rbac-escalate | admission-control
	Scope       string         `json:"scope"` // namespace or "*"
	Description string         `json:"description"`
	Role        kube.ObjectRef `json:"role"`
	Binding     kube.ObjectRef `json:"binding"`
	Targets     []Target       `json:"targets,omitempty"`
}

// IAMRole is an IAM role that a ServiceAccount is linked to. Assessed means that AG007 and AG009 looked at it, not that
// anything else did.
type IAMRole struct {
	Name     string `json:"name"`
	Assessed bool   `json:"assessed"`
	Reason   string `json:"reason,omitempty"` // why it was not assessed
}

// Explanation is the result of Explain. A BlastRadius of LOW says that no rule and no escalation path matched, not that
// the subject is harmless.
type Explanation struct {
	Subject         Subject          `json:"subject"`
	BlastRadius     Severity         `json:"blastRadius"`
	Permissions     []Permission     `json:"permissions"` // one entry per rule of each role reached through each binding: this is both the binding chain and the effective set
	EscalationPaths []EscalationPath `json:"escalationPaths"`
	Findings        []Finding        `json:"findings"`
	Workloads       []kube.ObjectRef `json:"workloads"`
	IAMRoles        []IAMRole        `json:"iamRoles"`
	Warnings        []string         `json:"warnings"`
}

// Removal is one permission that Suggest took away.
type Removal struct {
	RuleID        string   `json:"ruleId"`
	Scope         string   `json:"scope"`
	APIGroups     []string `json:"apiGroups,omitempty"`
	Resources     []string `json:"resources,omitempty"`
	Verbs         []string `json:"verbs,omitempty"`
	ResourceNames []string `json:"resourceNames,omitempty"`
	Reason        string   `json:"reason"`
	Replacement   string   `json:"replacement,omitempty"` // what took its place, if anything
}

// Suggestion is the result of Suggest.
type Suggestion struct {
	Subject      Subject              `json:"subject"`
	Roles        []rbacv1.Role        `json:"roles"`        // one per namespace that keeps namespaced permissions
	ClusterRoles []rbacv1.ClusterRole `json:"clusterRoles"` // zero or one
	Removed      []Removal            `json:"removed"`
	Notes        []string             `json:"notes"`
	Warnings     []string             `json:"warnings"`
}
