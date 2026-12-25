package audit

import (
	"fmt"
	"slices"
	"strings"
	"unicode"

	"k8s.io/apimachinery/pkg/labels"
)

// Keywords that mark an AI or automation identity. A token must be a whole word of the name, because it is part of
// ordinary words (aider of braider, devin of devinfra); a substring may be anywhere in it.
var (
	agentTokens = []string{
		"ai", "rag", "bot", "bots", "ci", "cd", "cicd", "argo", "flux", "n8n", "aider", "devin",
	}
	agentSubstrings = []string{
		"agent", "llm", "gpt", "mcp", "codex", "cursor", "openhands", "ollama", "copilot", "assistant", "openai", "anthropic",
		"claude", "gemini", "bedrock", "langchain", "langgraph", "crewai", "autogen", "genai", "automation", "runner", "pipeline",
		"deployer", "jenkins", "tekton", "atlantis", "terraform", "argocd", "gitlab", "github", "airflow", "workflow",
	}
)

// selectSubjects returns the subjects to audit, sorted, and a warning when it found no agent. hasIAMViolation tells
// which subjects AG007 or AG009 reports.
func (r *resolver) selectSubjects(opts Options, hasIAMViolation func(Subject) bool) ([]Subject, []string, error) {
	if len(opts.Subjects) > 0 {
		for _, s := range opts.Subjects {
			if !r.has(s) {
				return nil, nil, fmt.Errorf("%w: %s", ErrSubjectNotFound, s)
			}
		}
		named := slices.Clone(opts.Subjects)
		slices.SortFunc(named, compareSubjects)
		return slices.Compact(named), nil, nil
	}
	var selected []Subject
	foundAgent := false
	for _, s := range r.inNamespace(opts.Namespace) {
		broad := isBroadIdentity(s)
		if broad || hasIAMViolation(s) || r.isWanted(s, opts) {
			selected = append(selected, s)
			foundAgent = foundAgent || !broad
		}
	}
	if foundAgent || opts.AllSubjects || !slices.ContainsFunc(r.subjects, func(s Subject) bool { return !isBroadIdentity(s) }) {
		return selected, nil, nil
	}
	skipped := len(r.subjects) - len(selected)
	if opts.AgentSelector != nil {
		return selected, []string{fmt.Sprintf("no subject matched --agent-label (%d skipped): use --all-subjects or --subject", skipped)}, nil
	}
	return selected, []string{fmt.Sprintf(
		"no subject matched the AI/automation heuristics (%d skipped): use --all-subjects, --agent-label or --subject", skipped)}, nil
}

// skippedByName counts the subjects that the keyword heuristic left out and AllSubjects would not.
func (r *resolver) skippedByName(opts Options, selected []Subject) int {
	if len(opts.Subjects) > 0 || opts.AgentSelector != nil || opts.AllSubjects {
		return 0
	}
	n := 0
	for _, s := range r.inNamespace(opts.Namespace) {
		if _, found := slices.BinarySearchFunc(selected, s, compareSubjects); !found && !r.isBuiltIn(s) {
			n++
		}
	}
	return n
}

func (r *resolver) isWanted(s Subject, opts Options) bool {
	switch {
	case opts.AllSubjects:
		return !r.isBuiltIn(s)
	case opts.AgentSelector != nil:
		return r.matchesSelector(s, opts.AgentSelector)
	default:
		return r.looksLikeAgent(s)
	}
}

// inNamespace drops the ServiceAccounts of other namespaces and the groups of those ServiceAccounts, unless a RoleBinding
// in namespace names them. Users and other groups have no namespace.
func (r *resolver) inNamespace(namespace string) []Subject {
	if namespace == "" {
		return r.subjects
	}
	return slices.DeleteFunc(slices.Clone(r.subjects), func(s Subject) bool {
		home, hasHome := s.Namespace, s.Kind == KindServiceAccount
		if s.Kind == KindGroup {
			home, hasHome = strings.CutPrefix(s.Name, groupServiceAccounts+":")
		}
		return hasHome && home != namespace &&
			!slices.ContainsFunc(r.bindings[s], func(b *binding) bool { return b.namespace == namespace })
	})
}

// isBroadIdentity recognizes the identities that stand for many workloads or users, or for nobody in particular.
func isBroadIdentity(s Subject) bool {
	switch s.Kind {
	case KindUser:
		return s.Name == userAnonymous
	case KindGroup:
		return slices.Contains([]string{groupAuthenticated, groupUnauthenticated, groupServiceAccounts, groupMasters}, s.Name) ||
			strings.HasPrefix(s.Name, groupServiceAccounts+":")
	default:
		return false
	}
}

// isBuiltIn recognizes the identities that the cluster itself made, as long as they hold only what it gave them.
func (r *resolver) isBuiltIn(s Subject) bool { return r.isBootstrapIdentity(s) || r.isEKSIdentity(s) }

// eksIdentities has the users and groups that EKS makes for its own components, as of a cluster of version 1.37, with the
// names of their bindings other than their own name. It is a list, because anybody can call a group "eks:developers".
var eksIdentities = map[Subject][]string{
	{Kind: KindUser, Name: "eks:addon-manager"}:                 {eksAddonAdmin},
	{Kind: KindUser, Name: "eks:authenticator"}:                 nil,
	{Kind: KindUser, Name: "eks:az-poller"}:                     nil,
	{Kind: KindUser, Name: "eks:cluster-event-watcher"}:         nil,
	{Kind: KindUser, Name: "eks:coredns-autoscaler"}:            nil,
	{Kind: KindUser, Name: "eks:fargate-manager"}:               nil,
	{Kind: KindUser, Name: "eks:fargate-scheduler"}:             nil,
	{Kind: KindUser, Name: "eks:kms-storage-migrator"}:          nil,
	{Kind: KindUser, Name: "eks:network-policy-controller"}:     nil,
	{Kind: KindUser, Name: "eks:network-webhooks"}:              nil,
	{Kind: KindUser, Name: "eks:node-manager"}:                  nil,
	{Kind: KindUser, Name: "eks:nodewatcher"}:                   nil,
	{Kind: KindUser, Name: "eks:pod-identity-mutating-webhook"}: nil,
	{Kind: KindUser, Name: "eks:telemetry-server"}:              {"eks:telemetry-server:system:auth-delegator", "eks:telemetry-server:extension-apiserver-authentication-reader"},
	{Kind: KindUser, Name: "eks:vpc-resource-controller"}:       {"vpc-resource-controller-rolebinding", "eks-vpc-resource-controller-rolebinding"},
	{Kind: KindGroup, Name: "eks:kube-proxy-windows"}:           nil,
	{Kind: KindGroup, Name: "eks:service-operations"}:           nil,
}

const eksAddonAdmin = "eks:addon-cluster-admin" // the one binding of EKS to cluster-admin

// isEKSIdentity recognizes the identities of EKS itself. EKS puts no label on their bindings, so this is about names
// alone, and whoever can write bindings controls those.
func (r *resolver) isEKSIdentity(s Subject) bool {
	more, isListed := eksIdentities[s]
	return isListed && !r.offline && !slices.ContainsFunc(r.bindings[s], func(b *binding) bool {
		name := b.ref.Name
		return name != s.Name && !slices.Contains(more, name) || b.namespace != "" && b.namespace != systemNamespace ||
			b.isToClusterAdmin() && name != eksAddonAdmin
	})
}

// isBootstrapIdentity recognizes the identities of Kubernetes' own components, as long as they hold only what
// Kubernetes gave them. Offline there are none: the label that marks their bindings is part of the files under audit.
// This is a heuristic on names and labels, which whoever can write bindings in the cluster controls; an exact list of
// the upstream default bindings would replace it.
func (r *resolver) isBootstrapIdentity(s Subject) bool {
	if r.offline {
		return false
	}
	isAccount := s.Kind == KindServiceAccount
	if isAccount && s.Namespace != "kube-system" || !isAccount && !strings.HasPrefix(s.Name, "system:") {
		return false
	}
	return !slices.ContainsFunc(r.bindings[s], func(b *binding) bool {
		ownBinding := !isAccount || strings.HasSuffix(b.ref.Name, ":"+s.Name) || strings.HasSuffix(b.ref.Name, "-"+s.Name)
		return !b.bootstrap || b.isToClusterAdmin() || !ownBinding
	})
}

func (r *resolver) matchesSelector(s Subject, selector labels.Selector) bool {
	if s.Kind != KindServiceAccount {
		return false
	}
	for _, sa := range r.accounts[s] {
		if selector.Matches(labels.Set(sa.Labels)) {
			return true
		}
	}
	for _, w := range r.workloads[s] {
		if selector.Matches(labels.Set(w.Labels)) {
			return true
		}
	}
	return false
}

func (r *resolver) looksLikeAgent(s Subject) bool {
	texts := []string{s.Name}
	if s.Kind == KindServiceAccount {
		texts = append(texts, s.Namespace)
		for _, sa := range r.accounts[s] {
			for key, value := range sa.Labels {
				texts = append(texts, key[strings.LastIndex(key, "/")+1:], value)
			}
		}
		for _, w := range r.workloads[s] {
			texts = append(texts, w.Ref.Name)
			for _, value := range w.Labels {
				texts = append(texts, value)
			}
		}
	}
	return slices.ContainsFunc(texts, hasAgentKeyword)
}

func hasAgentKeyword(text string) bool {
	text = strings.ToLower(text)
	text = strings.ReplaceAll(text, "llment", "") // fulfillment, enrollment and installment are not about an LLM
	if slices.ContainsFunc(agentSubstrings, func(keyword string) bool { return strings.Contains(text, keyword) }) {
		return true
	}
	words := strings.FieldsFunc(text, func(c rune) bool { return !unicode.IsLetter(c) && !unicode.IsDigit(c) })
	return slices.ContainsFunc(words, func(word string) bool { return slices.Contains(agentTokens, word) })
}
