package audit

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// CustomRule is a rule that the user wrote. It reports whoever holds at least one of its permissions.
type CustomRule struct {
	Rule
	probes []probe
}

func (c *CustomRule) check(grants []grant) (string, []item) {
	hits := scan(grants, c.probes)
	for _, p := range c.probes {
		if slices.Contains(p.verbs, "create") && !slices.Contains(p.verbs, "patch") && !strings.Contains(p.resource, "/") {
			hits = append(hits, slices.DeleteFunc(applyHits(grants, p), func(h hit) bool {
				g := &grants[h.grant]
				return g.isFullWildcard() || p.clusterScoped && g.namespace != ""
			})...)
		}
	}
	items := itemsOf(grants, mergeVerbs(hits))
	if len(items) == 0 {
		return "", nil
	}
	return message(c.Title, items), items
}

func (r *resolver) customRules() []Rule {
	rules := make([]Rule, 0, len(r.custom))
	for i := range r.custom {
		rules = append(rules, r.custom[i].Rule)
	}
	return rules
}

// findingOnOthers is newFinding for AG008 and AG010, see RulesWith.
func (r *resolver) findingOnOthers(ruleID string, subject Subject, text string) Finding {
	rules := RulesWith(r.customRules())
	return rules[slices.IndexFunc(rules, func(rule Rule) bool { return rule.ID == ruleID })].finding(subject, text)
}

var (
	customID     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{0,63}$`)
	builtInID    = regexp.MustCompile(`^(?i)AG\d+$`) // also those of later versions
	ruleVerb     = regexp.MustCompile(`^[a-z][a-z0-9:-]*$`)
	ruleResource = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)*(/[a-z0-9-]+)?$`)
)

// knownVerbs are those that Kubernetes checks. Another one can be meant, because a controller can check any.
var knownVerbs = []string{
	"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection",
	"use", "bind", "escalate", "impersonate", "approve", "sign", "attest",
}

// knownSubresources are those of Kubernetes, and what a custom resource can have.
var knownSubresources = []string{
	"approval", "attach", "binding", "dynamic", "ephemeralcontainers", "eviction", "exec", "finalize", "finalizers", "log",
	"portforward", "proxy", "resize", "scale", "status", "token",
	"checkpoint", "configz", "healthz", "metrics", "pods", "spec", "stats", // of nodes, for the API of the kubelet
}

// ParseRules reads a file of custom rules. Whatever it does not understand is an error. The notes are about permissions
// that look misspelt: a rule about them would never fire.
func ParseRules(content []byte) (rules []CustomRule, notes []string, err error) {
	list, err := kube.ReadList(content, "rules")
	if err != nil {
		return nil, nil, err
	}
	if len(list) == 0 {
		return nil, nil, errors.New("it has no rule")
	}
	for i := range list {
		rule, unusual, err := newCustomRule(list[i])
		if err != nil {
			return nil, nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
		if slices.ContainsFunc(rules, func(other CustomRule) bool { return other.ID == rule.ID }) {
			return nil, nil, fmt.Errorf("rule %d: %s is there twice", i+1, rule.ID)
		}
		for _, note := range unusual {
			notes = append(notes, "rule "+rule.ID+": "+note)
		}
		rules = append(rules, rule)
	}
	return rules, notes, nil
}

func newCustomRule(entry any) (rule CustomRule, notes []string, err error) {
	var severity string
	var anyOf any
	text := map[string]*string{"id": &rule.ID, "severity": &severity, "title": &rule.Title, "rationale": &rule.Rationale, "remediation": &rule.Remediation}
	if err := kube.ReadFields(entry, text, map[string]*any{"anyOf": &anyOf}); err != nil {
		return rule, nil, err
	}
	permissions, _ := anyOf.([]any)
	if len(permissions) == 0 || slices.Contains([]string{rule.ID, severity, rule.Title, rule.Rationale, rule.Remediation}, "") {
		return rule, nil, errors.New("it needs an id, a severity, a title, a rationale, a remediation and a list anyOf of permissions")
	}
	if !customID.MatchString(rule.ID) {
		return rule, nil, fmt.Errorf("id %q must be a letter and then up to 63 letters, digits, dots, dashes or underscores", rule.ID)
	}
	if builtInID.MatchString(rule.ID) {
		return rule, nil, fmt.Errorf("id %q: AG and a number is for the rules of this tool", rule.ID)
	}
	if rule.Severity, err = ParseSeverity(severity); err != nil {
		return rule, nil, err
	}
	for i := range permissions {
		p, unusual, err := newCustomProbe(permissions[i])
		if err != nil {
			return rule, nil, fmt.Errorf("permission %d: %w", i+1, err)
		}
		rule.probes = append(rule.probes, p)
		notes = append(notes, unusual...)
	}
	return rule, notes, nil
}

// newCustomProbe reads verbs and a resource, which is written TYPE[.GROUP][/SUBRESOURCE].
func newCustomProbe(entry any) (p probe, notes []string, err error) {
	var resource string
	var verbs any
	if err := kube.ReadFields(entry, map[string]*string{"resource": &resource}, map[string]*any{"verbs": &verbs}); err != nil {
		return p, nil, err
	}
	list, _ := verbs.([]any)
	if len(list) == 0 || resource == "" {
		return p, nil, errors.New("it needs a list of verbs and a resource")
	}
	for _, value := range list {
		verb, _ := value.(string)
		if !ruleVerb.MatchString(verb) {
			return p, nil, fmt.Errorf("verb %q must be one verb in small letters, as a role has it, and no wildcard", fmt.Sprint(value))
		}
		if !slices.Contains(knownVerbs, verb) && !strings.HasPrefix(verb, "impersonate") {
			notes = append(notes, fmt.Sprintf("%q is no verb of Kubernetes", verb))
		}
		p.verbs = append(p.verbs, verb)
	}
	if !ruleResource.MatchString(resource) {
		return p, nil, fmt.Errorf("resource %q must be TYPE[.GROUP][/SUBRESOURCE] in small letters, such as applications.argoproj.io or pods/exec, and no wildcard", resource)
	}
	kind, subresource, _ := strings.Cut(resource, "/")
	if apiVersion.MatchString(subresource) {
		return p, nil, fmt.Errorf("resource %q must be without the version %s", resource, subresource)
	}
	if subresource != "" && !slices.Contains(knownSubresources, subresource) {
		notes = append(notes, fmt.Sprintf("%q is no subresource of Kubernetes", subresource))
	}
	access, note, err := ParseAccess(p.verbs[0], kind, subresource, "")
	switch {
	case err != nil:
		return p, nil, err
	case note != "" && !strings.Contains(kind, "."):
		return p, nil, fmt.Errorf("resource %q is no type that this tool knows without its API group: write TYPE.GROUP", resource)
	case note != "":
		notes = append(notes, note)
	}
	p.group, p.resource, p.clusterScoped = access.Group, access.resource(), access.clusterScoped
	return p, notes, nil
}
