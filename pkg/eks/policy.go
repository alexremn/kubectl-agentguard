package eks

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// policyDocument is a decoded IAM policy document.
type policyDocument struct {
	statements   []Statement
	added        int      // statements seen, left out or not
	lost         []string // warnings about statements that are missing here: the document is incomplete
	notes        []string // other warnings
	hasPrincipal bool     // a trust or resource policy, not an identity policy
}

// notPinned ends the warnings about a trust policy that is not completely known.
const notPinned = "; a role with this trust policy is audited as not pinned"

// warnings returns what the user must know about the document. isTrust: a role uses it as its trust policy.
func (p *policyDocument) warnings(isTrust bool) []string {
	out := slices.Clone(p.notes)
	for _, lost := range p.lost {
		if isTrust {
			lost += notPinned
		}
		out = append(out, lost)
	}
	return out
}

// document returns the decoded document under a name.
func (p *policyDocument) document(name string, source Source) *Document {
	return &Document{Name: name, Statements: p.statements, Incomplete: len(p.lost) > 0, Source: source}
}

// asPolicy returns v as an undecoded policy document, when v is one: an object with a Statement, or a string
// holding the JSON of such an object.
func asPolicy(v any) (map[string]any, bool) {
	if text, ok := v.(string); ok {
		if !strings.HasPrefix(strings.TrimSpace(text), "{") || json.Unmarshal([]byte(text), &v) != nil {
			return nil, false
		}
	}
	document, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	switch document["Statement"].(type) {
	case map[string]any, []any:
		return document, true
	default:
		return nil, false
	}
}

// decodePolicy decodes a document accepted by asPolicy; all its statements get the same source.
func decodePolicy(document map[string]any, source Source) policyDocument {
	statements, ok := document["Statement"].([]any)
	if !ok {
		statements = []any{document["Statement"]}
	}
	var p policyDocument
	for _, raw := range statements {
		p.add(raw, source)
	}
	return p
}

// add decodes one statement, and records which part of it cannot be audited.
func (p *policyDocument) add(raw any, source Source) {
	p.added++
	withRoles, _ := raw.(map[string]any)
	fields, ok := withoutRoleReferences(raw).(map[string]any)
	if !ok {
		p.lost = append(p.lost, fmt.Sprintf("statement %d: not statically known; statement not audited", p.added))
		return
	}
	statement, err := decodeStatement(fields)
	p.hasPrincipal = p.hasPrincipal || statement.Principals != nil
	label := strconv.Itoa(p.added)
	if statement.Sid != "" {
		label += " (" + statement.Sid + ")"
	}
	if err != nil {
		p.lost = append(p.lost, fmt.Sprintf("statement %s: %v; statement not audited", label, err))
		return
	}
	// An unknown entry stays in Actions, where it matches no action.
	if unknown := countUnknown(statement.Actions); unknown > 0 {
		p.notes = append(p.notes, fmt.Sprintf("statement %s: %d of %d Action entries not statically known; not audited",
			label, unknown, len(statement.Actions)))
	}
	for _, key := range possibleWildcards(&statement) {
		p.notes = append(p.notes, fmt.Sprintf("statement %s: the StringLike value of %s is not statically known and could be a wildcard; it is accepted as a pin",
			label, strings.ReplaceAll(key, Unknown, "(unknown)")))
	}
	if action := unknownTarget(&statement); action != "" {
		p.notes = append(p.notes, fmt.Sprintf("statement %s: %s is allowed with a Resource or Condition that is not statically known; it is audited as limited to specific targets",
			label, action))
	}
	statement.resourceRoles = referencedRoles(withRoles["Resource"])
	if byType, ok := withRoles["Principal"].(map[string]any); ok {
		statement.principalRoles = referencedRoles(byType["AWS"])
	}
	statement.NotResources = entryTexts(stringList(fields["NotResource"]), referencedRoles(withRoles["NotResource"]))
	statement.NotPrincipals = principalTexts(principals(fields["NotPrincipal"]), withRoles["NotPrincipal"])
	statement.Source = source
	p.statements = append(p.statements, statement)
}

// roleEntry matches an ARN that is a reference to a role, or ends in one: "arn:aws:iam::123456789012:role/team/${name}",
// "arn:aws:sts::123456789012:assumed-role/${name}/session".
var roleEntry = regexp.MustCompile(`^(?:.*:(?:role|assumed-role)/(?:.*/)?)?` + roleReference.String() + `(?:/[^/]*)?$`)

// referencedRoles returns, for every entry of a list, the address of the Terraform role that it names, or "". It returns
// nil when there is none.
func referencedRoles(v any) []string {
	entries := stringList(v)
	addresses := make([]string, len(entries))
	isAny := false
	for i, entry := range entries {
		if match := roleEntry.FindStringSubmatch(entry); match != nil {
			addresses[i], isAny = match[1], true
		}
	}
	if !isAny {
		return nil
	}
	return addresses
}

// decodeStatement decodes one statement. NotResource and NotPrincipal have no field of their own, but a
// statement that has one must not look as if it applied to everything: it gets an empty, non-nil Resources or
// Principals, while nil means that the element is absent.
func decodeStatement(fields map[string]any) (Statement, error) {
	s := Statement{
		Actions:    stringList(fields["Action"]),
		NotActions: stringList(fields["NotAction"]),
		Resources:  stringList(fields["Resource"]),
		Principals: principals(fields["Principal"]),
		Conditions: conditions(fields["Condition"]),
	}
	if sid, ok := fields["Sid"].(string); ok && isKnown(sid) {
		s.Sid = sid
	}
	if s.Resources == nil && fields["NotResource"] != nil {
		s.Resources = []string{}
	}
	if s.Principals == nil && fields["NotPrincipal"] != nil {
		s.Principals = map[string][]string{}
	}
	for name := range fields {
		if !isKnown(name) {
			return s, errors.New("an element name is only known at plan time")
		}
	}
	effect, ok := fields["Effect"].(string)
	if !ok || (effect != "Allow" && effect != "Deny") {
		return s, errors.New("the Effect is neither Allow nor Deny, or only known at plan time")
	}
	s.Effect = effect
	if countUnknown(s.NotActions) > 0 { // the unknown entry could be the one that excludes a dangerous action
		return s, errors.New("NotAction is not statically known")
	}
	return s, nil
}

// principals decodes "*" or {type: identifiers}. An undecodable element becomes an Unknown principal.
func principals(v any) map[string][]string {
	if v == nil {
		return nil
	}
	byType, ok := v.(map[string]any)
	if !ok {
		name := scalar(v)
		return map[string][]string{name: {name}}
	}
	out := make(map[string][]string, len(byType))
	for name, identifiers := range byType {
		out[name] = stringList(identifiers)
	}
	return out
}

// conditions decodes {operator: {key: values}}, sorted. An undecodable element becomes an Unknown condition:
// it pins nothing, and a Deny that has it does not count as unconditional.
func conditions(v any) []Condition {
	if v == nil {
		return nil
	}
	unknown := []Condition{{Operator: Unknown, Key: Unknown, Values: []string{Unknown}}}
	operators, ok := v.(map[string]any)
	if !ok {
		return unknown
	}
	var out []Condition
	for _, operator := range slices.Sorted(maps.Keys(operators)) {
		keys, ok := operators[operator].(map[string]any)
		if !ok {
			out = append(out, unknown...)
			continue
		}
		for _, key := range slices.Sorted(maps.Keys(keys)) {
			out = append(out, Condition{Operator: operator, Key: key, Values: stringList(keys[key])})
		}
	}
	return out
}

// stringList decodes "x" or ["x", "y"]; nil when the element is absent.
func stringList(v any) []string {
	switch v := v.(type) {
	case nil:
		return nil
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			out = append(out, scalar(item))
		}
		return out
	default:
		return []string{scalar(v)}
	}
}

// scalar returns a string, boolean or number as text and anything else (a CloudFormation function, say) as Unknown.
func scalar(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		return Unknown
	}
}

// isKnown reports whether no part of s is only known at plan time.
func isKnown(s string) bool { return !strings.Contains(s, Unknown) }

func countUnknown(values []string) int {
	count := 0
	for _, value := range values {
		if !isKnown(value) {
			count++
		}
	}
	return count
}
