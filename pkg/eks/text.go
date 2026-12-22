package eks

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Texts writes the statements of a document for people and for comparing two versions of it: the order of principals,
// actions, conditions and their values does not change them.
func (d *Document) Texts() []string {
	if d == nil {
		return nil
	}
	texts := make([]string, 0, len(d.Statements))
	for i := range d.Statements {
		texts = append(texts, d.Statements[i].text())
	}
	return texts
}

// principalTexts writes the principals by type. element is what they were decoded from, with the references to roles.
func principalTexts(principals map[string][]string, element any) []string {
	byType, _ := element.(map[string]any)
	if len(principals) == 0 {
		return nil
	}
	texts := make([]string, 0, len(principals))
	for kind, names := range principals {
		texts = append(texts, fmt.Sprintf("%s %q", kind, entryTexts(names, referencedRoles(byType[kind]))))
	}
	slices.Sort(texts)
	return texts
}

func (s *Statement) text() string {
	principals := make([]string, 0, len(s.Principals))
	for kind, names := range s.Principals {
		var addresses []string
		if kind == "AWS" {
			addresses = s.principalRoles
		}
		principals = append(principals, fmt.Sprintf("%s %q", kind, entryTexts(names, addresses)))
	}
	if len(s.NotPrincipals) > 0 {
		principals = append(principals, "all but "+strings.Join(s.NotPrincipals, ", "))
	}
	slices.Sort(principals)
	actions := strings.Join(plainTexts(s.Actions, nil), ", ")
	if len(s.NotActions) > 0 {
		actions = "all but " + strings.Join(plainTexts(s.NotActions, nil), ", ")
	}
	text := s.Effect + " " + actions
	if len(principals) > 0 {
		text += " to " + strings.Join(principals, ", ")
	}
	if resources := s.resourceTexts(); len(resources) > 0 {
		text += " on " + strings.Join(resources, ", ")
	}
	return strings.Join(append([]string{text}, s.conditionTexts()...), " if ")
}

// denyTexts writes the Deny statements that are about one of the actions.
func (d *Document) denyTexts(actions []string) []string {
	var texts []string
	for i := range d.Statements {
		s := &d.Statements[i]
		if s.Effect == "Deny" && slices.ContainsFunc(actions, func(action string) bool { return covers(s, action) }) {
			texts = append(texts, s.text())
		}
	}
	return texts
}

func (s *Statement) resourceTexts() []string {
	texts := plainTexts(s.Resources, s.resourceRoles)
	if len(s.NotResources) > 0 {
		texts = append(texts, "all but "+strings.Join(s.NotResources, ", "))
	}
	return texts
}

func (s *Statement) conditionTexts() []string {
	texts := make([]string, 0, len(s.Conditions))
	for _, c := range s.Conditions {
		texts = append(texts, fmt.Sprintf("%s %s %q", c.Operator, entryText(c.Key, ""), entryTexts(c.Values, nil)))
	}
	slices.Sort(texts)
	return texts
}

// entryTexts returns the entries of a list, sorted. addresses has the Terraform roles that they refer to, by their index.
func entryTexts(entries, addresses []string) []string {
	if len(entries) == 0 {
		return nil
	}
	texts := make([]string, 0, len(entries))
	for i, entry := range entries {
		texts = append(texts, entryText(entry, at(addresses, i)))
	}
	slices.Sort(texts)
	return texts
}

// plainTexts is entryTexts for a list that is joined without quotes. An entry that would read like more than one, or like
// the words around it, is quoted.
func plainTexts(entries, addresses []string) []string {
	texts := make([]string, 0, len(entries))
	for i, entry := range entries {
		text := entryText(entry, at(addresses, i))
		if strings.ContainsAny(entry, " ,\"") {
			text = strconv.Quote(text)
		}
		texts = append(texts, text)
	}
	slices.Sort(texts)
	return texts
}

func entryText(entry, address string) string {
	if address == "" {
		address = "(unknown)"
	}
	return strings.ReplaceAll(entry, Unknown, address)
}
