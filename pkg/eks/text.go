package eks

import (
	"fmt"
	"slices"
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

func (s *Statement) text() string {
	principals := make([]string, 0, len(s.Principals))
	for kind, names := range s.Principals {
		var addresses []string
		if kind == "AWS" {
			addresses = s.principalRoles
		}
		principals = append(principals, fmt.Sprintf("%s %q", kind, entryTexts(names, addresses)))
	}
	slices.Sort(principals)
	actions := strings.Join(entryTexts(s.Actions, nil), ", ")
	if len(s.NotActions) > 0 {
		actions = "all but " + strings.Join(entryTexts(s.NotActions, nil), ", ")
	}
	text := s.Effect + " " + actions + " to " + strings.Join(principals, ", ")
	return strings.Join(append([]string{text}, s.conditionTexts()...), " if ")
}

func (s *Statement) resourceTexts() []string { return entryTexts(s.Resources, s.resourceRoles) }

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
	texts := make([]string, 0, len(entries))
	for i, entry := range entries {
		texts = append(texts, entryText(entry, at(addresses, i)))
	}
	slices.Sort(texts)
	return texts
}

func entryText(entry, address string) string {
	if address != "" {
		return address
	}
	return strings.ReplaceAll(entry, Unknown, "(unknown)")
}
