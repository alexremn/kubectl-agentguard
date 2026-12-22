package render

import (
	"fmt"
	"io"
	"strings"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

const sectionIndent = "  " // of the lines of a section

// ExplainTable writes one subject's permissions, escalation paths and findings as human-readable sections.
// It does not write the warnings: they belong on stderr.
func ExplainTable(w io.Writer, e *audit.Explanation, color bool) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Subject:       %s\nBlast radius:  %s\n", Sanitize(e.Subject.String()), blastRadius(e, color))
	for _, role := range e.IAMRoles {
		state := "checked for AG007 and AG009 only"
		if !role.Assessed {
			state = "NOT assessed: " + role.Reason
		}
		fmt.Fprintf(&b, "IAM role:      %s (%s)\n", Sanitize(role.Name), Sanitize(state))
	}

	workloads := make([]string, 0, len(e.Workloads))
	for _, ref := range e.Workloads {
		workloads = append(workloads, ref.String())
	}
	writeLines(&b, "Workloads", workloads)
	writeLines(&b, "Bindings", bindingChains(e))
	if err := writeSection(&b, "Effective permissions", permissionRows(e.Permissions), false); err != nil {
		return err
	}
	writeLines(&b, "Escalation paths", escalationLines(e.EscalationPaths))
	if err := writeSection(&b, "Findings", findingRows(e.Findings), color); err != nil {
		return err
	}
	return flush(w, &b)
}

// blastRadius is the text of a blast radius. LOW without a finding is what is left when nothing matched, and must not read
// as a verdict.
func blastRadius(e *audit.Explanation, color bool) string {
	severity := e.BlastRadius
	switch {
	case severity == audit.SeverityLow && len(e.Findings) == 0:
		return "no rule matched, which is not proof of safety: the rules do not cover every permission"
	case color:
		return paint(string(severity))
	default:
		return string(severity)
	}
}

// bindingChains returns each distinct way from the subject to a role, in the order of the permissions.
func bindingChains(e *audit.Explanation) []string {
	var chains []string
	seen := map[string]bool{}
	for i := range e.Permissions {
		p := &e.Permissions[i]
		chain := fmt.Sprintf("%s -> %s -> %s  (scope %s)", e.Subject, p.Binding, p.Role, p.Scope)
		if p.Via != "" {
			chain += " via " + p.Via
		}
		if !seen[chain] {
			seen[chain] = true
			chains = append(chains, chain)
		}
	}
	return chains
}

func permissionRows(permissions []audit.Permission) [][]string {
	rows := make([][]string, 0, 1+len(permissions))
	rows = append(rows, []string{"SCOPE", "API GROUPS", "RESOURCES", "VERBS", "NAMES", "ROLE"})
	for i := range permissions {
		p := &permissions[i]
		resources := list(p.Resources)
		if len(p.NonResourceURLs) > 0 { // such a rule has no resources; unmarked, its "*" would read as all of them
			resources = "nonResourceURLs:" + list(p.NonResourceURLs)
		}
		rows = append(rows, []string{p.Scope, list(p.APIGroups), resources, list(p.Verbs), list(p.ResourceNames), p.Role.String()})
	}
	return rows
}

func escalationLines(paths []audit.EscalationPath) []string {
	var lines []string
	for i := range paths {
		p := &paths[i]
		lines = append(lines,
			p.Kind+": "+p.Description,
			fmt.Sprintf("  through %s -> %s  (scope %s)", p.Binding, p.Role, p.Scope))
		for _, target := range p.Targets {
			lines = append(lines, fmt.Sprintf("  reaches %s (%s)", target.Subject, target.BlastRadius))
		}
	}
	return lines
}

func findingRows(findings []audit.Finding) [][]string {
	rows := make([][]string, 0, 1+len(findings))
	rows = append(rows, []string{"SEVERITY", "RULE", "FINDING"})
	for i := range findings {
		f := &findings[i]
		rows = append(rows, []string{string(f.Severity), f.RuleID, f.Message})
	}
	return rows
}

// writeLines writes a section with one item per line, each of them sanitized.
func writeLines(b *strings.Builder, title string, lines []string) {
	b.WriteString("\n" + title + ":\n")
	if len(lines) == 0 {
		b.WriteString(sectionIndent + "none\n")
	}
	for _, line := range lines {
		b.WriteString(sectionIndent + Sanitize(line) + "\n")
	}
}

// writeSection writes a section that is a table. rows always holds the header.
func writeSection(b *strings.Builder, title string, rows [][]string, color bool) error {
	if len(rows) == 1 {
		writeLines(b, title, nil)
		return nil
	}
	b.WriteString("\n" + title + ":\n")
	return writeTable(b, sectionIndent, rows, color)
}
