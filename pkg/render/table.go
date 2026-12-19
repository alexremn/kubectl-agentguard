package render

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

const columnGap = 2 // spaces between two columns

// AuditTable writes the findings as a human-readable table.
func AuditTable(w io.Writer, r *audit.Report, color bool) error {
	var b strings.Builder
	if len(r.Findings) == 0 {
		fmt.Fprintf(&b, "No findings in %s; %s\n", count(len(r.Subjects), "audited subject"), skipped(r))
		return flush(w, &b)
	}
	rows := [][]string{{"SEVERITY", "RULE", "SUBJECT", "SCOPE", "FINDING"}}
	subjects := map[audit.Subject]bool{}
	for i := range r.Findings {
		f := &r.Findings[i]
		subjects[f.Subject] = true
		rows = append(rows, []string{string(f.Severity), f.RuleID, f.Subject.String(), scopes(f.Evidence), f.Message})
	}
	if err := writeTable(&b, "", rows, color); err != nil {
		return err
	}
	n := countBySeverity(r.Findings)
	fmt.Fprintf(&b, "\n%s (%d critical, %d high, %d medium, %d low) in %d of %s; %s\n",
		count(len(r.Findings), "finding"), n.Critical, n.High, n.Medium, n.Low,
		len(subjects), count(len(r.Subjects), "audited subject"), skipped(r))
	return flush(w, &b)
}

// skipped says how many subjects were not audited, and how to audit those that only the keyword heuristic left out.
func skipped(r *audit.Report) string {
	text := count(r.Skipped, "subject") + " skipped"
	if r.SkippedByName > 0 {
		text += fmt.Sprintf(", %d of them because they do not look like an agent (--all-subjects audits them)", r.SkippedByName)
	}
	return text
}

// count returns "1 finding", "2 findings" and so on.
func count(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return fmt.Sprintf("%d %s", n, noun)
}

// scopes joins the distinct scopes of the evidence. AG007, AG008 and AG009 evidence has none.
func scopes(evidence []audit.Evidence) string {
	var all []string
	for i := range evidence {
		e := &evidence[i]
		if e.Scope != "" {
			all = append(all, e.Scope)
		}
	}
	slices.Sort(all)
	return list(slices.Compact(all))
}

// list joins the entries of one cell: "-" for none, and `""` for an empty entry (the core API group).
func list(entries []string) string {
	if len(entries) == 0 {
		return "-"
	}
	shown := make([]string, len(entries))
	for i, e := range entries {
		if e == "" {
			e = `""`
		}
		shown[i] = e
	}
	return strings.Join(shown, ",")
}

// writeTable lays out rows, the first of which is the header, and sanitizes every cell. With color, the first
// cell of every other row is painted as a severity. That happens after the layout, because tabwriter counts
// color codes as text and would shift the columns.
func writeTable(b *strings.Builder, indent string, rows [][]string, color bool) error {
	var plain strings.Builder
	tw := tabwriter.NewWriter(&plain, 0, 0, columnGap, ' ', 0)
	for _, row := range rows {
		cells := make([]string, len(row))
		for i, cell := range row {
			cells[i] = Sanitize(cell)
		}
		if _, err := fmt.Fprintln(tw, strings.Join(cells, "\t")); err != nil {
			return err
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	// Sanitized cells hold no line breaks, so line i is row i.
	for i, line := range strings.Split(strings.TrimSuffix(plain.String(), "\n"), "\n") {
		if color && i > 0 {
			severity := Sanitize(rows[i][0])
			line = paint(severity) + strings.TrimPrefix(line, severity)
		}
		b.WriteString(indent + line + "\n")
	}
	return nil
}

func flush(w io.Writer, b *strings.Builder) error {
	_, err := io.WriteString(w, b.String())
	return err
}

// severityCounts is the number of findings of each severity.
type severityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

func countBySeverity(findings []audit.Finding) severityCounts {
	var n severityCounts
	for i := range findings {
		f := &findings[i]
		switch f.Severity {
		case audit.SeverityCritical:
			n.Critical++
		case audit.SeverityHigh:
			n.High++
		case audit.SeverityMedium:
			n.Medium++
		case audit.SeverityLow:
			n.Low++
		}
	}
	return n
}
