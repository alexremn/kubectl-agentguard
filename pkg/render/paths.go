package render

import (
	"fmt"
	"io"
	"strings"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

type pathsEnvelope struct {
	SchemaVersion string `json:"schemaVersion"`
	Command       string `json:"command"`
	audit.PathReport
}

type pathChangesEnvelope struct {
	SchemaVersion string `json:"schemaVersion"`
	Command       string `json:"command"`
	audit.PathChanges
}

// PathsJSON writes the paths as JSON. command is the name of the command that asked for them.
func PathsJSON(w io.Writer, command string, r *audit.PathReport) error {
	return writeJSON(w, pathsEnvelope{SchemaVersion, command, *r})
}

// PathsYAML writes the paths as YAML.
func PathsYAML(w io.Writer, command string, r *audit.PathReport) error {
	return writeYAML(w, pathsEnvelope{SchemaVersion, command, *r})
}

// PathChangesJSON writes the changes as JSON. command is the name of the command that asked for them.
func PathChangesJSON(w io.Writer, command string, c *audit.PathChanges) error {
	return writeJSON(w, pathChangesEnvelope{SchemaVersion, command, *c})
}

// PathChangesYAML writes the changes as YAML.
func PathChangesYAML(w io.Writer, command string, c *audit.PathChanges) error {
	return writeYAML(w, pathChangesEnvelope{SchemaVersion, command, *c})
}

// PathChangesTable writes the added and the removed paths, one step per line. It does not write the warnings.
func PathChangesTable(w io.Writer, c *audit.PathChanges) error {
	var b strings.Builder
	write := func(title, none string, paths []audit.Path) {
		if len(paths) == 0 {
			b.WriteString(title + ": " + none + "\n")
			return
		}
		b.WriteString(title + ": " + count(len(paths), "path") + "\n")
		for i := range paths {
			lines := pathLines(&paths[i])
			lines[0] = paths[i].Goal + ": " + lines[0]
			for _, line := range lines {
				b.WriteString(sectionIndent + Sanitize(line) + "\n")
			}
		}
	}
	write("added", "none, which is not proof of safety: the steps do not cover every permission", c.Added)
	write("removed", "none", c.Removed)
	return flush(w, &b)
}

// pathLines returns a line about the path and one for each step.
func pathLines(p *audit.Path) []string {
	lines := make([]string, 0, 1+len(p.Steps))
	lines = append(lines, fmt.Sprintf("%s, %s", p.From, count(len(p.Steps), "step")))
	for i := range p.Steps {
		step := &p.Steps[i]
		line := fmt.Sprintf("  %d. %s -> %s: %s", i+1, step.Kind, step.To, step.Evidence.Summary)
		if step.Note != "" {
			line += " (" + step.Note + ")"
		}
		lines = append(lines, line)
	}
	return lines
}

// PathsTable writes the paths by goal, one step per line. It does not write the warnings: they belong on stderr.
func PathsTable(w io.Writer, r *audit.PathReport) error {
	var b strings.Builder
	for i, goal := range r.Goals {
		if i > 0 {
			b.WriteString("\n")
		}
		var lines []string
		n := 0
		for j := range r.Paths {
			p := &r.Paths[j]
			if p.Goal != goal {
				continue
			}
			n++
			lines = append(lines, pathLines(p)...)
		}
		if n == 0 {
			lines = []string{"no path found, which is not proof of safety: the steps do not cover every permission"}
		}
		text := fmt.Sprintf("%s: reached by %d of %s", goal, n, count(r.Subjects, "subject"))
		if r.Skipped > 0 {
			text += fmt.Sprintf(" (%d of Kubernetes itself left out)", r.Skipped)
		}
		b.WriteString(Sanitize(text) + "\n")
		for _, line := range lines {
			b.WriteString(sectionIndent + Sanitize(line) + "\n")
		}
	}
	return flush(w, &b)
}
