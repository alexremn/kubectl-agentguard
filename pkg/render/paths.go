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

// PathsJSON writes the paths as JSON. command is the name of the command that asked for them.
func PathsJSON(w io.Writer, command string, r *audit.PathReport) error {
	return writeJSON(w, pathsEnvelope{SchemaVersion, command, *r})
}

// PathsYAML writes the paths as YAML.
func PathsYAML(w io.Writer, command string, r *audit.PathReport) error {
	return writeYAML(w, pathsEnvelope{SchemaVersion, command, *r})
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
			lines = append(lines, fmt.Sprintf("%s, %s", p.From, count(len(p.Steps), "step")))
			for k := range p.Steps {
				step := &p.Steps[k]
				line := fmt.Sprintf("  %d. %s -> %s: %s", k+1, step.Kind, step.To, step.Evidence.Summary)
				if step.Note != "" {
					line += " (" + step.Note + ")"
				}
				lines = append(lines, line)
			}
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
