package render

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

// Baseline is what an earlier audit reported: the severity of each finding by its hash. That includes the supporting facts,
// because nobody looks at a finding that is left out.
type Baseline map[string]audit.Severity

// ParseBaseline reads the JSON output of an earlier audit.
func ParseBaseline(document []byte) (Baseline, error) {
	var earlier auditEnvelope
	if err := json.Unmarshal(document, &earlier); err != nil {
		return nil, fmt.Errorf("not the output of audit -o json: %w", err)
	}
	if earlier.Command != "audit" || earlier.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("not the output of audit -o json: command %q, schemaVersion %q", earlier.Command, earlier.SchemaVersion)
	}
	baseline := Baseline{}
	for i := range earlier.Findings {
		f := &earlier.Findings[i]
		if _, err := audit.ParseSeverity(string(f.Severity)); err != nil {
			return nil, fmt.Errorf("finding %d: %w", i, err)
		}
		baseline[hashOf(f, true)] = f.Severity
	}
	return baseline, nil
}

// RemoveFrom takes the findings that the baseline has out of the report and returns how many. One whose severity is
// higher now stays: it reaches more than it did.
func (b Baseline) RemoveFrom(r *audit.Report) int {
	known := map[audit.Subject]int{}
	before := len(r.Findings)
	r.Findings = slices.DeleteFunc(r.Findings, func(f audit.Finding) bool {
		severity, found := b[hashOf(&f, true)]
		if !found || !severity.AtLeast(f.Severity) {
			return false
		}
		known[f.Subject]++
		return true
	})
	for i := range r.Subjects {
		r.Subjects[i].Findings -= known[r.Subjects[i].Subject]
	}
	return before - len(r.Findings)
}
