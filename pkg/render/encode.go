package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"unicode/utf16"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

// AuditMeta is what the JSON and YAML envelopes say about the audit run itself.
type AuditMeta struct {
	Mode   string // "offline" or "live"
	FailOn audit.Severity
	Failed bool

	Accepted []Accepted // findings that exceptions took out of the report
}

type auditEnvelope struct {
	SchemaVersion string                `json:"schemaVersion"`
	Command       string                `json:"command"`
	Mode          string                `json:"mode"`
	FailOn        audit.Severity        `json:"failOn"`
	Failed        bool                  `json:"failed"`
	Summary       auditSummary          `json:"summary"`
	Subjects      []audit.SubjectResult `json:"subjects"`
	Findings      []audit.Finding       `json:"findings"`
	Accepted      []Accepted            `json:"accepted,omitempty"`
	Warnings      []string              `json:"warnings"`
}

type auditSummary struct {
	Subjects int            `json:"subjects"`
	Skipped  int            `json:"skipped"`
	Findings severityCounts `json:"findings"`
}

type explainEnvelope struct {
	SchemaVersion string `json:"schemaVersion"`
	Command       string `json:"command"`
	audit.Explanation
}

type suggestEnvelope struct {
	SchemaVersion string `json:"schemaVersion"`
	Command       string `json:"command"`
	audit.Suggestion
}

// AuditJSON writes the report as JSON.
func AuditJSON(w io.Writer, r *audit.Report, m AuditMeta) error {
	return writeJSON(w, newAuditEnvelope(r, m))
}

// AuditYAML writes the report as YAML.
func AuditYAML(w io.Writer, r *audit.Report, m AuditMeta) error {
	return writeYAML(w, newAuditEnvelope(r, m))
}

// ExplainJSON writes the explanation as JSON.
func ExplainJSON(w io.Writer, e *audit.Explanation) error {
	return writeJSON(w, newExplainEnvelope(e))
}

// ExplainYAML writes the explanation as YAML.
func ExplainYAML(w io.Writer, e *audit.Explanation) error {
	return writeYAML(w, newExplainEnvelope(e))
}

// SuggestJSON writes the suggestion as JSON.
func SuggestJSON(w io.Writer, s *audit.Suggestion) error {
	out := *s
	out.Roles, out.ClusterRoles = typedRoles(s.Roles), typedClusterRoles(s.ClusterRoles)
	out.Removed, out.Notes, out.Warnings = orEmpty(s.Removed), orEmpty(s.Notes), orEmpty(s.Warnings)
	return writeJSON(w, suggestEnvelope{SchemaVersion: SchemaVersion, Command: "suggest", Suggestion: out})
}

func newAuditEnvelope(r *audit.Report, m AuditMeta) auditEnvelope {
	return auditEnvelope{
		SchemaVersion: SchemaVersion, Command: "audit", Mode: m.Mode, FailOn: m.FailOn, Failed: m.Failed,
		Summary:  auditSummary{Subjects: len(r.Subjects), Skipped: r.Skipped, Findings: countBySeverity(r.Findings)},
		Subjects: orEmpty(r.Subjects), Findings: completeFindings(r.Findings), Accepted: m.Accepted, Warnings: orEmpty(r.Warnings),
	}
}

func newExplainEnvelope(e *audit.Explanation) explainEnvelope {
	out := *e
	out.Permissions = orEmpty(slices.Clone(e.Permissions))
	for i := range out.Permissions {
		out.Permissions[i].Verbs = orEmpty(out.Permissions[i].Verbs)
	}
	out.EscalationPaths, out.Workloads = orEmpty(e.EscalationPaths), orEmpty(e.Workloads)
	out.IAMRoles = orEmpty(e.IAMRoles)
	out.Findings, out.Warnings = completeFindings(e.Findings), orEmpty(e.Warnings)
	return explainEnvelope{SchemaVersion: SchemaVersion, Command: "explain", Explanation: out}
}

// orEmpty returns s, or an empty slice for a nil one, which would be written as null.
func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// completeFindings copies the findings with every nil list replaced by an empty one.
func completeFindings(findings []audit.Finding) []audit.Finding {
	out := orEmpty(slices.Clone(findings))
	for i := range out {
		evidence := orEmpty(slices.Clone(out[i].Evidence))
		for j := range evidence {
			if evidence[j].IAM != nil {
				iam := *evidence[j].IAM
				iam.Actions, iam.Missing = orEmpty(iam.Actions), orEmpty(iam.Missing)
				evidence[j].IAM = &iam
			}
		}
		out[i].Evidence = evidence
	}
	return out
}

// typedRoles copies the roles with apiVersion and kind set, so that each can be applied as it is written.
func typedRoles(roles []rbacv1.Role) []rbacv1.Role {
	out := orEmpty(slices.Clone(roles))
	for i := range out {
		out[i].TypeMeta = metav1.TypeMeta{APIVersion: rbacv1.SchemeGroupVersion.String(), Kind: "Role"}
		out[i].Rules = completeRules(out[i].Rules)
	}
	return out
}

// typedClusterRoles does for ClusterRoles what typedRoles does for Roles.
func typedClusterRoles(roles []rbacv1.ClusterRole) []rbacv1.ClusterRole {
	out := orEmpty(slices.Clone(roles))
	for i := range out {
		out[i].TypeMeta = metav1.TypeMeta{APIVersion: rbacv1.SchemeGroupVersion.String(), Kind: "ClusterRole"}
		out[i].Rules = completeRules(out[i].Rules)
	}
	return out
}

func completeRules(rules []rbacv1.PolicyRule) []rbacv1.PolicyRule {
	out := orEmpty(slices.Clone(rules))
	for i := range out {
		out[i].Verbs = orEmpty(out[i].Verbs)
	}
	return out
}

func writeJSON(w io.Writer, v any) error {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(escapeJSON(out.Bytes(), isUnsafe))
	return err
}

func writeYAML(w io.Writer, v any) error {
	out, err := marshalYAML(v)
	if err != nil {
		return err
	}
	_, err = w.Write(out)
	return err
}

// marshalYAML goes through the JSON tags, so the keys are those of the JSON output. It is yaml.Marshal, which
// reads that JSON back as YAML, with an escape step in between: unescaped, YAML rejects some characters and
// turns U+0085 into a space, so one odd name in a manifest would fail the output.
func marshalYAML(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return yaml.JSONToYAML(escapeJSON(raw, func(r rune) bool {
		return r >= 0x7F && r <= 0x9F || r == '\uFFFE' || r == '\uFFFF'
	}))
}

// escapeJSON writes the characters beyond ASCII that match, and U+007F, as \uXXXX. The value stays the same:
// such characters occur only inside the strings of encoded JSON.
func escapeJSON(encoded []byte, match func(rune) bool) []byte {
	var out bytes.Buffer
	for _, r := range string(encoded) {
		if r <= '~' || !match(r) {
			out.WriteRune(r)
			continue
		}
		for _, unit := range utf16.AppendRune(nil, r) {
			fmt.Fprintf(&out, `\u%04x`, unit)
		}
	}
	return out.Bytes()
}
