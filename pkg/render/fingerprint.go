package render

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// fingerprintKey names the recipe of fingerprint. Change its version with the recipe.
const fingerprintKey = "agentguard/v3"

// gitHubFingerprintKey is the only key that GitHub code scanning reads. Without it GitHub's uploader hashes the
// source line instead, and a widened grant on the same line would match a dismissed alert. The value takes the
// form of the uploader's own, "<hash>:<occurrence>"; a subject has one finding per rule, so that is always 1.
const gitHubFingerprintKey = "primaryLocationLineHash"

// fingerprint identifies a finding between two runs: by its rule, its subject and the grants it rests on, so
// that widening a grant opens a new alert even where the old one was dismissed. Files, lines and wording do
// not count, and neither does the order of anything.
func fingerprint(f *audit.Finding) string { return hashOf(f, false) }

// hashOf hashes a finding with or without the supporting facts, such as the Secrets that an AG002 can read.
func hashOf(f *audit.Finding, withContext bool) string {
	grants := make([]string, 0, len(f.Evidence))
	for i := range f.Evidence {
		if withContext || !f.Evidence[i].Context {
			grants = append(grants, encodeGrant(&f.Evidence[i]))
		}
	}
	subject := kube.ObjectRef(f.Subject)
	sum := sha256.Sum256([]byte(encodeFields(f.RuleID, encodeRef(&subject), encodeSet(grants))))
	return hex.EncodeToString(sum[:])
}

func encodeGrant(e *audit.Evidence) string {
	iam := ""
	if e.IAM != nil {
		iam = encodeFields(e.IAM.Role, policyInFile(e.IAM.Policy), e.IAM.Sid, encodeSet(e.IAM.Actions), encodeSet(e.IAM.Missing),
			e.IAM.Trust, encodeSet(e.IAM.Resources), encodeSet(e.IAM.Conditions), encodeSet(e.IAM.TrustPolicy), encodeSet(e.IAM.Denies))
	}
	return encodeFields(e.Scope, encodeRef(e.Binding), encodeRef(e.Role),
		encodeSet(e.APIGroups), encodeSet(e.Resources), encodeSet(e.Verbs), encodeSet(e.ResourceNames),
		encodeRef(e.Workload), iam)
}

// policyInFile drops the file from the name of a policy read from JSON, "<file>#<json path>". The name of a
// policy read from Terraform is its address, which holds no "#".
func policyInFile(name string) string {
	if _, path, ok := strings.Cut(name, "#"); ok {
		return path
	}
	return name
}

func encodeRef(r *kube.ObjectRef) string {
	if r == nil {
		return ""
	}
	return encodeFields(r.Kind, r.Namespace, r.Name)
}

func encodeSet(entries []string) string {
	return encodeFields(slices.Sorted(slices.Values(entries))...)
}

// encodeFields puts its length in front of each field: names from manifests can hold any separator.
func encodeFields(fields ...string) string {
	var b strings.Builder
	for _, field := range fields {
		b.WriteString(strconv.Itoa(len(field)) + ":" + field)
	}
	return b.String()
}
