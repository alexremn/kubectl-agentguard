package render

import (
	"io"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

const (
	sarifSchema  = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	sarifVersion = "2.1.0"
	toolName     = "kubectl-agentguard"
	toolURI      = "https://github.com/alexremn/kubectl-agentguard"
	sourceRoot   = "%SRCROOT%" // what SARIF viewers replace with the root of the checkout
	stdinFile    = "<stdin>"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string              `json:"id"`
	Name                 string              `json:"name,omitempty"`
	ShortDescription     sarifText           `json:"shortDescription"`
	FullDescription      sarifText           `json:"fullDescription"`
	Help                 sarifText           `json:"help"`
	DefaultConfiguration sarifConfiguration  `json:"defaultConfiguration"`
	Properties           sarifRuleProperties `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifConfiguration struct {
	Level string `json:"level"`
}

type sarifRuleProperties struct {
	SecuritySeverity string   `json:"security-severity"`
	Tags             []string `json:"tags"`
}

type sarifResult struct {
	RuleID              string                `json:"ruleId"`
	RuleIndex           int                   `json:"ruleIndex"`
	Level               string                `json:"level"`
	Message             sarifText             `json:"message"`
	Locations           []sarifLocation       `json:"locations"`
	RelatedLocations    []sarifLocation       `json:"relatedLocations,omitempty"`
	PartialFingerprints map[string]string     `json:"partialFingerprints"`
	Properties          sarifResultProperties `json:"properties"`
}

type sarifResultProperties struct {
	Severity audit.Severity `json:"severity"`
	Subject  string         `json:"subject"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogicalLocation struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

// SARIF writes the report as a SARIF 2.1.0 log; version is the version of this tool.
func SARIF(w io.Writer, r *audit.Report, version string) error {
	rules := audit.RulesWith(r.CustomRules)
	descriptors := make([]sarifRule, 0, len(rules))
	for _, rule := range rules {
		level, score := sarifSeverity(rule.Severity)
		descriptors = append(descriptors, sarifRule{
			ID: rule.ID, Name: pascalCase(rule.Title),
			ShortDescription: sarifText{rule.Title}, FullDescription: sarifText{rule.Rationale}, Help: sarifText{rule.Remediation},
			DefaultConfiguration: sarifConfiguration{level},
			Properties:           sarifRuleProperties{SecuritySeverity: score, Tags: []string{"security", "kubernetes"}},
		})
	}
	results := make([]sarifResult, 0, len(r.Findings))
	for i := range r.Findings {
		f := &r.Findings[i]
		index := slices.IndexFunc(rules, func(rule audit.Rule) bool { return rule.ID == f.RuleID })
		results = append(results, newSARIFResult(f, index))
	}
	return writeJSON(w, sarifLog{
		Schema: sarifSchema, Version: sarifVersion,
		Runs: []sarifRun{{
			Tool:    sarifTool{sarifDriver{Name: toolName, Version: version, InformationURI: toolURI, Rules: descriptors}},
			Results: results,
		}},
	})
}

func newSARIFResult(f *audit.Finding, ruleIndex int) sarifResult {
	subject := f.Subject.String()
	hash := fingerprint(f)
	level, _ := sarifSeverity(f.Severity)
	primary, related := sarifSources(f.Evidence)
	location := sarifLocation{LogicalLocations: []sarifLogicalLocation{{FullyQualifiedName: subject, Kind: "resource"}}}
	if primary != nil {
		location.PhysicalLocation = newPhysicalLocation(*primary)
	}
	relatedLocations := make([]sarifLocation, 0, len(related))
	for _, source := range related {
		relatedLocations = append(relatedLocations, sarifLocation{PhysicalLocation: newPhysicalLocation(source)})
	}
	return sarifResult{
		RuleID: f.RuleID, RuleIndex: ruleIndex, Level: level,
		Message:             sarifText{subject + ": " + f.Message},
		Locations:           []sarifLocation{location},
		RelatedLocations:    relatedLocations,
		PartialFingerprints: map[string]string{fingerprintKey: hash, gitHubFingerprintKey: hash + ":1"},
		Properties:          sarifResultProperties{Severity: f.Severity, Subject: subject},
	}
}

// sarifSeverity returns the SARIF level and the security-severity score that GitHub ranks alerts by.
func sarifSeverity(s audit.Severity) (level, score string) {
	switch s {
	case audit.SeverityCritical:
		return "error", "9.5"
	case audit.SeverityHigh:
		return "error", "8.0"
	case audit.SeverityMedium:
		return "warning", "5.5"
	default:
		return "note", "2.0"
	}
}

// sarifSources returns the source to report a finding at and the other distinct sources, in the order of the
// evidence. The finding is reported at the first role, workload or IAM statement with a source, else (built-in
// roles have none) at the first binding with one; evidence that is mere context does not count. Standard input
// is not a source: nothing can open it later.
func sarifSources(evidence []audit.Evidence) (primary *kube.Source, related []kube.Source) {
	known := func(s *kube.Source) bool { return s != nil && s.File != stdinFile }
	var binding *kube.Source
	for i := range evidence {
		e := &evidence[i]
		if e.Context {
			continue
		}
		if primary == nil && known(e.Source) {
			primary = e.Source
		}
		if binding == nil && known(e.BindingSource) {
			binding = e.BindingSource
		}
	}
	if primary == nil {
		primary = binding
	}
	for i := range evidence {
		e := &evidence[i]
		for _, s := range []*kube.Source{e.Source, e.BindingSource} {
			if known(s) && (primary == nil || *s != *primary) && !slices.Contains(related, *s) {
				related = append(related, *s)
			}
		}
	}
	return primary, related
}

func newPhysicalLocation(s kube.Source) *sarifPhysicalLocation {
	artifact := sarifArtifactLocation{URI: (&url.URL{Path: s.File}).String(), URIBaseID: sourceRoot}
	if filepath.IsAbs(filepath.FromSlash(s.File)) {
		// A Windows path ("C:/x") needs a slash in front to be the path of a URI.
		path := "/" + strings.TrimPrefix(s.File, "/")
		artifact = sarifArtifactLocation{URI: (&url.URL{Scheme: "file", Path: path}).String()}
	}
	return &sarifPhysicalLocation{ArtifactLocation: artifact, Region: sarifRegion{StartLine: max(s.Line, 1)}}
}

// pascalCase joins the words of a title: "Pod exec/attach" becomes "PodExecAttach".
func pascalCase(title string) string {
	var b strings.Builder
	for _, word := range strings.FieldsFunc(title, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		first, size := utf8.DecodeRuneInString(word)
		b.WriteString(string(unicode.ToUpper(first)) + word[size:])
	}
	return b.String()
}
