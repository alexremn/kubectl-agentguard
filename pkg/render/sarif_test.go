package render_test

import (
	"encoding/json"
	"io"
	"reflect"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

// sarifLog is the part of SARIF 2.1.0 the tests read back.
type sarifLog struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name, Version, InformationURI string
				Rules                         []struct {
					ID, Name                         string
					ShortDescription                 text
					FullDescription, Help            text
					DefaultConfiguration, Properties map[string]any
				}
			}
		}
		Results []sarifResult
	}
}

type text struct{ Text string }

type sarifResult struct {
	RuleID              string
	RuleIndex           int
	Level               string
	Message             text
	Locations           []sarifLocation
	RelatedLocations    []sarifLocation
	PartialFingerprints map[string]string
	Properties          map[string]string
}

type sarifLocation struct {
	PhysicalLocation *physical
	LogicalLocations []struct{ FullyQualifiedName, Kind string }
}

type physical struct {
	ArtifactLocation struct{ URI, URIBaseID string }
	Region           struct{ StartLine int }
}

func sarif(t *testing.T, r *audit.Report) sarifLog {
	t.Helper()
	var log sarifLog
	if err := json.Unmarshal([]byte(capture(t, func(w io.Writer) error { return render.SARIF(w, r, "v1.2.3") })), &log); err != nil {
		t.Fatal(err)
	}
	return log
}

func at(uri, base string, line int) *physical {
	p := &physical{}
	p.ArtifactLocation.URI, p.ArtifactLocation.URIBaseID, p.Region.StartLine = uri, base, line
	return p
}

func TestSARIF_OfflineMatchesGolden(t *testing.T) {
	assertGolden(t, "audit.sarif", capture(t, func(w io.Writer) error { return render.SARIF(w, offlineReport(), "v1.2.3") }))
}

func TestSARIF_LiveMatchesGolden(t *testing.T) {
	assertGolden(t, "audit-live.sarif", capture(t, func(w io.Writer) error { return render.SARIF(w, liveReport(), "v1.2.3") }))
}

func TestSARIF_DescribesTheToolAndAllRulesEvenWithoutFindings(t *testing.T) {
	log := sarif(t, cleanReport())
	if log.Version != "2.1.0" || log.Schema != "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json" {
		t.Errorf("version %q, schema %q", log.Version, log.Schema)
	}
	if len(log.Runs) != 1 || log.Runs[0].Results == nil || len(log.Runs[0].Results) != 0 {
		t.Fatalf("want one run with an empty list of results, got %+v", log.Runs)
	}
	driver := log.Runs[0].Tool.Driver
	if driver.Name != "kubectl-agentguard" || driver.Version != "v1.2.3" ||
		driver.InformationURI != "https://github.com/alexremn/kubectl-agentguard" {
		t.Errorf("driver %q %q %q", driver.Name, driver.Version, driver.InformationURI)
	}
	rules := audit.Rules()
	if len(driver.Rules) != len(rules) {
		t.Fatalf("want %d rules, got %d", len(rules), len(driver.Rules))
	}
	for i, want := range rules {
		got := driver.Rules[i]
		if got.ID != want.ID || got.ShortDescription.Text != want.Title || got.FullDescription.Text != want.Rationale || got.Help.Text != want.Remediation {
			t.Errorf("rule %d: got %+v, want %+v", i, got, want)
		}
	}
	if got := driver.Rules[1].Name; got != "PodExecAttachPortForwardCombinedWithSecretAccessOrMultiNamespaceScope" {
		t.Errorf("rule name %q", got)
	}
	properties := map[string]any{"security-severity": "9.5", "tags": []any{"security", "kubernetes"}}
	if !reflect.DeepEqual(driver.Rules[0].Properties, properties) || driver.Rules[0].DefaultConfiguration["level"] != "error" {
		t.Errorf("AG001 properties %v, configuration %v", driver.Rules[0].Properties, driver.Rules[0].DefaultConfiguration)
	}
	if got := driver.Rules[7]; got.Properties["security-severity"] != "5.5" || got.DefaultConfiguration["level"] != "warning" {
		t.Errorf("AG008 properties %v, configuration %v", got.Properties, got.DefaultConfiguration)
	}
}

func TestSARIF_ResultNamesRuleSubjectAndMessage(t *testing.T) {
	log := sarif(t, offlineReport())
	for i, f := range offlineReport().Findings {
		got := log.Runs[0].Results[i]
		if got.RuleID != f.RuleID || log.Runs[0].Tool.Driver.Rules[got.RuleIndex].ID != f.RuleID {
			t.Errorf("result %d: rule %q at index %d, want %s", i, got.RuleID, got.RuleIndex, f.RuleID)
		}
		if want := f.Subject.String() + ": " + f.Message; got.Message.Text != want {
			t.Errorf("message %q, want %q", got.Message.Text, want)
		}
		if want := (map[string]string{"severity": string(f.Severity), "subject": f.Subject.String()}); !reflect.DeepEqual(got.Properties, want) {
			t.Errorf("properties %v, want %v", got.Properties, want)
		}
		if logical := got.Locations[0].LogicalLocations; len(logical) != 1 || logical[0].FullyQualifiedName != f.Subject.String() || logical[0].Kind != "resource" {
			t.Errorf("logical locations %+v", logical)
		}
	}
}

func TestSARIF_LevelFollowsSeverity(t *testing.T) {
	for severity, want := range map[audit.Severity]string{
		audit.SeverityCritical: "error", audit.SeverityHigh: "error", audit.SeverityMedium: "warning", audit.SeverityLow: "note",
	} {
		f := adminFinding()
		f.Severity = severity
		if got := sarif(t, &audit.Report{Findings: []audit.Finding{f}}).Runs[0].Results[0].Level; got != want {
			t.Errorf("%s: level %q, want %q", severity, got, want)
		}
	}
}

func TestSARIF_LocatesTheFirstEvidenceThatIsNotContextAndRelatesTheOtherSources(t *testing.T) {
	got := sarif(t, offlineReport()).Runs[0].Results[0]
	const file = "manifests/rbac.yaml"
	if want := at(file, "%SRCROOT%", 12); len(got.Locations) != 1 || !reflect.DeepEqual(got.Locations[0].PhysicalLocation, want) {
		t.Errorf("locations %+v, want %+v", got.Locations, want)
	}
	want := []sarifLocation{{PhysicalLocation: at(file, "%SRCROOT%", 30)}, {PhysicalLocation: at(file, "%SRCROOT%", 50)}}
	if !reflect.DeepEqual(got.RelatedLocations, want) {
		t.Errorf("related locations %+v, want %+v", got.RelatedLocations, want)
	}
}

func TestSARIF_LocatesAFindingThroughABuiltInRoleAtItsBinding(t *testing.T) {
	got := sarif(t, &audit.Report{Findings: []audit.Finding{adminFinding()}}).Runs[0].Results[0]
	if want := at("manifests/admin.yaml", "%SRCROOT%", 3); len(got.Locations) != 1 || !reflect.DeepEqual(got.Locations[0].PhysicalLocation, want) {
		t.Errorf("locations %+v, want %+v", got.Locations, want)
	}
	if got.RelatedLocations != nil {
		t.Errorf("want the binding only as the location, got related locations %+v", got.RelatedLocations)
	}
}

func TestSARIF_PrefersTheSourceOfAnyGrantOverABindingAndNeverLocatesContext(t *testing.T) {
	builtIn := audit.Evidence{BindingSource: source("binding.yaml", 2)}
	role := audit.Evidence{Source: source("role.yaml", 3), BindingSource: source("binding.yaml", 4)}
	context := audit.Evidence{Context: true, Source: source("context.yaml", 5), BindingSource: source("context.yaml", 6)}
	for name, tc := range map[string]struct {
		evidence []audit.Evidence
		want     *physical
	}{
		"a role source wins over an earlier binding": {[]audit.Evidence{context, builtIn, role}, at("role.yaml", "%SRCROOT%", 3)},
		"the binding of the grant, not the context":  {[]audit.Evidence{context, builtIn}, at("binding.yaml", "%SRCROOT%", 2)},
		"context alone is no location":               {[]audit.Evidence{context}, nil},
	} {
		f := finding("AG002", agent, "m", tc.evidence...)
		got := sarif(t, &audit.Report{Findings: []audit.Finding{f}}).Runs[0].Results[0].Locations[0].PhysicalLocation
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, want %+v", name, got, tc.want)
		}
	}
}

func TestSARIF_WithoutASourceHasOnlyALogicalLocation(t *testing.T) {
	stdin := adminFinding()
	stdin.Evidence[0].Source, stdin.Evidence[0].BindingSource = source("<stdin>", 4), source("<stdin>", 9)
	report := liveReport()
	report.Findings = append(report.Findings, stdin)
	for _, got := range sarif(t, report).Runs[0].Results {
		if len(got.Locations) != 1 || got.Locations[0].PhysicalLocation != nil || len(got.Locations[0].LogicalLocations) != 1 {
			t.Errorf("%s: locations %+v", got.RuleID, got.Locations)
		}
		if got.RelatedLocations != nil {
			t.Errorf("%s: related locations %+v", got.RuleID, got.RelatedLocations)
		}
	}
}

func TestSARIF_WritesPathsAsURIs(t *testing.T) {
	for file, want := range map[string]*physical{
		"a b/100%/r#1?.yaml":  at("a%20b/100%25/r%231%3F.yaml", "%SRCROOT%", 1),
		"c:d.yaml":            at("./c:d.yaml", "%SRCROOT%", 1),
		"/srv/iam files/a.tf": at("file:///srv/iam%20files/a.tf", "", 1),
	} {
		f := finding("AG008", agent, "m", audit.Evidence{Source: &kube.Source{File: file}}) // line 0 is not valid in SARIF
		got := sarif(t, &audit.Report{Findings: []audit.Finding{f}}).Runs[0].Results[0].Locations[0].PhysicalLocation
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, want %+v", file, got, want)
		}
	}
}

func fingerprint(t *testing.T, f audit.Finding) string {
	t.Helper()
	got := sarif(t, &audit.Report{Findings: []audit.Finding{f}}).Runs[0].Results[0].PartialFingerprints
	value := got["agentguard/v3"]
	if value == "" || len(got) != 2 || got["primaryLocationLineHash"] != value+":1" {
		t.Fatalf("want the same hash under agentguard/v3 and, for GitHub, primaryLocationLineHash, got %v", got)
	}
	return value
}

func TestSARIF_FingerprintsAFindingWithoutAPhysicalLocationToo(t *testing.T) {
	if live, offline := liveReport().Findings[0], offlineReport().Findings[0]; fingerprint(t, live) != fingerprint(t, offline) {
		t.Error("want the fingerprint of a live finding to be that of the same finding in a file")
	}
}

func secretFinding() audit.Finding {
	return finding("AG005", agent, "can read Secrets",
		audit.Evidence{
			Binding: &agentRB, Role: &agentRole, Scope: "agents", APIGroups: []string{""}, Resources: []string{"secrets"},
			Verbs: []string{"get", "list"}, ResourceNames: []string{"a", "b"},
			Source: source("rbac.yaml", 1), BindingSource: source("rbac.yaml", 9),
		},
		audit.Evidence{Workload: &agentDep, Source: source("deploy.yaml", 1)})
}

func iamFileFinding(file string) audit.Finding {
	f := iamFinding()
	f.Evidence[0].IAM.Policy = file + "#$.RoleDetailList[0].RolePolicyList[0].PolicyDocument"
	f.Evidence[0].Source = source(file, 1)
	return f
}

func TestSARIF_FingerprintSurvivesWhatDoesNotChangeTheGrant(t *testing.T) {
	want := fingerprint(t, secretFinding())
	for name, change := range map[string]func(f *audit.Finding){
		"moved to other files and lines": func(f *audit.Finding) {
			f.Evidence[0].Source, f.Evidence[0].BindingSource = source("other/rbac.yaml", 70), nil
		},
		"reworded": func(f *audit.Finding) { f.Message, f.Title, f.Evidence[0].Summary = "x", "y", "z" },
		"reordered evidence": func(f *audit.Finding) {
			f.Evidence[0], f.Evidence[1] = f.Evidence[1], f.Evidence[0]
		},
		"reordered lists": func(f *audit.Finding) {
			f.Evidence[0].Verbs, f.Evidence[0].ResourceNames = []string{"list", "get"}, []string{"b", "a"}
		},
		"a supporting fact more": func(f *audit.Finding) {
			f.Evidence = append(f.Evidence, audit.Evidence{Context: true, Scope: "*"})
		},
	} {
		f := secretFinding()
		change(&f)
		if got := fingerprint(t, f); got != want {
			t.Errorf("%s: want the fingerprint unchanged", name)
		}
	}
	if fingerprint(t, iamFileFinding("iam/a.json")) != fingerprint(t, iamFileFinding("moved/b.json")) {
		t.Error("JSON policy of a role moved to another file: want the fingerprint unchanged")
	}
}

func TestSARIF_FingerprintChangesWithTheGrant(t *testing.T) {
	seen := map[string]string{fingerprint(t, secretFinding()): "the original", fingerprint(t, iamFinding()): "the IAM original"}
	check := func(name string, f audit.Finding) {
		got := fingerprint(t, f)
		if other, ok := seen[got]; ok {
			t.Errorf("%s: same fingerprint as %s", name, other)
		}
		seen[got] = name
	}
	for name, change := range map[string]func(f *audit.Finding, e *audit.Evidence){
		"other rule":          func(f *audit.Finding, _ *audit.Evidence) { f.RuleID = "AG006" },
		"other subject":       func(f *audit.Finding, _ *audit.Evidence) { f.Subject.Name = "other" },
		"wider scope":         func(_ *audit.Finding, e *audit.Evidence) { e.Scope = "*" },
		"other binding":       func(_ *audit.Finding, e *audit.Evidence) { e.Binding = &adminCRB },
		"other role":          func(_ *audit.Finding, e *audit.Evidence) { e.Role = &adminRole },
		"extra API group":     func(_ *audit.Finding, e *audit.Evidence) { e.APIGroups = []string{"", "*"} },
		"extra resource":      func(_ *audit.Finding, e *audit.Evidence) { e.Resources = []string{"secrets", "serviceaccounts/token"} },
		"extra verb":          func(_ *audit.Finding, e *audit.Evidence) { e.Verbs = []string{"get", "list", "watch"} },
		"extra resource name": func(_ *audit.Finding, e *audit.Evidence) { e.ResourceNames = []string{"a", "b", "c"} },
		"no resource names":   func(_ *audit.Finding, e *audit.Evidence) { e.ResourceNames = nil },
		"names joined by NUL": func(_ *audit.Finding, e *audit.Evidence) { e.ResourceNames = []string{"a\x00b"} },
		"names in other lists": func(_ *audit.Finding, e *audit.Evidence) {
			e.Verbs, e.ResourceNames = []string{"get", "list", "a", "b"}, nil
		},
		"another workload": func(f *audit.Finding, _ *audit.Evidence) {
			f.Evidence = append(f.Evidence, audit.Evidence{Workload: &kube.ObjectRef{Kind: "Pod", Namespace: "agents", Name: "x"}})
		},
		"other workload": func(f *audit.Finding, _ *audit.Evidence) {
			f.Evidence[1].Workload = &kube.ObjectRef{Kind: "CronJob", Namespace: "agents", Name: "ai-agent"}
		},
	} {
		f := secretFinding()
		change(&f, &f.Evidence[0])
		check(name, f)
	}
	for name, change := range map[string]func(e *audit.IAMEvidence){
		"IAM role":         func(e *audit.IAMEvidence) { e.Role = "other" },
		"IAM policy":       func(e *audit.IAMEvidence) { e.Policy = "aws_iam_policy.other" },
		"IAM sid":          func(e *audit.IAMEvidence) { e.Sid = "Other" },
		"IAM action":       func(e *audit.IAMEvidence) { e.Actions = []string{"eks:CreatePodIdentityAssociation", "iam:PassRole"} },
		"IAM trust":        func(e *audit.IAMEvidence) { e.Trust = "none" },
		"IAM Deny":         func(e *audit.IAMEvidence) { e.Denies = []string{"x"} },
		"IAM trust policy": func(e *audit.IAMEvidence) { e.TrustPolicy = []string{"x"} },
		"IAM resources":    func(e *audit.IAMEvidence) { e.Resources = []string{"*"} },
		"IAM conditions":   func(e *audit.IAMEvidence) { e.Conditions = []string{"x"} },
		"IAM missing tags": func(e *audit.IAMEvidence) { e.Missing = []string{"eks-cluster-name"} },
	} {
		f := iamFinding()
		change(f.Evidence[0].IAM)
		check(name, f)
	}
}
