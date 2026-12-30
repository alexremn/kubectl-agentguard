package audit

import (
	"strings"
	"testing"
)

func TestParseSeverity_AcceptsTheFourLevelsInAnyCase(t *testing.T) {
	tests := map[string]Severity{
		"low": SeverityLow, "medium": SeverityMedium, "high": SeverityHigh, "critical": SeverityCritical,
		"LOW": SeverityLow, "Critical": SeverityCritical,
	}
	for in, want := range tests {
		got, err := ParseSeverity(in)
		if err != nil || got != want {
			t.Errorf("ParseSeverity(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestParseSeverity_RejectsAnythingElseAndNamesTheAcceptedValues(t *testing.T) {
	for _, in := range []string{"", "none", "critical ", "highest"} {
		_, err := ParseSeverity(in)
		if err == nil {
			t.Errorf("ParseSeverity(%q) succeeded, want an error", in)
			continue
		}
		if !strings.Contains(err.Error(), "low|medium|high|critical") {
			t.Errorf("ParseSeverity(%q) error does not name the accepted values: %v", in, err)
		}
	}
}

func TestSeverityAtLeast_OrdersTheLevels(t *testing.T) {
	ascending := []Severity{"", SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}
	for i, s := range ascending {
		if s.Rank() != i {
			t.Errorf("%q.Rank() = %d, want %d", s, s.Rank(), i)
		}
		for j, o := range ascending {
			if got := s.AtLeast(o); got != (i >= j) {
				t.Errorf("%q.AtLeast(%q) = %v, want %v", s, o, got, i >= j)
			}
		}
	}
}

func TestParseSubject_AcceptsEveryDocumentedForm(t *testing.T) {
	agent := Subject{Kind: KindServiceAccount, Namespace: "agents", Name: "ai-agent"}
	tests := []struct {
		in   string
		want Subject
	}{
		{"agents/ai-agent", agent},
		{"sa:agents/ai-agent", agent},
		{"serviceaccount:agents/ai-agent", agent},
		{"ServiceAccount:agents/ai-agent", agent},
		{"SA:agents/ai-agent", agent},
		{"system:serviceaccount:agents:ai-agent", agent},
		{"user:system:serviceaccount:agents:ai-agent", agent},
		{"user:alice", Subject{Kind: KindUser, Name: "alice"}},
		{"User:alice", Subject{Kind: KindUser, Name: "alice"}},
		{"user:arn:aws:iam::123456789012:user/alice", Subject{Kind: KindUser, Name: "arn:aws:iam::123456789012:user/alice"}},
		{"user:system:serviceaccount:agents", Subject{Kind: KindUser, Name: "system:serviceaccount:agents"}},
		{"group:system:masters", Subject{Kind: KindGroup, Name: "system:masters"}},
		{"GROUP:oidc:team/ops", Subject{Kind: KindGroup, Name: "oidc:team/ops"}},
		{"group:system:serviceaccount:agents:ai-agent", Subject{Kind: KindGroup, Name: "system:serviceaccount:agents:ai-agent"}},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseSubject(tt.in)
			if err != nil {
				t.Fatalf("ParseSubject(%q) error = %v", tt.in, err)
			}
			if got != tt.want {
				t.Errorf("ParseSubject(%q) = %+v, want %+v", tt.in, got, tt.want)
			}
		})
	}
}

func TestParseSubject_RejectsAnythingElseAndListsTheForms(t *testing.T) {
	tests := []string{
		"", "ai-agent", "/", "agents/", "/ai-agent", "agents/ai-agent/extra",
		"sa:", "sa:ai-agent", "sa:agents/", "sa:/ai-agent", "sa:agents/ai-agent/extra", "sa:agents:ai-agent",
		"user:", "group:",
		"system:masters", "system:serviceaccount:agents", "system:serviceaccount::ai-agent",
		"system:serviceaccount:agents:", "system:serviceaccount:agents:ai-agent:extra", "system:serviceaccount:agents:ai/agent",
		"role:agents/ai-agent",
	}
	for _, in := range tests {
		t.Run(in, func(t *testing.T) {
			got, err := ParseSubject(in)
			if err == nil {
				t.Fatalf("ParseSubject(%q) = %+v, want an error", in, got)
			}
			for _, form := range []string{"<namespace>/<name>", "sa:<namespace>/<name>", "system:serviceaccount:<namespace>:<name>", "user:<name>", "group:<name>"} {
				if !strings.Contains(err.Error(), form) {
					t.Errorf("error does not list the form %q: %v", form, err)
				}
			}
		})
	}
}

func TestSubjectString_IncludesTheNamespaceOnlyWhenThereIsOne(t *testing.T) {
	tests := []struct {
		subject Subject
		want    string
	}{
		{Subject{Kind: KindServiceAccount, Namespace: "agents", Name: "ai-agent"}, "ServiceAccount/agents/ai-agent"},
		{Subject{Kind: KindGroup, Name: "system:authenticated"}, "Group/system:authenticated"},
		{Subject{Kind: KindIAMRole, Name: "agent"}, "IAMRole/agent"},
	}
	for _, tt := range tests {
		if got := tt.subject.String(); got != tt.want {
			t.Errorf("String() = %q, want %q", got, tt.want)
		}
	}
}

func TestRules_AreTheDocumentedRulesInOrder(t *testing.T) {
	want := []struct {
		id       string
		severity Severity
		title    string
	}{
		{"AG001", SeverityCritical, "Container injection into running pods"},
		{"AG002", SeverityCritical, "Pod exec/attach/port-forward combined with secret access or multi-namespace scope"},
		{"AG003", SeverityCritical, "Wildcard permissions or cluster-admin"},
		{"AG004", SeverityCritical, "RBAC privilege escalation or control over admission"},
		{"AG005", SeverityHigh, "Unscoped secret access or ServiceAccount token minting"},
		{"AG006", SeverityHigh, "Destructive access to stateful workloads or namespaces"},
		{"AG007", SeverityHigh, "EKS IAM role can pass roles or create Pod Identity associations without session-tag conditions"},
		{"AG008", SeverityMedium, "Privileged ServiceAccount token is automounted into workloads"},
		{"AG009", SeverityCritical, "IAM permissions that are or lead to administrator access"},
		{"AG010", SeverityCritical, "Creating pods or workloads gives the power of a more privileged ServiceAccount"},
		{"AG011", SeverityCritical, "Access to the kubelet API through nodes/proxy"},
		{"AG012", SeverityCritical, "Approving client certificates for the API server"},
		{"AG013", SeverityHigh, "Changing or deleting nodes"},
		{"AG014", SeverityCritical, "Writing Velero Backups, Restores or Schedules"},
		{"AG015", SeverityHigh, "Downloading Velero backups"},
	}
	got := Rules()
	if len(got) != len(want) {
		t.Fatalf("len(Rules()) = %d, want %d", len(got), len(want))
	}
	for i, w := range want {
		r := got[i]
		if r.ID != w.id || r.Severity != w.severity || r.Title != w.title {
			t.Errorf("Rules()[%d] = %s %s %q, want %s %s %q", i, r.ID, r.Severity, r.Title, w.id, w.severity, w.title)
		}
		if r.Rationale == "" || r.Remediation == "" {
			t.Errorf("%s: rationale and remediation must not be empty", r.ID)
		}
	}
}

func TestRuleByID_FindsKnownRulesOnly(t *testing.T) {
	for _, want := range Rules() {
		if got, ok := RuleByID(want.ID); !ok || got != want {
			t.Errorf("RuleByID(%q) = %+v, %v; want %+v", want.ID, got, ok, want)
		}
	}
	if got, ok := RuleByID("AG999"); ok {
		t.Errorf("RuleByID(AG999) = %+v, want not found", got)
	}
}
