package audit

import (
	"slices"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
)

func adminPolicy(name string) *eks.Document {
	return &eks.Document{Name: name, Statements: []eks.Statement{{
		Sid: "All", Effect: "Allow", Actions: []string{"*"}, Resources: []string{"*"}, Source: eks.Source{File: "iam.tf", Line: 9},
	}}}
}

// onlyAgent is an IRSA trust policy that names one ServiceAccount, so AG007 has nothing to say about its role.
func onlyAgent() *eks.Document {
	trust := anyNamespace()
	trust.Statements[0].Conditions = []eks.Condition{{Operator: "StringEquals", Key: "oidc.eks/id/X:sub", Values: []string{"system:serviceaccount:agents:ai-agent"}}}
	return trust
}

func onlyLambda() *eks.Document {
	return &eks.Document{Name: "trust", Statements: []eks.Statement{{
		Effect: "Allow", Actions: []string{"sts:AssumeRole"}, Principals: map[string][]string{"Service": {"lambda.amazonaws.com"}},
	}}}
}

func TestAG009_ReportsAnAdministratorRoleBehindAPinnedTrustPolicy(t *testing.T) {
	role := &eks.Role{Name: "agent", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("admin")}}
	snap := snapshot(serviceAccount(agent, irsa("arn:aws:iam::123456789012:role/agent")))
	iam := &eks.Inventory{Roles: []*eks.Role{role}}

	report := auditIAM(t, snap, iam, Options{})

	if got := ruleIDs(report.Findings, agent); !slices.Equal(got, []string{"AG009"}) {
		t.Fatalf("findings = %v, want AG009 only", got)
	}
	f := report.Findings[0]
	if want := "can assume IAM role agent: policy admin (statement All) allows *, which is or leads to administrator access (role trust policy: irsa)"; f.Message != want {
		t.Errorf("message =\n  %s\nwant\n  %s", f.Message, want)
	}
	if e := f.Evidence[0]; e.IAM == nil || !slices.Equal(e.IAM.Actions, []string{"*"}) || e.Source == nil || e.Source.Line != 9 {
		t.Errorf("evidence = %+v", f.Evidence[0])
	}
	if got := blastRadiusOf(t, report, agent); got != SeverityCritical {
		t.Errorf("blast radius = %s, want CRITICAL", got)
	}
	explanation, err := Explain(snap, iam, agent)
	if err != nil || findingOf(explanation.Findings, "AG009", agent) == nil || explanation.BlastRadius != SeverityCritical {
		t.Errorf("explain does not show the finding: %+v, %v", explanation, err)
	}
}

func TestAG009_IsReportedOnTheServiceAccountThatReachesTheAdministratorWithAssumeRole(t *testing.T) {
	iam := &eks.Inventory{Roles: []*eks.Role{
		{Name: "agent", Trust: onlyAgent()},
		{Name: "admin", Trust: trusting("arn:aws:iam::123456789012:role/agent"), Policies: []*eks.Document{adminPolicy("p")}},
	}}

	report := auditIAM(t, snapshot(serviceAccount(agent, irsa("arn:aws:iam::123456789012:role/agent"))), iam, Options{})

	f := findingOf(report.Findings, "AG009", agent)
	if f == nil || len(report.Findings) != 1 {
		t.Fatalf("findings = %+v, want AG009 on %s only", report.Findings, agent)
	}
	if want := "can assume IAM role admin, through agent: policy p (statement All) allows *, which is or leads to administrator access (role trust policy: other)"; f.Message != want {
		t.Errorf("message =\n  %s\nwant\n  %s", f.Message, want)
	}
	if got := f.Evidence[0].IAM.Via; !slices.Equal(got, []string{"agent"}) {
		t.Errorf("via = %q", got)
	}
}

func TestAG009_SelectsTheServiceAccountWhateverItsName(t *testing.T) {
	web := account("shop", "web")
	role := &eks.Role{Name: "web", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("admin")}}
	iam := &eks.Inventory{Roles: []*eks.Role{role}, Associations: []eks.Association{{Namespace: "shop", ServiceAccount: "web", Role: role}}}
	assertLines(t, audited(auditIAM(t, snapshot(serviceAccount(web, nil)), iam, Options{})), []string{"ServiceAccount/shop/web"})
}

// Without a ServiceAccount, a role that no pod can get is none of an agent's business.
func TestAG009_ReportsUnlinkedRolesOnlyWhenAPodCouldGetThem(t *testing.T) {
	iam := &eks.Inventory{
		Roles: []*eks.Role{
			{Name: "eks", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("a")}},
			{Name: "lambda", Trust: onlyLambda(), Policies: []*eks.Document{adminPolicy("b")}},
		},
		Unattached: []*eks.Document{adminPolicy("loose")},
	}
	var got []string
	for _, f := range auditIAM(t, snapshot(serviceAccount(agent, nil)), iam, Options{}).Findings {
		if f.RuleID == "AG009" {
			got = append(got, f.Subject.String())
		}
	}
	assertLines(t, got, []string{"IAMRole/eks", "IAMPolicy/loose"})
}

func TestAG009_RaisesTheBlastRadiusOfWhoeverReachesTheServiceAccount(t *testing.T) {
	admin := account("agents", "admin")
	iam := &eks.Inventory{Roles: []*eks.Role{{Name: "admin", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("a")}}}}
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(admin, irsa("arn:aws:iam::123456789012:role/admin")), grantIn("agents", agent, rule("", "pods", "create")))
	e, err := Explain(snap, iam, agent)
	if err != nil || e.BlastRadius != SeverityCritical {
		t.Errorf("blast radius = %s, %v, want CRITICAL", e.BlastRadius, err)
	}
}

func TestExplain_SaysWhichIAMRolesWereNotAssessed(t *testing.T) {
	snap := snapshot(serviceAccount(agent, irsa("arn:aws:iam::123456789012:role/team/agent")))
	association := &eks.Role{Name: "by-association"}
	for name, tt := range map[string]struct {
		iam  *eks.Inventory
		want []IAMRole
	}{
		"no --iam-dir":     {nil, []IAMRole{{Name: "agent", Reason: "--iam-dir was not given"}}},
		"not in the files": {&eks.Inventory{}, []IAMRole{{Name: "agent", Reason: "--iam-dir does not contain it"}}},
		"in the files": {
			&eks.Inventory{Roles: []*eks.Role{{Name: "agent"}, association}, Associations: []eks.Association{{Namespace: "agents", ServiceAccount: "ai-agent", Role: association}}},
			[]IAMRole{{Name: "agent", Assessed: true}, {Name: "by-association", Assessed: true}},
		},
	} {
		e, err := Explain(snap, tt.iam, agent)
		if err != nil || !slices.Equal(e.IAMRoles, tt.want) {
			t.Errorf("%s: roles = %+v, %v, want %+v", name, e.IAMRoles, err, tt.want)
		}
	}
	if e := mustExplain(t, snapshot(serviceAccount(agent, nil)), agent); e.IAMRoles == nil || len(e.IAMRoles) != 0 {
		t.Errorf("roles = %#v, want an empty list", e.IAMRoles)
	}
}

func TestAudit_CountsTheSubjectsThatOnlyTheirNameLeftOut(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(account("shop", "web"), nil))
	for name, tt := range map[string]struct {
		opts            Options
		skipped, byName int
	}{
		"heuristic":                {Options{}, 1, 1},
		"heuristic in a namespace": {Options{Namespace: "shop"}, 2, 1},
		"--all-subjects":           {Options{AllSubjects: true}, 0, 0},
		"--subject":                {Options{Subjects: []Subject{agent}}, 1, 0},
	} {
		if r := mustAudit(t, snap, tt.opts); r.Skipped != tt.skipped || r.SkippedByName != tt.byName {
			t.Errorf("%s: skipped = %d, by name = %d, want %d and %d", name, r.Skipped, r.SkippedByName, tt.skipped, tt.byName)
		}
	}
}
