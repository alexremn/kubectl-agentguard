package audit

import (
	"errors"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

func irsa(arn string) func(*corev1.ServiceAccount) {
	return func(sa *corev1.ServiceAccount) { sa.Annotations = map[string]string{eks.RoleARNAnnotation: arn} }
}

// passRole returns a policy that allows iam:PassRole without any condition.
func passRole(name string) *eks.Document {
	return &eks.Document{Name: name, Statements: []eks.Statement{{
		Sid: "Pass", Effect: "Allow", Actions: []string{"iam:PassRole"}, Resources: []string{"*"}, Source: eks.Source{File: "iam.tf", Line: 4},
	}}}
}

// anyNamespace is an IRSA trust policy that does not name a ServiceAccount, so it limits nothing.
func anyNamespace() *eks.Document {
	return &eks.Document{Name: "trust", Statements: []eks.Statement{{
		Effect: "Allow", Actions: []string{"sts:AssumeRoleWithWebIdentity"},
		Principals: map[string][]string{"Federated": {"arn:aws:iam::123456789012:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/X"}},
	}}}
}

func auditIAM(t *testing.T, snap *kube.Snapshot, iam *eks.Inventory, opts Options) *Report {
	t.Helper()
	report, err := Audit(snap, iam, opts)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestAG007_IsReportedOnTheServiceAccountLinkedToTheRole(t *testing.T) {
	web := account("shop", "web") // not an agent by name: the violation selects it
	role := &eks.Role{Name: "web", Policies: []*eks.Document{passRole("aws_iam_policy.pass")}}
	twin := &eks.Role{Name: "web"} // the same role read from another file
	tests := []struct {
		name string
		snap *kube.Snapshot
		iam  *eks.Inventory
	}{
		{"by annotation", snapshot(serviceAccount(web, irsa("arn:aws:iam::123456789012:role/team/web"))), &eks.Inventory{Roles: []*eks.Role{role}}},
		{"by association", snapshot(serviceAccount(web, nil)), &eks.Inventory{Roles: []*eks.Role{role}, Associations: []eks.Association{{Namespace: "shop", ServiceAccount: "web", Role: role}}}},
		{"by association to the same role name", snapshot(serviceAccount(web, nil)), &eks.Inventory{Roles: []*eks.Role{role, twin}, Associations: []eks.Association{{Namespace: "shop", ServiceAccount: "web", Role: twin}}}},
		{"by association without a manifest for the ServiceAccount", snapshot(), &eks.Inventory{Roles: []*eks.Role{role}, Associations: []eks.Association{{Namespace: "shop", ServiceAccount: "web", Role: role}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := auditIAM(t, tt.snap, tt.iam, Options{})
			if len(report.Findings) != 1 || report.Findings[0].RuleID != "AG007" || report.Findings[0].Subject != web {
				t.Fatalf("findings = %+v, want AG007 on %s only", report.Findings, web)
			}
			assertLines(t, audited(report), []string{"ServiceAccount/shop/web"})
			if got := blastRadiusOf(t, report, web); got != SeverityHigh {
				t.Errorf("blast radius = %s, want HIGH", got)
			}
			explanation, err := Explain(tt.snap, tt.iam, web)
			if err != nil || findingOf(explanation.Findings, "AG007", web) == nil || explanation.BlastRadius != SeverityHigh {
				t.Errorf("explain does not show the finding: %+v, %v", explanation, err)
			}
		})
	}
}

func TestAG007_EvidenceCarriesTheStatement(t *testing.T) {
	role := &eks.Role{Name: "agent", Address: "aws_iam_role.agent", Trust: anyNamespace(), Policies: []*eks.Document{passRole("b"), passRole("a")}}
	snap := snapshot(serviceAccount(agent, irsa("arn:aws:iam::123456789012:role/agent")))
	report := auditIAM(t, snap, &eks.Inventory{Roles: []*eks.Role{role}}, Options{})

	f := findingOf(report.Findings, "AG007", agent)
	if f == nil || len(f.Evidence) != 2 {
		t.Fatalf("finding = %+v, want both statements", f)
	}
	want := "can assume IAM role agent: policy a (statement Pass) allows iam:PassRole without a condition on eks-cluster-name, kubernetes-namespace " +
		"(role trust policy: irsa) (and 1 more statement)"
	if f.Message != want {
		t.Errorf("message =\n  %s\nwant\n  %s", f.Message, want)
	}
	e := f.Evidence[0]
	if e.IAM == nil || e.IAM.Role != "agent" || e.IAM.Policy != "a" || e.IAM.Sid != "Pass" || e.IAM.Trust != "irsa" || len(e.IAM.Actions) != 1 || len(e.IAM.Missing) != 2 {
		t.Errorf("evidence = %+v", e.IAM)
	}
	if e.Source == nil || *e.Source != (kube.Source{File: "iam.tf", Line: 4}) || e.Role != nil || e.Workload != nil {
		t.Errorf("evidence = %+v", e)
	}
}

// trusting is a trust policy that lets in one other role.
func trusting(roleARN string) *eks.Document {
	return &eks.Document{Name: "trust", Statements: []eks.Statement{{
		Effect: "Allow", Actions: []string{"sts:AssumeRole"}, Principals: map[string][]string{"AWS": {roleARN}},
	}}}
}

func TestAG007_IsReportedOnTheServiceAccountThatReachesTheRoleWithAssumeRole(t *testing.T) {
	power := &eks.Role{Name: "power", Trust: trusting("arn:aws:iam::123456789012:role/middle"), Policies: []*eks.Document{passRole("p")}}
	middle := &eks.Role{Name: "middle", Trust: trusting("arn:aws:iam::123456789012:role/agent")}
	iam := &eks.Inventory{Roles: []*eks.Role{{Name: "agent", Trust: anyNamespace()}, middle, power}}
	const way = "power, through agent, middle: policy p (statement Pass) allows iam:PassRole without a condition on " +
		"eks-cluster-name, kubernetes-namespace (role trust policy: other)"

	report := auditIAM(t, snapshot(serviceAccount(agent, irsa("arn:aws:iam::123456789012:role/agent"))), iam, Options{})
	f := findingOf(report.Findings, "AG007", agent)
	if f == nil || len(report.Findings) != 1 || len(f.Evidence) != 1 {
		t.Fatalf("findings = %+v, want one on %s", report.Findings, agent)
	}
	if want := "can assume IAM role " + way; f.Message != want {
		t.Errorf("message =\n  %s\nwant\n  %s", f.Message, want)
	}
	if e := f.Evidence[0].IAM; e.Role != "power" || !slices.Equal(e.Via, []string{"agent", "middle"}) {
		t.Errorf("evidence = %+v", e)
	}

	// Without a ServiceAccount it belongs to the role that the way starts with.
	report = auditIAM(t, snapshot(), iam, Options{})
	f = findingOf(report.Findings, "AG007", Subject{Kind: KindIAMRole, Name: "agent"})
	if f == nil || len(report.Findings) != 1 || f.Message != "can assume IAM role "+way {
		t.Errorf("findings = %+v", report.Findings)
	}
}

func TestAG007_ShowsTheOwnStatementsOfTheRoleFirstAndEachWayOnce(t *testing.T) {
	const agentARN = "arn:aws:iam::123456789012:role/agent"
	own := &eks.Role{Name: "agent", Trust: anyNamespace(), Policies: []*eks.Document{passRole("z")}}
	twin := &eks.Role{Name: "agent", Trust: anyNamespace()} // the same role read from another file
	iam := &eks.Inventory{Roles: []*eks.Role{own, twin, {Name: "a", Trust: trusting(agentARN), Policies: []*eks.Document{passRole("p")}}}}

	report := auditIAM(t, snapshot(serviceAccount(agent, irsa(agentARN))), iam, Options{})
	f := findingOf(report.Findings, "AG007", agent)
	if f == nil || len(f.Evidence) != 2 || f.Evidence[0].IAM.Role != "agent" || f.Evidence[1].IAM.Role != "a" {
		t.Errorf("finding = %+v, want the statement of agent, then the one of a", f)
	}
}

func TestAG007_IsReportedOnTheRoleOrPolicyWhenNoServiceAccountIsLinked(t *testing.T) {
	named := &eks.Role{Name: "lonely", Address: "aws_iam_role.lonely", Policies: []*eks.Document{passRole("p1")}}
	unnamed := &eks.Role{Address: "aws_iam_role.computed", Policies: []*eks.Document{passRole("p2")}}
	iam := &eks.Inventory{
		Roles:        []*eks.Role{named, unnamed},
		Unattached:   []*eks.Document{passRole("aws_iam_policy.loose")},
		Associations: []eks.Association{{Namespace: eks.Unknown, ServiceAccount: "web", Role: named}, {Namespace: "shop", ServiceAccount: "web"}},
	}
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(account("shop", "web"), irsa("not-an-arn")))

	report := auditIAM(t, snap, iam, Options{Namespace: "agents"})
	assertLines(t, audited(report), []string{"ServiceAccount/agents/ai-agent", "IAMRole/aws_iam_role.computed", "IAMRole/lonely", "IAMPolicy/aws_iam_policy.loose"})
	if len(report.Findings) != 3 || report.Skipped != 1 {
		t.Errorf("findings = %d, skipped = %d, want 3 and 1", len(report.Findings), report.Skipped)
	}
	if got := blastRadiusOf(t, report, Subject{Kind: KindIAMRole, Name: "lonely"}); got != SeverityHigh {
		t.Errorf("blast radius = %s, want HIGH", got)
	}
	if want := "policy aws_iam_policy.loose (statement Pass) allows iam:PassRole without a condition on eks-cluster-name, kubernetes-namespace " +
		"(not linked to a role)"; report.Findings[2].Message != want {
		t.Errorf("message = %q, want %q", report.Findings[2].Message, want)
	}

	byName := auditIAM(t, snap, iam, Options{Subjects: []Subject{agent}})
	if len(byName.Findings) != 0 {
		t.Errorf("--subject must not report other IAM identities: %+v", byName.Findings)
	}
}

func TestAG007_RespectsTheNamespaceFilter(t *testing.T) {
	role := &eks.Role{Name: "web", Policies: []*eks.Document{passRole("p")}}
	snap := snapshot(serviceAccount(account("shop", "web"), irsa("arn:aws:iam::123456789012:role/web")), serviceAccount(agent, nil))
	report := auditIAM(t, snap, &eks.Inventory{Roles: []*eks.Role{role}}, Options{Namespace: "agents"})
	if len(report.Findings) != 0 {
		t.Errorf("findings = %+v, want none outside the namespace", report.Findings)
	}
}

// A role that is linked to a ServiceAccount is reported only for it, so a filter by namespace would hide the role.
func TestIAMFindingsOutsideTheNamespaceAreNamedInAWarning(t *testing.T) {
	web := &eks.Role{Name: "web", Policies: []*eks.Document{passRole("p")}}
	admin := &eks.Role{Name: "admin", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("a")}}
	snap := snapshot(serviceAccount(account("shop", "web"), irsa("arn:aws:iam::123456789012:role/web")), serviceAccount(agent, nil))
	iam := &eks.Inventory{Roles: []*eks.Role{web, admin}, Associations: []eks.Association{
		{Namespace: "other", ServiceAccount: "admin", Role: admin},
		{Namespace: "agents", ServiceAccount: "ai-agent", Role: web},
	}}
	const leftOut = " AG007 or AG009 findings, which this audit leaves out: use -A to see them"
	tests := []struct {
		name string
		opts Options
		want []string
	}{
		{"agents", Options{Namespace: "agents"}, []string{"2 ServiceAccounts outside namespace agents have" + leftOut + " (first: other/admin)"}},
		{"shop", Options{Namespace: "shop", AllSubjects: true}, []string{
			"2 ServiceAccounts outside namespace shop have" + leftOut + " (first: agents/ai-agent)",
		}},
		{"other", Options{Namespace: "other"}, []string{"2 ServiceAccounts outside namespace other have" + leftOut + " (first: agents/ai-agent)"}},
		{"every namespace", Options{}, []string{}},
		{"by name", Options{Namespace: "agents", Subjects: []Subject{agent}}, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertLines(t, auditIAM(t, snap, iam, tt.opts).Warnings, tt.want)
		})
	}

	single := &eks.Inventory{Roles: []*eks.Role{web}}
	assertLines(t, auditIAM(t, snap, single, Options{Namespace: "agents"}).Warnings, []string{
		"1 ServiceAccount outside namespace agents has" + leftOut + " (shop/web)",
	})

	// A RoleBinding in the namespace makes shop/web a subject of it, with its findings.
	bound := snapshot(serviceAccount(account("shop", "web"), irsa("arn:aws:iam::123456789012:role/web")), serviceAccount(agent, nil),
		grantIn("agents", account("shop", "web"), getPods))
	report := auditIAM(t, bound, iam, Options{Namespace: "agents"})
	assertLines(t, report.Warnings, []string{"1 ServiceAccount outside namespace agents has" + leftOut + " (other/admin)"})
	if findingOf(report.Findings, "AG007", account("shop", "web")) == nil {
		t.Errorf("findings = %+v, want AG007 on shop/web", report.Findings)
	}
}

func TestAG007_WarnsWhenIAMWasNotGivenOrDoesNotContainTheRole(t *testing.T) {
	snap := snapshot(
		serviceAccount(agent, irsa("arn:aws:iam::123456789012:role/agent")),
		serviceAccount(account("shop", "web"), irsa("arn:aws:iam::123456789012:role/web")),
		serviceAccount(account("shop", "api"), irsa("")),
		serviceAccount(account("agents", "other-agent"), irsa("bogus")))
	one := func(name string) []string {
		return []string{"1 ServiceAccount is bound to an IAM role (eks.amazonaws.com/role-arn) but --iam-dir was not given: AG007 and AG009 not evaluated (" + name + ")"}
	}
	const suffix = " are bound to IAM roles (eks.amazonaws.com/role-arn) but --iam-dir was not given: AG007 and AG009 not evaluated (first: "

	assertLines(t, mustAudit(t, snap, Options{}).Warnings, []string{"3 ServiceAccounts" + suffix + "agents/ai-agent)"})
	assertLines(t, mustAudit(t, snap, Options{Namespace: "shop", AllSubjects: true}).Warnings, one("shop/web"))
	assertLines(t, mustAudit(t, snap, Options{Subjects: []Subject{account("shop", "web")}}).Warnings, one("shop/web"))
	assertLines(t, mustExplain(t, snap, agent).Warnings, one("agents/ai-agent"))
	assertLines(t, mustExplain(t, snap, account("shop", "api")).Warnings, []string{})

	report := auditIAM(t, snap, &eks.Inventory{Roles: []*eks.Role{{Name: "agent"}}}, Options{})
	assertLines(t, report.Warnings, []string{
		"ServiceAccount agents/other-agent is bound to IAM role bogus, which --iam-dir does not contain: AG007 and AG009 not evaluated for it",
	})
	report = auditIAM(t, snap, &eks.Inventory{}, Options{Subjects: []Subject{account("shop", "web")}})
	assertLines(t, report.Warnings, []string{
		"ServiceAccount shop/web is bound to IAM role web, which --iam-dir does not contain: AG007 and AG009 not evaluated for it",
	})
}

func TestExplain_DoesNotKnowIAMIdentities(t *testing.T) {
	_, err := Explain(snapshot(), &eks.Inventory{Unattached: []*eks.Document{passRole("p")}}, Subject{Kind: KindIAMPolicy, Name: "p"})
	if !errors.Is(err, ErrSubjectNotFound) {
		t.Errorf("error = %v, want ErrSubjectNotFound", err)
	}
}
