package audit

import (
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
)

var (
	admin          = account("agents", "admin")
	everything     = rule("*", "*", "*")
	createPods     = rule("", "pods", "create")
	readSecrets    = rule("", "secrets", "get")
	runDeployments = rule("apps", "deployments", "create")
)

func TestAG010_CreatingWorkloadsReachesAMorePowerfulServiceAccount(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(admin, nil), clusterGrant(admin, everything), grantIn("agents", agent, runDeployments))

	f := findingOf(mustAudit(t, snap, Options{AllSubjects: true}).Findings, "AG010", agent)

	if f == nil {
		t.Fatal("AG010 did not fire")
	}
	if f.Severity != SeverityCritical {
		t.Errorf("severity = %s, want CRITICAL, that of what it reaches", f.Severity)
	}
	if got, want := briefs(f), []string{"agents: create on deployments.apps"}; !slices.Equal(got, want) {
		t.Errorf("evidence = %v, want %v", got, want)
	}
	want := "can run pods as ServiceAccount/agents/admin and so get its AG003: " +
		"create on deployments (API group apps) in namespace agents, through RoleBinding/agents/" + f.Evidence[0].Binding.Name + " to Role/agents/" + f.Evidence[0].Role.Name
	if f.Message != want {
		t.Errorf("message =\n  %s\nwant\n  %s", f.Message, want)
	}
	if rule, _ := RuleByID("AG010"); f.Title != rule.Title || f.Rationale != rule.Rationale || f.Remediation != rule.Remediation {
		t.Errorf("finding does not carry the text of AG010: %+v", f)
	}
	if findingOf(mustExplain(t, snap, agent).Findings, "AG010", agent) == nil {
		t.Error("explain does not show AG010")
	}
}

func TestAG010_FiresOnlyWhenTheTargetHasPowerTheSubjectLacks(t *testing.T) {
	web := account("agents", "web")
	tests := []struct {
		name string
		opts []option
		want Severity // "" when AG010 must not fire
	}{
		{"creating pods next to an account without findings", []option{grantIn("agents", agent, createPods), grantIn("agents", web, getPods)}, ""},
		{"no way to create pods", []option{grantIn("agents", agent, getPods), clusterGrant(admin, everything)}, ""},
		{"the same rule in the same namespace", []option{grantIn("agents", agent, createPods, readSecrets), grantIn("agents", web, readSecrets)}, ""},
		{"the subject has the rule cluster-wide", []option{grantIn("agents", agent, createPods), clusterGrant(agent, readSecrets), grantIn("agents", web, readSecrets)}, ""},
		{"the target has the rule cluster-wide", []option{grantIn("agents", agent, createPods, readSecrets), clusterGrant(web, readSecrets)}, SeverityHigh},
		{"the target has the rule in another namespace", []option{grantIn("agents", agent, createPods, readSecrets), grantIn("shop", web, readSecrets)}, SeverityHigh},
		{"a target outside the scope of the pods", []option{grantIn("shop", agent, createPods), clusterGrant(admin, everything)}, ""},
		{"cluster-wide pods reach every namespace", []option{clusterGrant(agent, createPods), clusterGrant(account("shop", "admin"), everything)}, SeverityCritical},
		{"the subject is no target of itself", []option{clusterGrant(agent, everything)}, ""},
		{"cluster-admin covers every RBAC finding", []option{clusterGrant(agent, everything), grantIn("shop", web, readSecrets)}, ""},
		{"full control of a namespace covers its RBAC findings", []option{grantIn("agents", agent, everything), grantIn("agents", web, readSecrets)}, ""},
		{"patch on a Deployment is enough", []option{grantIn("agents", agent, rule("apps", "deployments", "patch")), clusterGrant(admin, everything)}, SeverityCritical},
		{"a workload grant limited to names", []option{grantIn("agents", agent, rule("apps", "deployments", "patch", "web")), clusterGrant(admin, everything)}, ""},
		{"a wildcard among other verbs is full control", []option{grantIn("agents", agent, rule("*", "*", "get,*")), grantIn("agents", web, readSecrets)}, ""},
		{"exec into pods is new to a subject that reads Secrets", []option{grantIn("agents", agent, createPods, readSecrets), grantIn("agents", web, rule("", "pods/exec", "create"), readSecrets)}, SeverityCritical},
		{"a partial wildcard does not cover full control", []option{grantIn("agents", agent, createPods, rule("", "configmaps", "*")), clusterGrant(admin, everything)}, SeverityCritical},
		{"full control of a namespace does not cover the cluster", []option{grantIn("agents", agent, everything), clusterGrant(web, readSecrets)}, SeverityHigh},
		{"the same group grant gives both the same", []option{grantIn("agents", agent, createPods), clusterGrant(group("system:serviceaccounts"), readSecrets), serviceAccount(web, nil)}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			snap := snapshot(append(tt.opts, serviceAccount(agent, nil))...)
			f := findingOf(mustAudit(t, snap, Options{Subjects: []Subject{agent}}).Findings, "AG010", agent)
			switch {
			case tt.want == "" && f != nil:
				t.Errorf("AG010 fired: %s", f.Message)
			case tt.want != "" && f == nil:
				t.Error("AG010 did not fire")
			case f != nil && f.Severity != tt.want:
				t.Errorf("severity = %s, want %s", f.Severity, tt.want)
			}
		})
	}
}

func TestAG010_ReachesTheIAMRoleOfAServiceAccount(t *testing.T) {
	aws := account("agents", "aws")
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(aws, irsa("arn:aws:iam::123456789012:role/admin")), grantIn("agents", agent, createPods))
	iam := &eks.Inventory{Roles: []*eks.Role{{Name: "admin", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("p")}}}}

	f := findingOf(auditIAM(t, snap, iam, Options{AllSubjects: true}).Findings, "AG010", agent)

	if f == nil || f.Severity != SeverityCritical {
		t.Fatalf("AG010 = %+v, want CRITICAL", f)
	}
	if want := "can run pods as ServiceAccount/agents/aws and so get its AG009: "; len(f.Message) < len(want) || f.Message[:len(want)] != want {
		t.Errorf("message = %s, want it to start with %s", f.Message, want)
	}
}

func TestAG010_ClusterAdminStillGainsTheIAMRoleOfAServiceAccount(t *testing.T) {
	aws := account("agents", "aws")
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(aws, irsa("arn:aws:iam::123456789012:role/admin")), clusterGrant(agent, everything))
	iam := &eks.Inventory{Roles: []*eks.Role{{Name: "admin", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("p")}}}}

	f := findingOf(auditIAM(t, snap, iam, Options{AllSubjects: true}).Findings, "AG010", agent)

	if f == nil || f.Severity != SeverityCritical {
		t.Fatalf("AG010 = %+v, want CRITICAL", f)
	}
	if got, want := briefs(f), []string{"*: * on *.*"}; !slices.Equal(got, want) {
		t.Errorf("evidence = %v, want %v", got, want)
	}
}

func TestAG010_ComparesIAMRolesByRole(t *testing.T) {
	aws := account("agents", "aws")
	const adminARN, passerARN = "arn:aws:iam::123456789012:role/admin", "arn:aws:iam::123456789012:role/passer"
	iam := &eks.Inventory{Roles: []*eks.Role{
		{Name: "admin", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("p")}},
		{Name: "passer", Trust: anyNamespace(), Policies: []*eks.Document{passRole("q")}},
	}}
	tests := []struct {
		name      string
		mine, its string
		want      Severity
	}{
		{"the same role", adminARN, adminARN, ""},
		{"a role that can pass roles", "", passerARN, SeverityHigh},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var own func(*corev1.ServiceAccount)
			if tt.mine != "" {
				own = irsa(tt.mine)
			}
			snap := snapshot(serviceAccount(agent, own), serviceAccount(aws, irsa(tt.its)), grantIn("agents", agent, createPods))
			f := findingOf(auditIAM(t, snap, iam, Options{AllSubjects: true}).Findings, "AG010", agent)
			switch {
			case tt.want == "" && f != nil:
				t.Errorf("AG010 fired: %s", f.Message)
			case tt.want != "" && (f == nil || f.Severity != tt.want):
				t.Errorf("AG010 = %+v, want %s", f, tt.want)
			}
		})
	}
}

func TestAG010_AppliesToUsers(t *testing.T) {
	dev := user("dev")
	snap := snapshot(clusterGrant(dev, createPods), clusterGrant(admin, everything))
	if findingOf(mustAudit(t, snap, Options{AllSubjects: true}).Findings, "AG010", dev) == nil {
		t.Error("AG010 did not fire for a user")
	}
}

func TestAG010_TakesOneStepOnly(t *testing.T) {
	middle := account("agents", "middle")
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(middle, nil), grantIn("agents", agent, createPods),
		grantIn("shop", middle, createPods), clusterGrant(account("shop", "admin"), everything))

	report := mustAudit(t, snap, Options{AllSubjects: true})

	if findingOf(report.Findings, "AG010", middle) == nil {
		t.Fatal("AG010 did not fire on the account that reaches the admin")
	}
	if f := findingOf(report.Findings, "AG010", agent); f != nil {
		t.Errorf("AG010 followed the AG010 of another account: %s", f.Message)
	}
}

func TestAG010_NamesEachTargetOnceAndTheOthersByCount(t *testing.T) {
	web := account("agents", "web")
	snap := snapshot(serviceAccount(agent, nil), clusterGrant(agent, createPods), grantIn("agents", agent, createPods),
		clusterGrant(admin, everything), grantIn("agents", web, readSecrets))

	f := findingOf(mustAudit(t, snap, Options{Subjects: []Subject{agent}}).Findings, "AG010", agent)

	if f == nil {
		t.Fatal("AG010 did not fire")
	}
	want := "can run pods as ServiceAccount/agents/admin and so get its AG003 (and 1 more ServiceAccount): " +
		f.Evidence[0].Summary + " (and 1 more grant)"
	if f.Message != want {
		t.Errorf("message =\n  %s\nwant\n  %s", f.Message, want)
	}
}

func TestAG010_IsLeftToTheGroupThatGrantsThePods(t *testing.T) {
	members := group("system:serviceaccounts:agents")
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(admin, nil), grantIn("agents", members, createPods), clusterGrant(admin, everything))

	report := mustAudit(t, snap, Options{})

	if findingOf(report.Findings, "AG010", members) == nil {
		t.Error("AG010 is missing on the group")
	}
	if f := findingOf(report.Findings, "AG010", agent); f != nil {
		t.Errorf("AG010 is reported on a member too: %s", f.Message)
	}
}
