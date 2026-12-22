package audit

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"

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
		{"patch on one named Deployment is enough", []option{grantIn("agents", agent, rule("apps", "deployments", "patch", "web")), clusterGrant(admin, everything)}, SeverityCritical},
		{"update on one named CronJob is enough", []option{grantIn("agents", agent, rule("batch", "cronjobs", "update", "web")), clusterGrant(admin, everything)}, SeverityCritical},
		{"create limited to names allows nothing", []option{grantIn("agents", agent, rule("apps", "deployments", "create", "web")), clusterGrant(admin, everything)}, ""},
		{"creating Jobs", []option{grantIn("agents", agent, rule("batch", "jobs", "create")), clusterGrant(admin, everything)}, SeverityCritical},
		{"the pods of a Job cannot be changed", []option{grantIn("agents", agent, rule("batch", "jobs", "patch,update")), clusterGrant(admin, everything)}, ""},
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

// The API server lets a change of a pod replace the image and not the ServiceAccount.
func TestAG010_ChangingPodsGetsTheAccountTheyRunAs(t *testing.T) {
	const image, run = "can change the image of pods that run as ServiceAccount/agents/admin and so get its AG003", "can run pods as ServiceAccount/agents/admin and so get its AG003"
	for verbs, want := range map[string]string{"patch": image, "update": image, "create,patch": run} {
		snap := snapshot(serviceAccount(agent, nil), clusterGrant(admin, everything), grantIn("agents", agent, rule("", "pods", verbs)))
		f := findingOf(mustAudit(t, snap, Options{Subjects: []Subject{agent}}).Findings, "AG010", agent)
		if f == nil || !strings.HasPrefix(f.Message, want+": ") {
			t.Errorf("%s: AG010 = %+v, want %s", verbs, f, want)
		}
	}
}

func TestExplain_ChangingPodsIsNoWayToRunThemAsAnyAccount(t *testing.T) {
	for _, tt := range []struct{ group, resource, verbs, names, want string }{
		{"", "pods", "create", "", "run-as"},
		{"", "pods", "patch", "", "exec-into"},
		{"batch", "jobs", "create", "", "run-as"},
		{"batch", "jobs", "patch,update", "", ""},
		{"apps", "deployments", "patch", "web", "run-as"},
	} {
		access := rule(tt.group, tt.resource, tt.verbs)
		if tt.names != "" {
			access = rule(tt.group, tt.resource, tt.verbs, tt.names)
		}
		var kinds []string
		for _, path := range mustExplain(t, snapshot(grantIn("agents", agent, access)), agent).EscalationPaths {
			kinds = append(kinds, path.Kind)
		}
		if got := strings.Join(kinds, " "); got != tt.want {
			t.Errorf("%s on %s %s: paths = %q, want %q", tt.verbs, tt.resource, tt.names, got, tt.want)
		}
	}
}

func TestAG010_CountsTheTargetsOfSeveralNamespaces(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), grantIn("a", agent, createPods), grantIn("b", agent, createPods),
		grantIn("a", account("a", "reader"), readSecrets), clusterGrant(account("b", "admin"), everything))

	f := findingOf(mustAudit(t, snap, Options{Subjects: []Subject{agent}}).Findings, "AG010", agent)

	if want := "can run pods as ServiceAccount/b/admin and so get its AG003 (and 1 more ServiceAccount): "; f == nil || !strings.HasPrefix(f.Message, want) || len(f.Evidence) != 2 {
		t.Errorf("AG010 = %+v, want %s with both grants", f, want)
	}
}

// Every account can run pods everywhere and has a power that the others lack. Comparing them must not allocate for every
// pair: with 5000 accounts that took minutes. Allocations, unlike time, do not depend on the load of the machine.
func TestAG010_ScalesWithAccountsThatAllOfferSomethingNew(t *testing.T) {
	audit := func(accounts int) (report *Report, allocations float64) {
		opts := make([]option, 0, 2*accounts)
		for i := range accounts {
			s := account(fmt.Sprintf("n%d", i), "a")
			opts = append(opts, clusterGrant(s, runDeployments), grantIn(s.Namespace, s, readSecrets))
		}
		snap := snapshot(opts...)
		allocations = testing.AllocsPerRun(1, func() { report = mustAudit(t, snap, Options{AllSubjects: true}) })
		return report, allocations
	}

	_, few := audit(200)
	report, many := audit(800)

	if many > 6*few {
		t.Errorf("4 times the accounts took %.1f times the allocations", many/few)
	}
	f := findingOf(report.Findings, "AG010", account("n1", "a"))
	if want := "can run pods as ServiceAccount/n0/a and so get its AG005 (and 798 more ServiceAccounts): "; f == nil || !strings.HasPrefix(f.Message, want) {
		t.Errorf("AG010 = %+v, want %s", f, want)
	}
}

func TestAG010_NamesOneGrantOnce(t *testing.T) {
	for _, verbs := range []string{"create,patch", "*"} {
		snap := snapshot(serviceAccount(agent, nil), clusterGrant(admin, everything), grantIn("agents", agent, rule("", "pods", verbs)))
		f := findingOf(mustAudit(t, snap, Options{Subjects: []Subject{agent}}).Findings, "AG010", agent)
		if f == nil || len(f.Evidence) != 1 || strings.Join(f.Evidence[0].Verbs, ",") != verbs {
			t.Errorf("%s: AG010 = %+v, want one entry with all verbs", verbs, f)
		}
	}
}

// Server-side apply creates a missing object when the subject may patch and create it, and gives the API server the name to
// authorize both with.
func TestAG010_CreatingANamedPodTakesPatchAndCreate(t *testing.T) {
	pods := func(verbs string, names ...string) rbacv1.PolicyRule { return rule("", "pods", verbs, names...) }
	for _, tt := range []struct {
		name   string
		grants []option
		scope  string // of the evidence, "" when there is no finding
	}{
		{"both in one rule", []option{grantIn("agents", agent, pods("create,patch", "debug"))}, "agents"},
		{"a named Job", []option{grantIn("agents", agent, rule("batch", "jobs", "create,patch", "nightly"))}, "agents"},
		{"in two rules", []option{grantIn("agents", agent, pods("create", "debug"), pods("patch", "debug"))}, "agents"},
		{"in two bindings", []option{grantIn("agents", agent, pods("create", "debug")), clusterGrant(agent, pods("patch", "debug"))}, "agents"},
		{"create in the wider one", []option{clusterGrant(agent, pods("create", "debug")), grantIn("agents", agent, pods("patch", "debug"))}, "agents"},
		{"patch on every Job", []option{grantIn("agents", agent, rule("batch", "jobs", "create", "nightly"), rule("batch", "jobs", "patch"))}, "agents"},
		{"create alone", []option{grantIn("agents", agent, pods("create", "debug"))}, ""},
		{"create and update", []option{grantIn("agents", agent, pods("create,update", "debug"))}, ""},
		{"different names", []option{grantIn("agents", agent, pods("create", "a"), pods("patch", "b"))}, ""},
		{"different namespaces", []option{grantIn("agents", agent, pods("create", "debug")), grantIn("other", agent, pods("patch", "debug"))}, ""},
		{"different resources", []option{grantIn("agents", agent, pods("create", "debug"), rule("batch", "jobs", "patch", "debug"))}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := slices.Concat(tt.grants, []option{serviceAccount(agent, nil), clusterGrant(admin, everything)})
			f := findingOf(mustAudit(t, snapshot(opts...), Options{Subjects: []Subject{agent}}).Findings, "AG010", agent)
			switch {
			case tt.scope == "" && f != nil:
				t.Errorf("AG010 = %+v, want none", f)
			case tt.scope != "" && (f == nil || len(f.Evidence) != 1 || f.Evidence[0].Scope != tt.scope || !strings.HasPrefix(f.Message, "can run pods as ")):
				t.Errorf("AG010 = %+v, want one entry in %s", f, tt.scope)
			}
			s := mustSuggest(t, snapshot(opts...), agent)
			if left := mustAudit(t, rebound(s, clusterGrant(admin, everything)), Options{Subjects: []Subject{agent}}).Findings; len(left) > 0 {
				t.Errorf("the suggested roles still have %v", ruleIDs(left, agent))
			}
		})
	}
}

// AG002 takes two permissions. A member that has one through the group and the other itself has more than the group.
func TestAG010_CountsWhatAMemberCombinesWithThePermissionsOfTheGroup(t *testing.T) {
	members := group("system:serviceaccounts:agents")
	snap := snapshot(serviceAccount(agent, nil), grantIn("agents", members, createPods, rule("", "pods/exec", "create")),
		grantIn("agents", agent, rule("", "secrets", "get", "db-login")))
	f := findingOf(mustAudit(t, snap, Options{Subjects: []Subject{members}}).Findings, "AG010", members)
	if f == nil || !strings.Contains(f.Message, "so get its AG002") {
		t.Errorf("AG010 = %+v, want the AG002 of the member", f)
	}
}
