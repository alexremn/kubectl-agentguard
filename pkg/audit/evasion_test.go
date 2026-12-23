package audit

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// The API server compares resourceNames with the name in the request. list, watch, create and deletecollection have
// none, so the entry "" allows them on every object.
func TestAudit_AnEmptyResourceNameDoesNotHideAGrant(t *testing.T) {
	tests := []struct {
		name, ruleID string
		rule         rbacv1.PolicyRule
	}{
		{"listing secrets", "AG005", rule("", "secrets", "list,watch", "")},
		{"next to a real name", "AG005", rule("", "secrets", "list", "", "llm-key")},
		{"deleting collections", "AG006", rule("", "persistentvolumeclaims", "deletecollection", "")},
		{"creating webhooks", "AG004", rule("admissionregistration.k8s.io", "mutatingwebhookconfigurations", "create", "")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			snap := snapshot(serviceAccount(agent, nil), clusterGrant(agent, tt.rule))
			if got := ruleIDs(mustAudit(t, snap, Options{AllSubjects: true}).Findings, agent); !slices.Equal(got, []string{tt.ruleID}) {
				t.Errorf("findings = %v, want %s", got, tt.ruleID)
			}
			if again := mustSuggest(t, snap, agent); len(again.Removed) == 0 {
				t.Error("suggest keeps the grant")
			}
		})
	}
	t.Run("running pods", func(t *testing.T) {
		got := paths(mustExplain(t, snapshot(grantIn("agents", agent, rule("", "pods", "create", ""))), agent))
		if len(got) != 1 || !strings.HasPrefix(got[0], "run-as ") {
			t.Errorf("paths = %v, want run-as", got)
		}
	})
	t.Run("a request that always has a name is not allowed", func(t *testing.T) {
		snap := snapshot(clusterGrant(agent, rule("", "pods/exec,serviceaccounts/token", "create", ""), rule("", "secrets", "get", "")))
		if got := ruleIDs(mustAudit(t, snap, Options{AllSubjects: true}).Findings, agent); len(got) != 0 {
			t.Errorf("findings = %v, want none", got)
		}
	})
	t.Run("a real name still restricts", func(t *testing.T) {
		snap := snapshot(clusterGrant(agent, rule("", "secrets", "list,create", "llm-key")))
		if got := ruleIDs(mustAudit(t, snap, Options{AllSubjects: true}).Findings, agent); len(got) != 0 {
			t.Errorf("findings = %v, want none", got)
		}
	})
}

func aggregating(name, label string) option {
	return func(s *kube.Snapshot) {
		s.ClusterRoles = append(s.ClusterRoles, rbacv1.ClusterRole{
			ObjectMeta:      metav1.ObjectMeta{Name: name},
			AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{label: "true"}}}},
		})
	}
}

func TestAudit_OfflineWarnsAboutAnAggregatedRoleWithoutItsParts(t *testing.T) {
	const want = "ClusterRole platform aggregates the ClusterRoles that match to-platform=true, and none was found: its grants are unknown"
	warnings := func(opts ...option) []string {
		opts = append(opts, aggregating("platform", "to-platform"), clusterBinding("b", "platform", agent))
		return mustAudit(t, snapshot(opts...), Options{AllSubjects: true}).Warnings
	}
	if got := warnings(offline); !slices.Equal(got, []string{want}) {
		t.Errorf("warnings = %q, want %q", got, want)
	}
	part := func(s *kube.Snapshot) {
		clusterRole("part", getPods)(s)
		s.ClusterRoles[len(s.ClusterRoles)-1].Labels = map[string]string{"to-platform": "true"}
	}
	if got := warnings(offline, part); len(got) != 0 {
		t.Errorf("warnings with the part in the files = %q", got)
	}
	if got := warnings(); len(got) != 0 { // a cluster has already filled in the rules
		t.Errorf("warnings for a cluster = %q", got)
	}
}

func TestSuggest_RemovesWhatIsFlaggedOnlyTogetherWithAnInheritedGrant(t *testing.T) {
	everyone := group("system:serviceaccounts:agents")
	s := mustSuggest(t, snapshot(serviceAccount(agent, nil),
		grantIn("agents", agent, getPods, rule("", "pods/exec", "create")),
		grantIn("agents", everyone, rule("", "secrets", "get", "registry"))), agent)
	assertLines(t, suggested(s), []string{"agents: get on pods.core"})
	assertLines(t, removals(s), []string{"AG002 agents: create on pods/exec.core"})
}

func TestSuggest_SaysWhichRulesInheritedGrantsStillBreak(t *testing.T) {
	everyone := group("system:serviceaccounts:agents")
	s := mustSuggest(t, snapshot(serviceAccount(agent, nil), grantIn("agents", agent, getPods),
		clusterGrant(everyone, rule("", "secrets", "list"), rule("", "*", "get"))), agent)
	assertLines(t, suggested(s), []string{"agents: get on pods.core"})
	if want := "With them, the audit still reports AG002, AG003, AG005, AG011 for the subject."; !strings.HasSuffix(s.Notes[len(s.Notes)-1], want) {
		t.Errorf("notes = %q, want the last to end with %q", s.Notes, want)
	}
}

func TestSuggest_NarrowsAllVerbsOnURLsToGet(t *testing.T) {
	s := mustSuggest(t, snapshot(clusterGrant(agent, urlRule("/metrics", "*"))), agent)
	assertLines(t, suggested(s), []string{"*: get on /metrics"})
	const want = "Narrowed: * on nonResourceURLs /metrics became get."
	if !slices.Contains(s.Notes, want) {
		t.Errorf("notes = %q, want %q", s.Notes, want)
	}
}

func TestAudit_AWorkloadsServiceAccountNeedsNoManifest(t *testing.T) {
	web := account("agents", "web")
	snap := snapshot(offline, workload("Pod", "p", web, nil, nil),
		grantIn("agents", group("system:serviceaccounts:agents"), rule("", "pods/exec", "create")),
		clusterGrant(group("system:authenticated"), rule("", "secrets", "get", "ca")))
	if got := ruleIDs(mustAudit(t, snap, Options{AllSubjects: true}).Findings, web); !slices.Equal(got, []string{"AG002", "AG008"}) {
		t.Errorf("findings = %v, want AG002, AG008", got)
	}
}

func TestBlastRadius_CountsTheIAMRoleOfAReachedAccount(t *testing.T) {
	web := account("agents", "web")
	snap := snapshot(serviceAccount(web, irsa("arn:aws:iam::123456789012:role/provisioner")), grantIn("agents", agent, rule("", "pods", "create")))
	iam := &eks.Inventory{Roles: []*eks.Role{{Name: "provisioner", Trust: anyNamespace(), Policies: []*eks.Document{passRole("p")}}}}
	e, err := Explain(snap, iam, agent)
	if err != nil {
		t.Fatal(err)
	}
	report := auditIAM(t, snap, iam, Options{AllSubjects: true})
	if got := blastRadiusOf(t, report, agent); got != SeverityHigh || e.BlastRadius != SeverityHigh {
		t.Errorf("blast radius in audit = %s, in explain = %s, want HIGH", got, e.BlastRadius)
	}
	if got := paths(e); len(got) != 1 || !strings.HasSuffix(got[0], " > ServiceAccount/agents/web=HIGH") {
		t.Errorf("paths = %v", got)
	}
}

// Every subject reaches every other one here. It took minutes when each of them listed the others.
func TestAudit_ManyPrivilegedServiceAccountsDoNotStallIt(t *testing.T) {
	subjects := make([]Subject, 30000)
	for i := range subjects {
		subjects[i] = account("agents", fmt.Sprintf("sa-%d", i))
	}
	start := time.Now()
	mustAudit(t, snapshot(offline, clusterBinding("all", "cluster-admin", subjects...)), Options{AllSubjects: true})
	if took := time.Since(start); took > time.Minute {
		t.Errorf("took %s", took)
	}
}

// The name of the volume proves nothing: when the ServiceAccount turns automounting off, the API server adds none.
func TestAG008_CountsAProjectedTokenWhateverTheServiceAccountSays(t *testing.T) {
	off := func(sa *corev1.ServiceAccount) { v := false; sa.AutomountServiceAccountToken = &v }
	mounts := func(projects bool) []string {
		snap := snapshot(serviceAccount(agent, off), clusterGrant(agent, rule("", "secrets", "get")), workload("Pod", "p", agent, nil, nil))
		snap.Workloads[0].ProjectsToken = projects
		return ruleIDs(mustAudit(t, snap, Options{AllSubjects: true}).Findings, agent)
	}
	if got := mounts(true); !slices.Equal(got, []string{"AG005", "AG008"}) {
		t.Errorf("with a projected token: %v, want AG005, AG008", got)
	}
	if got := mounts(false); !slices.Equal(got, []string{"AG005"}) {
		t.Errorf("without one: %v, want AG005", got)
	}
}
