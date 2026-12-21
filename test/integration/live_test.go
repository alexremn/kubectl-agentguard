//go:build integration

package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

type auditOutput struct {
	Mode     string
	Subjects []audit.SubjectResult
	Findings []audit.Finding
	Warnings []string
}

func decode[T any](t *testing.T, r result) T {
	t.Helper()
	var out T
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		t.Fatalf("exit code %d, error %v, not JSON: %v\n%s", r.code, r.err, err, r.stdout)
	}
	return out
}

// summarize lists the findings as "AG001 ServiceAccount/agents/debug-agent", sorted.
func summarize(findings []audit.Finding) []string {
	out := make([]string, 0, len(findings))
	for i := range findings {
		out = append(out, findings[i].RuleID+" "+findings[i].Subject.String())
	}
	slices.Sort(out)
	return out
}

func assertFindings(t *testing.T, r result, wantCode int, want ...string) auditOutput {
	t.Helper()
	out := decode[auditOutput](t, r)
	if got := summarize(out.Findings); !slices.Equal(got, want) {
		t.Errorf("findings =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	if r.code != wantCode {
		t.Errorf("exit code = %d (%v), want %d", r.code, r.err, wantCode)
	}
	return out
}

// Several tests read these; whichever runs first creates them.
var (
	createVulnerable   sync.Once
	createSecretReader sync.Once
)

func needVulnerable(t *testing.T) {
	t.Helper()
	createVulnerable.Do(func() { mustCreate(t, readExample(t, "vulnerable-agent.yaml", "agents")) })
}

func needSecretReader(t *testing.T) {
	t.Helper()
	createSecretReader.Do(func() { mustCreate(t, secretReader) })
}

func TestAudit_VulnerableExampleHasEveryRBACFindingOnItsSubject(t *testing.T) {
	needVulnerable(t)
	out := assertFindings(t, runAs(t, listers, "audit", "-n", "agents", "--all-subjects", "-o", "json"), 2,
		"AG001 ServiceAccount/agents/debug-agent",
		"AG002 ServiceAccount/agents/ai-agent",
		"AG003 ServiceAccount/agents/ops-agent",
		"AG004 ServiceAccount/agents/gitops-bot",
		"AG005 ServiceAccount/agents/ai-agent",
		"AG006 ServiceAccount/agents/cleanup",
		"AG008 ServiceAccount/agents/ai-agent",
		"AG010 ServiceAccount/agents/deploy-agent",
	)
	if out.Mode != "live" {
		t.Errorf("mode = %q, want live", out.Mode)
	}
	if len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0], "--iam-dir was not given") {
		t.Errorf("warnings = %q, want only the one about the IRSA annotation", out.Warnings)
	}
}

// Together with the bindings that every new cluster has, so this is also the test against false alarms about those.
func TestAudit_FixedExampleIsCleanInARealCluster(t *testing.T) {
	mustCreate(t, readExample(t, "fixed-agent.yaml", "fixed"))
	out := assertFindings(t, runAs(t, listers, "audit", "-n", "fixed", "--all-subjects", "-o", "json"), 0)
	if !slices.ContainsFunc(out.Subjects, func(s audit.SubjectResult) bool { return s.Subject.String() == "ServiceAccount/fixed/ai-agent" }) {
		t.Errorf("the example was not audited: %v", out.Subjects)
	}
}

func TestAudit_FailOnDecidesTheExitCode(t *testing.T) {
	needSecretReader(t)
	needVulnerable(t)
	for _, tt := range []struct {
		namespace, failOn string
		want              int
	}{{"other", "high", 2}, {"other", "critical", 0}, {"agents", "critical", 2}} {
		if r := runAs(t, listers, "audit", "-n", tt.namespace, "--fail-on", tt.failOn); r.code != tt.want {
			t.Errorf("-n %s --fail-on %s: exit code = %d (%v), want %d", tt.namespace, tt.failOn, r.code, r.err, tt.want)
		}
	}
}

func TestAudit_NamespaceFlagsDecideWhoseServiceAccountsAreAudited(t *testing.T) {
	needSecretReader(t)
	needVulnerable(t)
	namespaces := func(r result) string {
		var out []string
		for _, s := range decode[auditOutput](t, r).Subjects {
			if ns := s.Subject.Namespace; ns == "agents" || ns == "other" {
				out = append(out, ns)
			}
		}
		return strings.Join(slices.Compact(out), " ")
	}
	kubeconfig := kubeconfigOf(t, listers)
	inOther := withContextNamespace(t, kubeconfig, "other")
	for _, tt := range []struct {
		name       string
		kubeconfig string
		args       []string
		want       string
	}{
		{"-n", kubeconfig, []string{"-n", "other"}, "other"},
		{"-A", kubeconfig, []string{"-A"}, "agents other"},
		{"-A wins over -n", kubeconfig, []string{"-A", "-n", "other"}, "agents other"},
		{"neither, and a context without a namespace: default", kubeconfig, nil, ""},
		{"neither, and a context with a namespace", inOther, nil, "other"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := namespaces(runWith(t, tt.kubeconfig, append([]string{"audit", "-o", "json"}, tt.args...)...)); got != tt.want {
				t.Errorf("audited %q, want %q", got, tt.want)
			}
		})
	}
}

func withContextNamespace(t *testing.T, kubeconfig, namespace string) string {
	t.Helper()
	config, err := clientcmd.LoadFromFile(kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range config.Contexts {
		c.Namespace = namespace
	}
	path := filepath.Join(t.TempDir(), "kubeconfig")
	if err := clientcmd.WriteToFile(*config, path); err != nil {
		t.Fatal(err)
	}
	return path
}

// The context's namespace is default, so the workloads of the subject must come from the subject's own namespace.
func TestAudit_NamedSubjectIsAuditedWholeFromAnyNamespace(t *testing.T) {
	needVulnerable(t)
	assertFindings(t, runAs(t, listers, "audit", "--subject", "agents/ai-agent", "-o", "json"), 2,
		"AG002 ServiceAccount/agents/ai-agent", "AG005 ServiceAccount/agents/ai-agent", "AG008 ServiceAccount/agents/ai-agent")
	assertFindings(t, runAs(t, listers, "audit", "--subject", "group:agentguard-listers", "-o", "json"), 0)
}

func TestAudit_ResolvesAggregatedRolesThatNoControllerFilledIn(t *testing.T) {
	var edit rbacv1.ClusterRole
	if err := admin.Get(t.Context(), client.ObjectKey{Name: "edit"}, &edit); err != nil {
		t.Fatal(err)
	}
	if edit.AggregationRule == nil || len(edit.Rules) != 0 {
		t.Fatalf("this test needs an edit role with an aggregationRule and no rules, got %d rules", len(edit.Rules))
	}
	mustCreate(t, editor)
	const subject = " ServiceAccount/edited/edit-agent"
	assertFindings(t, runAs(t, listers, "audit", "-n", "edited", "-o", "json"), 2,
		"AG002"+subject, "AG004"+subject, "AG005"+subject, "AG006"+subject)
}

func TestExplain_ShowsALiveSubject(t *testing.T) {
	needVulnerable(t)
	r := runAs(t, listers, "explain", "agents/ai-agent", "-o", "json")
	e := decode[audit.Explanation](t, r)
	if r.code != 0 || e.BlastRadius != audit.SeverityCritical || len(e.Findings) != 3 {
		t.Errorf("exit code %d (%v), blast radius %s, %d findings; want 0, CRITICAL, 3", r.code, r.err, e.BlastRadius, len(e.Findings))
	}
	direct := slices.DeleteFunc(slices.Clone(e.Permissions), func(p audit.Permission) bool { return p.Via != "" })
	if len(direct) != 4 || len(direct) == len(e.Permissions) {
		t.Errorf("%d of %d permissions are direct; want 4, and more that every authenticated subject inherits", len(direct), len(e.Permissions))
	}
	if len(e.Workloads) != 1 || e.Workloads[0].String() != "Deployment/agents/ag008-mounts-the-token" {
		t.Errorf("workloads = %v", e.Workloads)
	}
	if !slices.ContainsFunc(e.EscalationPaths, func(p audit.EscalationPath) bool { return p.Kind == "exec-into" && len(p.Targets) > 0 }) {
		t.Errorf("want an exec-into path with targets, got %+v", e.EscalationPaths)
	}
	if r := runAs(t, listers, "explain", "agents/nobody"); r.code != 1 || !strings.Contains(fmt.Sprint(r.err), "subject not found") {
		t.Errorf("unknown subject: exit code %d, error %v", r.code, r.err)
	}
	if r := runAs(t, listers, "explain", "group:agentguard-listers"); r.code != 0 || !strings.Contains(r.stdout, "Blast radius:  no rule matched") {
		t.Errorf("group: exit code %d, error %v\n%s", r.code, r.err, r.stdout)
	}
}

// The promise of suggest, end to end: the API server accepts its output, and a subject that is bound to nothing else
// has no finding left.
func TestSuggest_RebindingToTheSuggestedRolesLeavesNoFinding(t *testing.T) {
	mustCreate(t, powerful)
	const subject = " ServiceAccount/rebound/worker-agent"
	before := []string{"AG002" + subject, "AG003" + subject, "AG004" + subject, "AG005" + subject, "AG006" + subject, "AG008" + subject}
	assertFindings(t, runAs(t, listers, "audit", "--subject", "rebound/worker-agent", "-o", "json"), 2, before...)

	asYAML := runAs(t, listers, "suggest", "rebound/worker-agent")
	if asYAML.code != 0 || asYAML.stderr != "" {
		t.Fatalf("exit code %d, error %v, stderr %q", asYAML.code, asYAML.err, asYAML.stderr)
	}
	for _, old := range []string{"RoleBinding/rebound/old-edit", "ClusterRoleBinding/old-admin", "ClusterRoleBinding/old-mixed"} {
		if !strings.Contains(asYAML.stdout, old) {
			t.Errorf("the output does not name %s for replacement", old)
		}
	}
	suggestion := decode[audit.Suggestion](t, runAs(t, listers, "suggest", "rebound/worker-agent", "-o", "json"))
	if len(suggestion.Roles) != 1 || len(suggestion.ClusterRoles) != 1 {
		t.Fatalf("got %d Roles and %d ClusterRoles, want one of each", len(suggestion.Roles), len(suggestion.ClusterRoles))
	}
	// Nothing of it may exist yet: suggest only prints.
	mustCreate(t, asYAML.stdout)
	rebind(t, suggestion.Roles[0].Name, suggestion.ClusterRoles[0].Name)

	assertFindings(t, runAs(t, listers, "audit", "--subject", "rebound/worker-agent", "-o", "json"), 0)
	assertSecretAccess(t, &suggestion.Roles[0])
}

// rebind replaces the bindings of the subject in powerful.
func rebind(t *testing.T, role, clusterRole string) {
	t.Helper()
	for _, old := range []client.Object{
		&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "old-edit", Namespace: "rebound"}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "old-admin"}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "old-mixed"}},
	} {
		if err := admin.Delete(t.Context(), old); err != nil {
			t.Fatal(err)
		}
	}
	subjects := []rbacv1.Subject{{Kind: "ServiceAccount", Name: "worker-agent", Namespace: "rebound"}}
	for _, created := range []client.Object{
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "new", Namespace: "rebound"}, Subjects: subjects,
			RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "new"}, Subjects: subjects,
			RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: clusterRole},
		},
	} {
		if err := admin.Create(t.Context(), created); err != nil {
			t.Fatal(err)
		}
	}
}

func assertSecretAccess(t *testing.T, role *rbacv1.Role) {
	t.Helper()
	if !slices.ContainsFunc(role.Rules, func(r rbacv1.PolicyRule) bool {
		return slices.Equal(r.Resources, []string{"secrets"}) && slices.Equal(r.Verbs, []string{"get"}) && slices.Equal(r.ResourceNames, []string{"llm-key"})
	}) {
		t.Errorf("want get on the one Secret that the workload reads, got %+v", role.Rules)
	}
}

func TestAudit_WithoutListOnAnRBACKindFails(t *testing.T) {
	for _, tt := range []struct{ group, resource string }{
		{withoutRBAC, "clusterrolebindings.rbac.authorization.k8s.io"},
		{withoutAccess, "roles.rbac.authorization.k8s.io"},
	} {
		r := runAs(t, tt.group, "audit", "-A")
		if r.code != 1 || !strings.Contains(fmt.Sprint(r.err), "cannot list "+tt.resource) || r.stdout != "" {
			t.Errorf("%s: exit code %d, error %v, stdout %q; want 1, the resource and no report", tt.group, r.code, r.err, r.stdout)
		}
	}
}

func TestAudit_WithoutListOnWorkloadsWarnsAndKeepsItsVerdict(t *testing.T) {
	needSecretReader(t)
	mustCreate(t, strings.NewReplacer("other-agent", "quiet-agent", "namespace: other", "namespace: quiet", "{name: other}", "{name: quiet}",
		"resources: [secrets]", "resources: [configmaps]").Replace(secretReader))
	for namespace, want := range map[string]int{"other": 2, "quiet": 0} {
		r := runAs(t, withoutPods, "audit", "-n", namespace)
		if r.code != want {
			t.Errorf("-n %s: exit code = %d (%v), want %d", namespace, r.code, r.err, want)
		}
		for _, resource := range []string{"pods", "deployments.apps", "cronjobs.batch"} {
			if !strings.Contains(r.stderr, "warning: cannot list "+resource+": AG008 and workload-based detection are incomplete\n") {
				t.Errorf("-n %s: no warning about %s in %q", namespace, resource, r.stderr)
			}
		}
	}
}

func TestFilename_AuditsWithoutACluster(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manifest.yaml")
	if err := os.WriteFile(path, []byte(readExample(t, "vulnerable-agent.yaml", "agents")), 0o600); err != nil {
		t.Fatal(err)
	}
	offline := summarize(decode[auditOutput](t, runWith(t, "does-not-exist", "audit", "-f", path, "--all-subjects", "-o", "json")).Findings)
	needVulnerable(t)
	live := summarize(decode[auditOutput](t, runAs(t, listers, "audit", "-n", "agents", "--all-subjects", "-o", "json")).Findings)
	if !slices.Equal(offline, live) {
		t.Errorf("the files give\n  %s\nand the cluster gives\n  %s", strings.Join(offline, "\n  "), strings.Join(live, "\n  "))
	}
}
