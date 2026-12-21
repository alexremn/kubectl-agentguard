package audit

import (
	"encoding/json"
	"flag"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

var update = flag.Bool("update", false, "update golden files")

func blastRadiusOf(t *testing.T, r *Report, subject Subject) Severity {
	t.Helper()
	for _, s := range r.Subjects {
		if s.Subject == subject {
			return s.BlastRadius
		}
	}
	t.Fatalf("%s was not audited", subject)
	return ""
}

func TestAudit_ReportsAnInheritedFindingOnceOnItsGroup(t *testing.T) {
	everyone := group("system:serviceaccounts")
	snap := snapshot(serviceAccount(agent, nil), workload("Deployment", "agent", agent, nil, nil),
		clusterGrant(everyone, rule("", "pods/exec", "create"), rule("", "secrets", "get")))

	report := mustAudit(t, snap, Options{})

	if got := ruleIDs(report.Findings, agent); len(got) != 0 {
		t.Errorf("findings of the ServiceAccount = %v, want none", got)
	}
	if got := ruleIDs(report.Findings, everyone); !slices.Equal(got, []string{"AG002", "AG005"}) {
		t.Errorf("findings of the group = %v", got)
	}
	// What the ServiceAccount can do does not change with who reports it, and explain must not contradict audit.
	if got, want := blastRadiusOf(t, report, agent), mustExplain(t, snap, agent).BlastRadius; got != want || got != SeverityCritical {
		t.Errorf("blast radius in audit = %s, in explain = %s, want CRITICAL in both", got, want)
	}
}

func TestAudit_KeepsAFindingThatNoSingleGroupExplains(t *testing.T) {
	exec, secrets := rule("", "pods/exec", "create"), rule("", "secrets", "get")
	tests := map[string][]option{
		"partly direct":       {grantIn("agents", agent, exec), clusterGrant(group("system:serviceaccounts"), secrets)},
		"through two groups":  {grantIn("agents", group("system:serviceaccounts:agents"), exec), grantIn("agents", group("system:authenticated"), secrets)},
		"direct and by group": {clusterGrant(agent, exec), clusterGrant(group("system:authenticated"), exec)},
	}
	for name, opts := range tests {
		report := mustAudit(t, snapshot(append(opts, serviceAccount(agent, nil))...), Options{})
		if findingOf(report.Findings, "AG002", agent) == nil {
			t.Errorf("%s: AG002 is missing on the ServiceAccount", name)
		}
	}
}

func TestAudit_NamedSubjectsKeepTheirInheritedFindings(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), clusterGrant(group("system:serviceaccounts"), rule("", "secrets", "get")))
	report := mustAudit(t, snap, Options{Subjects: []Subject{agent}})
	if findingOf(report.Findings, "AG005", agent) == nil {
		t.Error("--subject must show inherited findings")
	}
}

func TestAudit_OnlyCountsWhatItReports(t *testing.T) {
	snap := snapshot(clusterGrant(agent, rule("", "secrets", "get"), rule("", "namespaces", "delete")), serviceAccount(account("agents", "idle-agent"), nil),
		grantIn("build", account("build", "runner"), rule("batch", "jobs", "create")))
	want := []SubjectResult{
		{Subject: agent, BlastRadius: SeverityHigh, Findings: 2},
		{Subject: account("agents", "idle-agent"), BlastRadius: SeverityLow},
		{Subject: account("build", "runner"), BlastRadius: SeverityMedium}, // no finding, but it can run pods
	}
	if got := mustAudit(t, snap, Options{}).Subjects; !slices.Equal(got, want) {
		t.Errorf("subjects = %+v, want %+v", got, want)
	}
}

func TestBlastRadius_CountsWhatAnEscalationPathReaches(t *testing.T) {
	runsPods := grantIn("agents", agent, rule("", "pods", "create"))
	tests := []struct {
		name string
		opts []option
		want Severity
	}{
		{"nobody to become", []option{runsPods}, SeverityMedium},
		{"a harmless neighbour", []option{runsPods, clusterGrant(account("agents", "web"), getPods)}, SeverityMedium},
		{"a neighbour with a HIGH finding", []option{runsPods, clusterGrant(account("agents", "web"), rule("", "secrets", "get"))}, SeverityHigh},
		{"a neighbour with cluster-admin", []option{offline, runsPods, clusterBinding("root", "cluster-admin", account("agents", "victim"))}, SeverityCritical},
		{"cluster-admin in a namespace out of reach", []option{offline, runsPods, clusterBinding("root", "cluster-admin", account("other", "victim"))}, SeverityMedium},
		{
			"one hop only: the neighbour can become someone else, but has no finding itself",
			[]option{
				offline, runsPods, grantIn("other", account("agents", "web"), rule("", "pods", "create")),
				clusterBinding("root", "cluster-admin", account("other", "victim")),
			},
			SeverityMedium,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			snap := snapshot(tt.opts...)
			report, explanation := mustAudit(t, snap, Options{AllSubjects: true}), mustExplain(t, snap, agent)
			if got := blastRadiusOf(t, report, agent); got != tt.want || explanation.BlastRadius != tt.want {
				t.Errorf("blast radius in audit = %s, in explain = %s, want %s", got, explanation.BlastRadius, tt.want)
			}
			// Reaching a HIGH or CRITICAL account is AG010, with that severity; nothing else is a finding.
			var want []string
			if tt.want.AtLeast(SeverityHigh) {
				want = []string{"AG010"}
			}
			if got := ruleIDs(report.Findings, agent); !slices.Equal(got, want) || len(explanation.Findings) != len(want) {
				t.Errorf("findings in audit = %v, in explain = %+v, want %v", got, explanation.Findings, want)
			}
			if f := findingOf(report.Findings, "AG010", agent); f != nil && f.Severity != tt.want {
				t.Errorf("AG010 severity = %s, want %s", f.Severity, tt.want)
			}
		})
	}
}

func TestResults_ShareNoMemory(t *testing.T) {
	// One role through two bindings: every list below comes from the same rule.
	web := account("agents", "web")
	snap := snapshot(clusterRole("shared", rule("apps", "statefulsets", "delete", "db"), rbacv1.PolicyRule{NonResourceURLs: []string{"/metrics"}, Verbs: []string{"get"}}),
		clusterBinding("a", "shared", agent, web), clusterBinding("b", "shared", agent))

	findings := mustAudit(t, snap, Options{AllSubjects: true}).Findings
	findingOf(findings, "AG006", agent).Evidence[0].ResourceNames[0] = "changed"
	if got := findingOf(findings, "AG006", web).Evidence[0].ResourceNames[0]; got != "db" {
		t.Errorf("changing the evidence of one subject changed another's: %q", got)
	}

	p := mustExplain(t, snap, agent).Permissions // sorted: both rules through binding a, then both through b
	p[0].NonResourceURLs[0] = "changed"
	for _, list := range [][]string{p[0].Verbs, p[1].APIGroups, p[1].Resources, p[1].ResourceNames, p[1].Verbs} {
		list[0] = "changed"
	}
	if p[2].NonResourceURLs[0] != "/metrics" || p[2].Verbs[0] != "get" ||
		p[3].APIGroups[0] != "apps" || p[3].Resources[0] != "statefulsets" || p[3].ResourceNames[0] != "db" || p[3].Verbs[0] != "delete" {
		t.Errorf("changing one permission changed another: %+v", p[2:])
	}
}

func TestAudit_SortsFindingsBySeveritySubjectAndRule(t *testing.T) {
	bad := []rbacv1.PolicyRule{rule("", "secrets", "get"), rule("", "namespaces", "delete"), rule("", "pods/dynamic", "patch")}
	snap := snapshot(clusterGrant(group("ops"), bad...), clusterGrant(user("zoe"), bad...), clusterGrant(account("b", "x"), bad...), clusterGrant(account("a", "y"), bad...))
	findings := mustAudit(t, snap, Options{AllSubjects: true}).Findings
	got := make([]string, 0, len(findings))
	for _, f := range findings {
		got = append(got, f.RuleID+" "+f.Subject.String())
	}
	subjects := []string{"ServiceAccount/a/y", "ServiceAccount/b/x", "User/zoe", "Group/ops"}
	want := make([]string, 0, 3*len(subjects))
	for _, s := range subjects {
		want = append(want, "AG001 "+s)
	}
	for _, s := range subjects {
		want = append(want, "AG005 "+s, "AG006 "+s)
	}
	assertLines(t, got, want)
}

func TestAudit_PointsAtTheFilesOfRoleAndBinding(t *testing.T) {
	snap := snapshot(offline, grantIn("agents", agent, rule("", "secrets", "get")), clusterBinding("root", "cluster-admin", agent))
	role := kube.Source{File: "rbac.yaml", Line: 3}
	binding := kube.Source{File: "rbac.yaml", Line: 9}
	snap.Sources[kube.ObjectRef{Kind: "Role", Namespace: "agents", Name: "role-0"}] = role
	snap.Sources[kube.ObjectRef{Kind: "RoleBinding", Namespace: "agents", Name: "binding-0"}] = binding
	findings := mustAudit(t, snap, Options{}).Findings
	e := findingOf(findings, "AG005", agent).Evidence[0]
	if e.Source == nil || *e.Source != role || e.BindingSource == nil || *e.BindingSource != binding {
		t.Errorf("sources = %v, %v", e.Source, e.BindingSource)
	}
	if e := findingOf(findings, "AG003", agent).Evidence[0]; e.Source != nil || e.BindingSource != nil {
		t.Errorf("a built-in role and an unlocated binding have no source: %v, %v", e.Source, e.BindingSource)
	}
}

func TestAudit_PassesOnTheWarningsOfItsInputsOnceAndSorted(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil))
	snap.Warnings = []string{"z", "a", "z"}
	report, err := Audit(snap, &eks.Inventory{Warnings: []string{"m"}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	assertLines(t, report.Warnings, []string{"a", "m", "z"})
}

func TestAudit_AnEmptySnapshotGivesEmptyListsNotNull(t *testing.T) {
	got, err := json.Marshal(mustAudit(t, &kube.Snapshot{}, Options{}))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"findings":[],"subjects":[],"skipped":0,"warnings":[]}`; string(got) != want {
		t.Errorf("report = %s, want %s", got, want)
	}
}

// loadFixture decodes the manifests of a fixture. It knows just enough of YAML files to keep this package's tests
// independent of the loader: documents are separated by "---" lines.
func loadFixture(t *testing.T, path string) *kube.Snapshot {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	snap := &kube.Snapshot{Offline: true, Sources: map[kube.ObjectRef]kube.Source{}}
	line := 1
	for doc := range strings.SplitSeq(string(raw), "---\n") {
		ref := addDocument(t, snap, []byte(doc))
		snap.Sources[ref] = kube.Source{File: path, Line: line}
		line += strings.Count(doc, "\n") + 1
	}
	return snap
}

func addDocument(t *testing.T, snap *kube.Snapshot, doc []byte) kube.ObjectRef {
	t.Helper()
	decode := func(into any) {
		if err := yaml.UnmarshalStrict(doc, into); err != nil {
			t.Fatalf("%v in:\n%s", err, doc)
		}
	}
	var meta struct {
		Kind     string                 `json:"kind"`
		Metadata corev1.ObjectReference `json:"metadata"`
	}
	if err := yaml.Unmarshal(doc, &meta); err != nil {
		t.Fatal(err)
	}
	ref := kube.ObjectRef{Kind: meta.Kind, Namespace: meta.Metadata.Namespace, Name: meta.Metadata.Name}
	switch meta.Kind {
	case "ServiceAccount":
		var o corev1.ServiceAccount
		decode(&o)
		snap.ServiceAccounts = append(snap.ServiceAccounts, o)
	case "Role":
		var o rbacv1.Role
		decode(&o)
		snap.Roles = append(snap.Roles, o)
	case "ClusterRole":
		var o rbacv1.ClusterRole
		decode(&o)
		snap.ClusterRoles = append(snap.ClusterRoles, o)
	case "RoleBinding":
		var o rbacv1.RoleBinding
		decode(&o)
		snap.RoleBindings = append(snap.RoleBindings, o)
	case "ClusterRoleBinding":
		var o rbacv1.ClusterRoleBinding
		decode(&o)
		snap.ClusterRoleBindings = append(snap.ClusterRoleBindings, o)
	case "Pod":
		var o corev1.Pod
		decode(&o)
		snap.Workloads = append(snap.Workloads, kube.Workload{
			Ref: ref, ServiceAccount: o.Spec.ServiceAccountName, Automount: o.Spec.AutomountServiceAccountToken, Labels: o.Labels,
		})
	default:
		t.Fatalf("unexpected kind %q", meta.Kind)
	}
	return ref
}

func reportJSON(t *testing.T, snap *kube.Snapshot) string {
	t.Helper()
	out, err := json.MarshalIndent(mustAudit(t, snap, Options{AllSubjects: true}), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(out) + "\n"
}

func TestAudit_Golden(t *testing.T) {
	const golden = "testdata/agents.golden.json"
	got := reportJSON(t, loadFixture(t, "testdata/agents.yaml"))
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden (run with -update to create): %v", err)
	}
	if got != string(want) {
		t.Errorf("report differs from %s; run `go test ./pkg/audit -run Golden -update` and read the diff\ngot:\n%s", golden, got)
	}
}

func TestAudit_OutputDoesNotDependOnInputOrder(t *testing.T) {
	want := reportJSON(t, loadFixture(t, "testdata/agents.yaml"))
	random := rand.New(rand.NewPCG(1, 2))
	shuffle := func(n int, swap func(i, j int)) { random.Shuffle(n, swap) }
	for range 20 {
		s := loadFixture(t, "testdata/agents.yaml")
		shuffle(len(s.ServiceAccounts), func(i, j int) {
			s.ServiceAccounts[i], s.ServiceAccounts[j] = s.ServiceAccounts[j], s.ServiceAccounts[i]
		})
		shuffle(len(s.Roles), func(i, j int) { s.Roles[i], s.Roles[j] = s.Roles[j], s.Roles[i] })
		shuffle(len(s.ClusterRoles), func(i, j int) { s.ClusterRoles[i], s.ClusterRoles[j] = s.ClusterRoles[j], s.ClusterRoles[i] })
		shuffle(len(s.RoleBindings), func(i, j int) { s.RoleBindings[i], s.RoleBindings[j] = s.RoleBindings[j], s.RoleBindings[i] })
		shuffle(len(s.ClusterRoleBindings), func(i, j int) {
			s.ClusterRoleBindings[i], s.ClusterRoleBindings[j] = s.ClusterRoleBindings[j], s.ClusterRoleBindings[i]
		})
		shuffle(len(s.Workloads), func(i, j int) { s.Workloads[i], s.Workloads[j] = s.Workloads[j], s.Workloads[i] })
		for _, b := range s.ClusterRoleBindings {
			shuffle(len(b.Subjects), func(i, j int) { b.Subjects[i], b.Subjects[j] = b.Subjects[j], b.Subjects[i] })
		}
		for _, r := range s.ClusterRoles {
			shuffle(len(r.Rules), func(i, j int) { r.Rules[i], r.Rules[j] = r.Rules[j], r.Rules[i] })
		}
		if got := reportJSON(t, s); got != want {
			t.Fatalf("shuffled input changed the report:\n%s", got)
		}
	}
}
