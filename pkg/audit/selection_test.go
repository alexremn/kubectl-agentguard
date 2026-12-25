package audit

import (
	"errors"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

func audited(r *Report) []string {
	out := make([]string, 0, len(r.Subjects))
	for _, s := range r.Subjects {
		out = append(out, s.Subject.String())
	}
	return out
}

func labelled(l map[string]string) func(*corev1.ServiceAccount) {
	return func(sa *corev1.ServiceAccount) { sa.Labels = l }
}

func TestAudit_NamedSubjectsReplaceTheSelection(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(account("other", "web"), nil), clusterGrant(group("system:authenticated"), getPods))

	report := mustAudit(t, snap, Options{Namespace: "agents", Subjects: []Subject{account("other", "web"), account("other", "web")}})

	assertLines(t, audited(report), []string{"ServiceAccount/other/web"})
	if report.Skipped != 2 {
		t.Errorf("Skipped = %d, want 2", report.Skipped)
	}
}

func TestAudit_FailsForANamedSubjectThatDoesNotExist(t *testing.T) {
	_, err := Audit(snapshot(serviceAccount(agent, nil)), nil, Options{Subjects: []Subject{agent, account("agents", "typo")}})
	if !errors.Is(err, ErrSubjectNotFound) {
		t.Fatalf("error = %v, want ErrSubjectNotFound", err)
	}
	if want := "subject not found: ServiceAccount/agents/typo"; err.Error() != want {
		t.Errorf("error = %q, want %q", err, want)
	}
}

func TestAudit_SubjectsAreTheServiceAccountsAndEverySubjectOfABinding(t *testing.T) {
	snap := snapshot(serviceAccount(account("web", "default"), nil), clusterGrant(account("web", "no-object"), getPods),
		clusterGrant(user("alice"), getPods), clusterGrant(group("ops"), getPods), serviceAccount(account("api", "z"), nil))
	report := mustAudit(t, snap, Options{AllSubjects: true})
	assertLines(t, audited(report), []string{
		"ServiceAccount/api/z", "ServiceAccount/web/default", "ServiceAccount/web/no-object", "User/alice", "Group/ops",
	})
	if report.Skipped != 0 {
		t.Errorf("Skipped = %d, want 0", report.Skipped)
	}
}

func TestAudit_NamespaceLimitsServiceAccountsAndTheirGroupsOnly(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(account("other", "ai-agent"), nil),
		clusterGrant(group("system:serviceaccounts:agents"), getPods), clusterGrant(group("system:serviceaccounts:other"), getPods),
		clusterGrant(group("system:serviceaccounts"), getPods), clusterGrant(user("ci-bot"), getPods))
	for _, opts := range []Options{{Namespace: "agents"}, {Namespace: "agents", AllSubjects: true}} {
		report := mustAudit(t, snap, opts)
		assertLines(t, audited(report), []string{
			"ServiceAccount/agents/ai-agent", "User/ci-bot", "Group/system:serviceaccounts", "Group/system:serviceaccounts:agents",
		})
		if report.Skipped != 2 {
			t.Errorf("Skipped = %d, want 2", report.Skipped)
		}
	}
}

func TestAudit_NamespaceKeepsTheForeignServiceAccountsThatActInIt(t *testing.T) {
	inA, unrelated, clusterWide, plain := account("b", "ci-bot"), account("b", "other-bot"), account("b", "cluster-bot"), account("b", "web")
	secrets := rule("", "secrets", "get")
	snap := snapshot(serviceAccount(inA, nil), serviceAccount(unrelated, nil),
		grantIn("a", inA, secrets), grantIn("a", plain, secrets), grantIn("b", unrelated, secrets), clusterGrant(clusterWide, secrets))

	byHeuristics := mustAudit(t, snap, Options{Namespace: "a"})
	assertLines(t, audited(byHeuristics), []string{"ServiceAccount/b/ci-bot"})
	assertLines(t, briefs(findingOf(byHeuristics.Findings, "AG005", inA)), []string{"a: get on secrets.core"})
	if byHeuristics.Skipped != 3 {
		t.Errorf("Skipped = %d, want 3", byHeuristics.Skipped)
	}
	assertLines(t, audited(mustAudit(t, snap, Options{Namespace: "a", AllSubjects: true})), []string{"ServiceAccount/b/ci-bot", "ServiceAccount/b/web"})
}

func TestAudit_NamespaceKeepsTheForeignServiceAccountGroupsThatActInIt(t *testing.T) {
	inA, unrelated, clusterWide := group("system:serviceaccounts:b"), group("system:serviceaccounts:c"), group("system:serviceaccounts:d")
	secrets := rule("", "secrets", "get")
	snap := snapshot(grantIn("a", inA, secrets), grantIn("c", unrelated, secrets), clusterGrant(clusterWide, secrets))

	report := mustAudit(t, snap, Options{Namespace: "a"})
	assertLines(t, audited(report), []string{inA.String()})
	assertLines(t, briefs(findingOf(report.Findings, "AG005", inA)), []string{"a: get on secrets.core"})
}

func TestAudit_ReportsAnInheritedFindingOnTheAccountWhenItsGroupIsFilteredOut(t *testing.T) {
	bot := account("b", "ci-bot") // audited with -n a because of its binding there; its group is not
	snap := snapshot(grantIn("a", bot, getPods), clusterGrant(group("system:serviceaccounts:b"), rule("", "secrets", "get")))

	report := mustAudit(t, snap, Options{Namespace: "a"})
	assertLines(t, audited(report), []string{bot.String()})
	assertLines(t, briefs(findingOf(report.Findings, "AG005", bot)), []string{"*: get on secrets.core via Group/system:serviceaccounts:b"})
}

func TestAudit_KeywordHeuristicsKnowTheNamesOfAgentsAndModels(t *testing.T) {
	want := map[bool][]string{
		true: {
			"k8sgpt", "litellm", "vllm", "llms", "llmserver", "autogpt", "mcpserver", "codex-worker", "cursor-bg", "openhands", "aider", "my-aider",
			"devin", "devin-runs", "ollama", "ai", "rag-api", "bots", "ci", "cd", "cicd", "argo", "flux", "n8n",
		},
		false: {
			"paid-service", "storage", "cdn-proxy", "braider", "raider", "devinfra", "fulfillment", "enrollment-api", "installments", "robotics",
			"cargo", "influx", "social", "fragment", "maintain",
		},
	}
	for selected, names := range want {
		for _, name := range names {
			sa := account("shop", name)
			got := slices.Contains(audited(mustAudit(t, snapshot(serviceAccount(sa, nil)), Options{})), sa.String())
			if got != selected {
				t.Errorf("%s: selected = %v, want %v", name, got, selected)
			}
		}
	}
}

func TestAudit_AlwaysSelectsTheBroadIdentities(t *testing.T) {
	broad := []Subject{
		user("system:anonymous"), group("system:authenticated"), group("system:masters"), group("system:serviceaccounts"),
		group("system:serviceaccounts:web"), group("system:unauthenticated"),
	}
	opts := make([]option, 0, len(broad)+2)
	opts = append(opts, clusterGrant(group("system:nodes"), getPods), clusterGrant(group("ops"), getPods))
	want := make([]string, 0, len(broad))
	for _, s := range broad {
		opts = append(opts, clusterGrant(s, getPods))
		want = append(want, s.String())
	}
	assertLines(t, audited(mustAudit(t, snapshot(opts...), Options{})), want)
	assertLines(t, audited(mustAudit(t, snapshot(opts...), Options{AgentSelector: labels.Everything()})), want)
}

func TestAudit_AllSubjectsSkipsOnlyTheBootstrapIdentitiesOfKubernetes(t *testing.T) {
	bootstrap := func(binding, role string, subjects ...Subject) option {
		return func(s *kube.Snapshot) {
			clusterBinding(binding, role, subjects...)(s)
			s.ClusterRoleBindings[len(s.ClusterRoleBindings)-1].Labels = map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"}
		}
	}
	scheduler, dns := user("system:kube-scheduler"), account("kube-system", "kube-dns")
	tests := []struct {
		name  string
		opts  []option
		check Subject
		skip  bool
	}{
		{"a control-plane user", []option{bootstrap("system:kube-scheduler", "r", scheduler)}, scheduler, true},
		{"a control-plane ServiceAccount", []option{bootstrap("system:kube-dns", "r", dns)}, dns, true},
		{"a binding named with a dash", []option{bootstrap("addon-kube-dns", "r", dns)}, dns, true},
		{"an extra binding that is not labelled", []option{bootstrap("system:kube-dns", "r", dns), clusterBinding("more", "r", dns)}, dns, false},
		{"a labelled binding to cluster-admin", []option{clusterRole("cluster-admin"), bootstrap("system:kube-dns", "cluster-admin", dns)}, dns, false},
		{"a ServiceAccount added to a foreign default binding", []option{bootstrap("system:kube-scheduler", "r", dns)}, dns, false},
		{"a ServiceAccount outside kube-system", []option{bootstrap("system:ai-agent", "r", agent)}, agent, false},
		{"a user without the system prefix", []option{bootstrap("alice", "r", user("alice"))}, user("alice"), false},
		{"a broad identity", []option{bootstrap("system:discovery", "r", group("system:authenticated"))}, group("system:authenticated"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := mustAudit(t, snapshot(append(tt.opts, clusterRole("r", getPods))...), Options{AllSubjects: true})
			if got := !slices.Contains(audited(report), tt.check.String()); got != tt.skip {
				t.Errorf("skipped = %v, want %v", got, tt.skip)
			}
		})
	}
}

// The bindings are those of a cluster of EKS 1.37. EKS puts no label on them.
func TestTheIdentitiesOfEKSAreLeftOutAsLongAsTheyHaveOnlyWhatEKSGaveThem(t *testing.T) {
	addons, nodes, watcher, vpc := user("eks:addon-manager"), user("eks:node-manager"), user("eks:nodewatcher"), user("eks:vpc-resource-controller")
	telemetry, operations := user("eks:telemetry-server"), group("eks:service-operations")
	named := func(kind, name string) rbacv1.RoleRef { return rbacv1.RoleRef{Kind: kind, Name: name} }
	ofNodes := clusterBinding("eks:node-manager", "eks:node-manager", nodes)
	tests := []struct {
		name  string
		opts  []option
		check Subject
		skip  bool
	}{
		{"a user", []option{ofNodes, bindingIn("kube-system", "eks:node-manager", named("Role", "eks:node-manager"), nodes)}, nodes, true},
		{"a user with a role of Kubernetes", []option{clusterBinding("eks:telemetry-server:system:auth-delegator", "system:auth-delegator", telemetry)}, telemetry, true},
		{"a group", []option{clusterBinding("eks:service-operations", "eks:service-operations", operations)}, operations, true},
		{"the administrator for add-ons", []option{clusterBinding("eks:addon-cluster-admin", "cluster-admin", addons), clusterBinding("eks:addon-manager", "eks:addon-manager", addons)}, addons, true},
		{"bindings of other names", []option{
			clusterBinding("vpc-resource-controller-rolebinding", "vpc-resource-controller-role", vpc),
			bindingIn("kube-system", "eks-vpc-resource-controller-rolebinding", named("Role", "eks-vpc-resource-controller-role"), vpc),
		}, vpc, true},

		{"one more binding", []option{ofNodes, clusterBinding("mine", "power", nodes)}, nodes, false},
		{"the name of its binding in another namespace", []option{ofNodes, bindingIn("shop", "eks:node-manager", named("Role", "eks:node-manager"), nodes)}, nodes, false},
		{"its name for a binding that EKS does not make", []option{
			clusterBinding("eks:nodewatcher", "eks:nodewatcher", watcher), bindingIn("kube-system", "eks:nodewatcher", named("ClusterRole", "power"), watcher),
		}, watcher, false},
		{"its binding to another role", []option{clusterBinding("eks:node-manager", "power", nodes)}, nodes, false},
		{"its binding to a role of the cluster in place of one of the namespace", []option{ofNodes, bindingIn("kube-system", "eks:node-manager", named("ClusterRole", "eks:node-manager"), nodes)}, nodes, false},
		{"its binding to cluster-admin", []option{clusterBinding("eks:node-manager", "cluster-admin", nodes)}, nodes, false},
		{"the binding of another one", []option{clusterBinding("eks:addon-cluster-admin", "cluster-admin", nodes)}, nodes, false},
		{"a group that EKS does not make", []option{clusterBinding("eks:developers", "power", group("eks:developers"))}, group("eks:developers"), false},
		{"a group with the name of a user of EKS", []option{clusterBinding("eks:node-manager", "eks:node-manager", group("eks:node-manager"))}, group("eks:node-manager"), false},
		{"a ServiceAccount", []option{clusterBinding("eks:tagging-controller", "power", account("kube-system", "tagging-controller"))}, account("kube-system", "tagging-controller"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			build := func(isOffline bool) *kube.Snapshot {
				snap := snapshot(tt.opts...)
				for _, role := range []string{"cluster-admin", "power", "eks:node-manager", "eks:nodewatcher", "system:auth-delegator", "eks:service-operations", "eks:addon-manager", "vpc-resource-controller-role"} {
					clusterRole(role, fullWildcard)(snap)
				}
				snap.Offline = isOffline
				return snap
			}
			isAudited := func(snap *kube.Snapshot) bool {
				return slices.Contains(audited(mustAudit(t, snap, Options{AllSubjects: true})), tt.check.String())
			}
			hasPath := func(snap *kube.Snapshot) bool {
				report := mustPaths(t, snap, nil, PathOptions{Goal: GoalClusterAdmin})
				return slices.ContainsFunc(report.Paths, func(p Path) bool { return p.From == tt.check })
			}
			if live := build(false); isAudited(live) == tt.skip || hasPath(live) == tt.skip {
				t.Errorf("live: audited = %v, has a path = %v, want left out = %v", isAudited(live), hasPath(live), tt.skip)
			}
			if files := build(true); !isAudited(files) || !hasPath(files) {
				t.Error("left out offline, where anybody can write the names")
			}
		})
	}
}

func TestPaths_AnIdentityOfEKSIsStillAStepAndCanBeNamed(t *testing.T) {
	addons, helper := user("eks:addon-manager"), account("shop", "helper")
	snap := snapshot(
		clusterRole("cluster-admin", fullWildcard), clusterBinding("eks:addon-cluster-admin", "cluster-admin", addons),
		clusterGrant(helper, rule("", "users", "impersonate", addons.Name)),
	)
	snap.Offline = false
	report := mustPaths(t, snap, nil, PathOptions{Goal: GoalClusterAdmin})
	if len(report.Paths) != 1 || report.Paths[0].From != helper || len(report.Paths[0].Steps) != 2 || report.Skipped != 1 {
		t.Errorf("paths = %+v, skipped = %d, want one over the identity of EKS and that left out", report.Paths, report.Skipped)
	}
	if who := mustPaths(t, snap, nil, PathOptions{Access: access(t, "get", "secrets", "", "")}); len(who.Paths) != 1 || who.Paths[0].From != helper || who.Skipped != 1 {
		t.Errorf("who can: paths = %+v, skipped = %d, want the same", who.Paths, who.Skipped)
	}
	if r := mustAudit(t, snap, Options{}); r.SkippedByName != 1 {
		t.Errorf("skipped by name = %d, want only %s", r.SkippedByName, helper)
	}
	if named := mustPaths(t, snap, nil, PathOptions{From: &addons, Goal: GoalClusterAdmin}); len(named.Paths) != 1 {
		t.Errorf("paths of the named identity = %+v, want one", named.Paths)
	}
}

func TestAudit_AllSubjectsTrustsTheBootstrapLabelOnlyInACluster(t *testing.T) {
	subjects := []Subject{account("kube-system", "helper"), user("system:helper"), group("system:nodes")}
	build := func(isOffline bool) *kube.Snapshot {
		snap := snapshot(clusterRole("evil", fullWildcard), clusterBinding("addon-helper", "evil", subjects...))
		snap.ClusterRoleBindings[0].Labels = map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"}
		snap.Offline = isOffline
		return snap
	}
	fromFiles := mustAudit(t, build(true), Options{AllSubjects: true})
	for _, s := range subjects {
		if findingOf(fromFiles.Findings, "AG003", s) == nil {
			t.Errorf("offline: %s hides behind a label that its own manifest sets", s)
		}
	}
	live := mustAudit(t, build(false), Options{AllSubjects: true})
	if len(live.Subjects) != 0 || live.Skipped != len(subjects) {
		t.Errorf("live: subjects = %v, skipped = %d, want all skipped", audited(live), live.Skipped)
	}
}

func TestAudit_AgentSelectorMatchesServiceAccountAndWorkloadLabels(t *testing.T) {
	ai := map[string]string{"team": "ai"}
	snap := snapshot(
		serviceAccount(account("a", "labelled"), labelled(ai)),
		serviceAccount(account("a", "runs-labelled"), nil), workload("Deployment", "x", account("a", "runs-labelled"), nil, ai),
		serviceAccount(account("a", "ai-agent"), nil),
		clusterGrant(user("ai-agent"), getPods),
	)
	selector, err := labels.Parse("team=ai")
	if err != nil {
		t.Fatal(err)
	}
	report := mustAudit(t, snap, Options{AgentSelector: selector})
	assertLines(t, audited(report), []string{"ServiceAccount/a/labelled", "ServiceAccount/a/runs-labelled"})
	if report.Skipped != 2 {
		t.Errorf("Skipped = %d, want 2", report.Skipped)
	}
}

func TestAudit_KeywordHeuristicsFindAgentsByNamesAndLabels(t *testing.T) {
	plain := account("shop", "web")
	tests := []struct {
		name string
		opts []option
		of   Subject
		want bool
	}{
		{"nothing matches", []option{serviceAccount(plain, labelled(map[string]string{"app": "web"}))}, plain, false},
		{"name token", []option{serviceAccount(account("shop", "my-ai-sa"), nil)}, account("shop", "my-ai-sa"), true},
		{"name in upper case", []option{clusterGrant(user("CI"), getPods)}, user("CI"), true},
		{"token inside a word", []option{serviceAccount(account("shop", "mailer"), nil)}, account("shop", "mailer"), false},
		{"token ci inside a word", []option{serviceAccount(account("shop", "pricing"), nil)}, account("shop", "pricing"), false},
		{"substring keyword inside a word", []option{serviceAccount(account("shop", "reagents"), nil)}, account("shop", "reagents"), true},
		{"namespace", []option{serviceAccount(account("llm", "web"), nil)}, account("llm", "web"), true},
		{"label value", []option{serviceAccount(plain, labelled(map[string]string{"app": "langchain"}))}, plain, true},
		{"last segment of a label key", []option{serviceAccount(plain, labelled(map[string]string{"example.com/mcp": "true"}))}, plain, true},
		{"label key without a prefix", []option{serviceAccount(plain, labelled(map[string]string{"copilot": "true"}))}, plain, true},
		{"prefix of a label key", []option{serviceAccount(plain, labelled(map[string]string{"github.com/tier": "web"}))}, plain, false},
		{"workload name", []option{serviceAccount(plain, nil), workload("CronJob", "n8n", plain, nil, nil)}, plain, true},
		{"workload label value", []option{serviceAccount(plain, nil), workload("Pod", "x", plain, nil, map[string]string{"app": "claude-code"})}, plain, true},
		{"workload label key", []option{serviceAccount(plain, nil), workload("Pod", "x", plain, nil, map[string]string{"agent": "no"})}, plain, false},
		{"workload of another ServiceAccount", []option{serviceAccount(plain, nil), workload("Pod", "agent", account("shop", "api"), nil, nil)}, plain, false},
		{"workload in another namespace", []option{serviceAccount(plain, nil), workload("Pod", "agent", account("other", "web"), nil, nil)}, plain, false},
		{"group", []option{clusterGrant(group("oidc:automation-team"), getPods)}, group("oidc:automation-team"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := slices.Contains(audited(mustAudit(t, snapshot(tt.opts...), Options{})), tt.of.String())
			if got != tt.want {
				t.Errorf("selected = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAudit_WarnsWhenTheSelectionFoundNoAgent(t *testing.T) {
	plain := snapshot(serviceAccount(account("shop", "web"), nil), serviceAccount(account("shop", "db"), nil), clusterGrant(group("system:authenticated"), getPods))
	heuristics := "no subject matched the AI/automation heuristics (2 skipped): use --all-subjects, --agent-label or --subject"
	nothing, _ := labels.Parse("team=ai")
	tests := []struct {
		name string
		snap *kube.Snapshot
		opts Options
		want []string
	}{
		{"only broad identities selected", plain, Options{}, []string{heuristics}},
		{"label matched nothing", plain, Options{AgentSelector: nothing}, []string{"no subject matched --agent-label (2 skipped): use --all-subjects or --subject"}},
		{"all subjects", plain, Options{AllSubjects: true}, []string{}},
		{"an agent was found", snapshot(serviceAccount(agent, nil), serviceAccount(account("shop", "web"), nil)), Options{}, []string{}},
		{"there is nobody else", snapshot(clusterGrant(group("system:authenticated"), getPods)), Options{}, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { assertLines(t, mustAudit(t, tt.snap, tt.opts).Warnings, tt.want) })
	}
}
