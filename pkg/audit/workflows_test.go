package audit

import (
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

var (
	theRunner = account("runners", "controller")
	argoRuns  = kube.WorkflowRunner{System: kube.ArgoWorkflows}
	tektonRun = kube.WorkflowRunner{System: kube.Tekton}

	workflows = rule("argoproj.io", "workflows", "create")
	taskRuns  = rule("tekton.dev", "taskruns", "create")
)

// runs is a workload with these controllers that start the pods of workflows.
func runs(runners ...kube.WorkflowRunner) option {
	return func(snap *kube.Snapshot) {
		workload("Deployment", theRunner.Name, theRunner, nil, nil)(snap)
		snap.Workloads[len(snap.Workloads)-1].Workflows = runners
	}
}

// isArgoCDServer makes the agent the account of the server of Argo CD.
func isArgoCDServer(snap *kube.Snapshot) {
	workload("Deployment", "argocd-server", agent, nil, nil)(snap)
	snap.Workloads[len(snap.Workloads)-1].IsArgoCDServer = true
}

// Whoever writes a Workflow or a TaskRun chooses its containers and the ServiceAccount of its pods, from the same namespace.
func TestPaths_AWorkflowRunsAsTheAccountsOfItsNamespace(t *testing.T) {
	const (
		viaDeployer = "run-workflow ServiceAccount/shop/deployer > full-control cluster-admin"
		viaStranger = "run-workflow ServiceAccount/web/deployer > full-control cluster-admin"
	)
	deployer, stranger := account("shop", "deployer"), account("web", "deployer")
	in := func(namespace, group, resources, verbs string) option {
		return grantIn(namespace, agent, rule(group, resources, verbs))
	}
	only := func(system, namespace string) []kube.WorkflowRunner {
		return []kube.WorkflowRunner{{System: system, Namespace: namespace}}
	}
	both := []kube.WorkflowRunner{argoRuns, tektonRun}
	named := rule("tekton.dev", "taskruns", "create,patch") // Tekton refuses a change, so patch alone gives nothing
	named.ResourceNames = []string{"nightly"}
	for _, tt := range []struct {
		name    string
		grant   option
		runners []kube.WorkflowRunner
		admin   Subject
		want    string
	}{
		{"a new Workflow", in("shop", "argoproj.io", "workflows", "create"), both, deployer, viaDeployer},
		{"a new TaskRun by server-side apply", grantIn("shop", agent, named), both, deployer, viaDeployer},
		{"a Workflow to change", in("shop", "argoproj.io", "workflows", "patch"), both, deployer, viaDeployer},
		{"a Workflow to replace", in("shop", "argoproj.io", "workflows", "update"), both, deployer, viaDeployer},
		{"a new CronWorkflow", in("shop", "argoproj.io", "cronworkflows", "create"), both, deployer, viaDeployer},
		{"a CronWorkflow to change", in("shop", "argoproj.io", "cronworkflows", "patch"), both, deployer, viaDeployer},
		{"a CronWorkflow to replace", in("shop", "argoproj.io", "cronworkflows", "update"), both, deployer, viaDeployer},
		{"a new TaskRun", in("shop", "tekton.dev", "taskruns", "create"), both, deployer, viaDeployer},
		{"a new PipelineRun", in("shop", "tekton.dev", "pipelineruns", "create"), both, deployer, viaDeployer},
		{"a run of Tekton to change", in("shop", "tekton.dev", "taskruns,pipelineruns", "patch,update"), both, deployer, ""}, // Tekton refuses it
		{"every type of Tekton", in("shop", "tekton.dev", "*", "*"), both, deployer, viaDeployer},
		{"an account of another namespace", in("shop", "argoproj.io", "workflows", "create"), both, stranger, ""},
		{"every namespace", clusterGrant(agent, workflows), both, stranger, viaStranger},
		{"reading and deleting", in("shop", "argoproj.io", "workflows,cronworkflows", "get,list,watch,delete"), both, deployer, ""},
		{"a template alone", in("shop", "argoproj.io", "workflowtemplates", "create"), both, deployer, ""},
		{"an Application", in("shop", "argoproj.io", "applications", "create"), both, deployer, ""},
		{"a Task alone", in("shop", "tekton.dev", "tasks,pipelines", "create"), both, deployer, ""},
		{"a workflow of somebody else", in("shop", "other.io", "workflows", "create"), both, deployer, ""},
		{"a Workflow where only Tekton runs", in("shop", "argoproj.io", "workflows", "create"), both[1:], deployer, ""},
		{"a TaskRun where only Argo runs", in("shop", "tekton.dev", "taskruns", "create"), both[:1], deployer, ""},
		{"no controller", in("shop", "argoproj.io", "workflows", "create"), nil, deployer, ""},
		{"a controller for this namespace", in("shop", "argoproj.io", "workflows", "create"), only(kube.ArgoWorkflows, "shop"), deployer, viaDeployer},
		{"a controller for another namespace", in("shop", "argoproj.io", "workflows", "create"), only(kube.ArgoWorkflows, "web"), deployer, ""},
		{"a controller for another namespace, with an account there", in("shop", "argoproj.io", "workflows", "create"), only(kube.ArgoWorkflows, "web"), stranger, ""},
		{"controllers for one namespace and for every one", in("shop", "argoproj.io", "workflows", "create"), append(only(kube.ArgoWorkflows, "web"), argoRuns), deployer, viaDeployer},
		{"controllers for several namespaces", in("shop", "argoproj.io", "workflows", "create"), append(only(kube.ArgoWorkflows, "web"), only(kube.ArgoWorkflows, "shop")...), deployer, viaDeployer},
		{"every namespace, a controller for one", clusterGrant(agent, workflows), only(kube.ArgoWorkflows, "web"), stranger, viaStranger},
		{"every namespace, a controller for another", clusterGrant(agent, workflows), only(kube.ArgoWorkflows, "shop"), stranger, ""},
	} {
		snap := snapshot(serviceAccount(agent, nil), serviceAccount(deployer, nil), serviceAccount(stranger, nil), serviceAccount(theRunner, nil),
			runs(tt.runners...), clusterGrant(tt.admin, everything), tt.grant)
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
		if got := route(report, agent, GoalClusterAdmin); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// The pods are new ones with a token, so they give what a pod that the agent makes itself gives.
func TestPaths_AWorkflowGivesWhatAPodGives(t *testing.T) {
	deployer, admin := account("shop", "deployer"), account("web", "admin")
	impersonator := []option{serviceAccount(deployer, nil), serviceAccount(admin, nil), clusterGrant(admin, everything), grantIn("web", deployer, rule("", "serviceaccounts", "impersonate"))}
	for _, tt := range []struct {
		name string
		opts []option
		goal string
		want string
	}{
		{"credentials of the account", append(impersonator, grantIn("shop", agent, taskRuns)), GoalClusterAdmin,
			"run-workflow ServiceAccount/shop/deployer > impersonate ServiceAccount/web/admin > full-control cluster-admin"},
		{"the Secrets of kube-system", []option{grantIn("kube-system", agent, workflows)}, GoalSecrets, "run-workflow " + GoalSecrets},
		{"the Secrets of kube-system, from every namespace", []option{clusterGrant(agent, workflows)}, GoalSecrets, "run-workflow " + GoalSecrets},
		{"not the Secrets of kube-system from another namespace", []option{grantIn("shop", agent, workflows)}, GoalSecrets, ""},
	} {
		snap := snapshot(append(slices.Clone(tt.opts), serviceAccount(agent, nil), serviceAccount(theRunner, nil), runs(argoRuns, tektonRun))...)
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: tt.goal})
		if got := route(report, agent, tt.goal); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestPaths_SaysHowAWorkflowRuns(t *testing.T) {
	const change = "if there is one to change"
	deployer := account("shop", "deployer")
	for _, tt := range []struct {
		name      string
		rules     []option
		want, not []string
	}{
		{"a Workflow", []option{grantIn("shop", agent, workflows)}, []string{"a Workflow ", "workflowRestrictions"}, []string{change, "disable-inline-spec"}},
		{"a CronWorkflow", []option{grantIn("shop", agent, rule("argoproj.io", "cronworkflows", "create"))}, []string{"a CronWorkflow ", "workflowRestrictions"}, []string{change}},
		{"one to change", []option{grantIn("shop", agent, rule("argoproj.io", "cronworkflows", "patch"))}, []string{"a CronWorkflow ", change}, nil},
		{"a Workflow to change", []option{grantIn("shop", agent, rule("argoproj.io", "workflows", "patch"))}, []string{"a Workflow ", change}, nil},
		{"what needs no luck comes first", []option{grantIn("shop", agent, rule("argoproj.io", "cronworkflows", "patch"), taskRuns)}, []string{"a TaskRun "}, []string{change}},
		{"a TaskRun", []option{grantIn("shop", agent, taskRuns)}, []string{"a TaskRun ", "disable-inline-spec"}, []string{change, "workflowRestrictions"}},
		{"a PipelineRun", []option{grantIn("shop", agent, rule("tekton.dev", "pipelineruns", "create"))}, []string{"a PipelineRun ", "disable-inline-spec"}, []string{change}},
	} {
		snap := snapshot(append(slices.Clone(tt.rules), serviceAccount(agent, nil), serviceAccount(deployer, nil), serviceAccount(theRunner, nil), runs(argoRuns, tektonRun))...)
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: "shop/deployer"})
		if len(report.Paths) != 1 {
			t.Errorf("%s: %d paths", tt.name, len(report.Paths))
			continue
		}
		note := report.Paths[0].Steps[0].Note
		for _, want := range tt.want {
			if !strings.Contains(note, want) {
				t.Errorf("%s: note = %q, want %q in it", tt.name, note, want)
			}
		}
		for _, not := range tt.not {
			if strings.Contains(note, not) {
				t.Errorf("%s: note = %q, want no %q", tt.name, note, not)
			}
		}
	}
}

// Argo CD and Argo Rollouts have the API group of Argo Workflows too, so only a rule that names its types is a sign of it. The
// installer of Argo CD lets its server create Workflows, for a button in its UI, also where there is no Argo Workflows.
func TestPaths_WarnsWhenNothingRunsAWorkflow(t *testing.T) {
	const (
		end   = " where the input has no running controller for them: which pods they start is not known"
		who   = "ServiceAccount/agents/ai-agent"
		argo  = " can write Argo Workflows" + end
		cron  = " can write Argo CronWorkflows" + end
		task  = " can write Tekton TaskRuns" + end
		tkAll = " can write Tekton PipelineRuns or Tekton TaskRuns" + end
	)
	other := account("ci", "deploy")
	stopped := func(snap *kube.Snapshot) { snap.Workloads[len(snap.Workloads)-1].Finished = true }
	for _, tt := range []struct {
		name string
		opts []option
		want string // "" for no warning
	}{
		{"a Workflow", []option{grantIn("shop", agent, workflows)}, who + argo},
		{"a CronWorkflow to change", []option{grantIn("shop", agent, rule("argoproj.io", "cronworkflows", "patch"))}, who + cron},
		{"a TaskRun", []option{clusterGrant(agent, taskRuns)}, who + task},
		{"every type of Tekton", []option{grantIn("shop", agent, rule("tekton.dev", "*", "*"))}, who + tkAll},
		{"every type of argoproj.io", []option{grantIn("shop", agent, rule("argoproj.io", "*", "*"))}, ""},
		{"nobody names either", []option{clusterGrant(agent, rule("*", "*", "create"))}, ""},
		{"two writers", []option{grantIn("b", agent, workflows), grantIn("a", other, taskRuns), serviceAccount(other, nil)}, who + " and 1 more can write Argo Workflows or Tekton TaskRuns" + end},
		{"a group, and not each of its members", []option{grantIn("shop", group("system:serviceaccounts:agents"), workflows)}, "Group/system:serviceaccounts:agents" + argo},
		{"a controller that does not run", []option{grantIn("shop", agent, workflows), runs(argoRuns), stopped}, who + argo},
		{"only the other controller", []option{grantIn("shop", agent, workflows), runs(tektonRun)}, who + argo},
		{"a controller", []option{grantIn("shop", agent, workflows), runs(argoRuns)}, ""},
		{"a controller for another namespace", []option{grantIn("shop", agent, workflows), runs(kube.WorkflowRunner{System: kube.ArgoWorkflows, Namespace: "web"})}, who + argo},
		{"a controller for this namespace", []option{grantIn("shop", agent, workflows), runs(kube.WorkflowRunner{System: kube.ArgoWorkflows, Namespace: "shop"})}, ""},
		{"every namespace, a controller for one", []option{clusterGrant(agent, workflows), runs(kube.WorkflowRunner{System: kube.ArgoWorkflows, Namespace: "web"})}, ""},
		{"reading", []option{grantIn("shop", agent, rule("tekton.dev", "taskruns", "get"))}, ""},
		{"the server of Argo CD", []option{clusterGrant(agent, workflows), isArgoCDServer}, ""},
		{"an agent that runs", []option{grantIn("shop", agent, workflows), workload("Deployment", "ai-agent", agent, nil, nil)}, who + argo},
		{"the server of Argo CD, stopped", []option{clusterGrant(agent, workflows), isArgoCDServer, stopped}, who + argo},
		{"the server of Argo CD, with more than it needs", []option{clusterGrant(agent, workflows, rule("argoproj.io", "cronworkflows", "create"), taskRuns), isArgoCDServer}, who + " can write Argo CronWorkflows or Tekton TaskRuns" + end},
		{"somebody else next to the server of Argo CD", []option{clusterGrant(agent, workflows), isArgoCDServer, clusterGrant(other, workflows), serviceAccount(other, nil)}, "ServiceAccount/ci/deploy" + argo},
	} {
		report := mustPaths(t, snapshot(append(tt.opts, serviceAccount(agent, nil))...), nil, PathOptions{Goal: GoalClusterAdmin})
		var got []string
		for _, warning := range report.Warnings {
			if strings.Contains(warning, "which pods they start") {
				got = append(got, warning)
			}
		}
		if tt.want == "" && len(got) != 0 || tt.want != "" && !slices.Equal(got, []string{tt.want}) {
			t.Errorf("%s: warnings = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// Only the warning is left out for the server of Argo CD.
func TestPaths_TheServerOfArgoCDStillRunsAWorkflow(t *testing.T) {
	deployer := account("shop", "deployer")
	report := mustPaths(t, snapshot(clusterGrant(agent, workflows), isArgoCDServer, runs(argoRuns), serviceAccount(agent, nil), serviceAccount(deployer, nil), clusterGrant(deployer, rule("*", "*", "*"))), nil, PathOptions{Goal: GoalClusterAdmin})
	if got, want := route(report, agent, GoalClusterAdmin), "run-workflow ServiceAccount/shop/deployer > full-control cluster-admin"; got != want {
		t.Errorf("route = %q, want %q", got, want)
	}
}

// Its pod can mount a claim or a Secret of the namespace, as one that the agent makes itself.
func TestPaths_AWorkflowMountsWhatItsNamespaceHas(t *testing.T) {
	inShop, inWeb := kube.WorkflowRunner{System: kube.ArgoWorkflows, Namespace: "shop"}, kube.WorkflowRunner{System: kube.ArgoWorkflows, Namespace: "web"}
	for _, tt := range []struct {
		name   string
		grant  option
		runner kube.WorkflowRunner
		want   string // the kinds of the steps, "" for no path
	}{
		{"in the namespace of the claim", grantIn("shop", agent, workflows), argoRuns, workflowStep},
		{"in another namespace", grantIn("web", agent, workflows), argoRuns, ""},
		{"in every namespace", clusterGrant(agent, workflows), argoRuns, workflowStep},
		{"in every namespace, for a controller of this one", clusterGrant(agent, workflows), inShop, workflowStep},
		{"in every namespace, for a controller of another", clusterGrant(agent, workflows), inWeb, ""},
	} {
		way, note := lossOf(t, ordersDB(deleted), serviceAccount(theRunner, nil), runs(tt.runner), tt.grant)
		if way != tt.want || way != "" && !strings.Contains(note, "a Workflow ") {
			t.Errorf("%s: way = %q, want %q; note = %q", tt.name, way, tt.want, note)
		}
		snap := snapshot(serviceAccount(agent, nil), serviceAccount(theRunner, nil), runs(tt.runner), tt.grant)
		access, _, err := ParseAccess("get", "secrets", "", "shop")
		if err != nil {
			t.Fatal(err)
		}
		isListed := slices.ContainsFunc(mustPaths(t, snap, nil, PathOptions{Access: access}).Paths, func(p Path) bool { return p.From == agent && p.Steps[0].Kind == workflowStep })
		if isListed != (tt.want != "") {
			t.Errorf("%s: who can get secrets: listed = %v", tt.name, isListed)
		}
	}
}

// Commands in pods and tokens lead to the same accounts, but only if a pod runs as them, or without what needs a pod. A new pod
// needs neither, so that way is the one to show.
func TestPaths_ANewWorkflowComesBeforeWaysThatNeedMore(t *testing.T) {
	deployer := account("shop", "deployer")
	for _, tt := range []struct {
		name string
		rule rbacv1.PolicyRule
		more rbacv1.PolicyRule
		want string
	}{
		{"commands in pods", workflows, rule("", "pods/exec", "create"), workflowStep},
		{"tokens", workflows, rule("", "serviceaccounts/token", "create"), workflowStep},
		{"a pod of its own, which needs no controller", workflows, createPods, "run-as"},
		{"a Workflow to change, which needs one", rule("argoproj.io", "workflows", "patch"), rule("", "serviceaccounts/token", "create"), "mint-token"},
	} {
		snap := snapshot(serviceAccount(agent, nil), serviceAccount(deployer, nil), serviceAccount(theRunner, nil), runs(argoRuns), grantIn("shop", agent, tt.rule, tt.more))
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: "shop/deployer"})
		if got, want := route(report, agent, deployer.String()), tt.want+" ServiceAccount/shop/deployer"; got != want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, want)
		}
	}
}

// For the loss of a claim, a pod that the agent makes itself is the shorter story.
func TestPaths_AWorkflowThatMountsAClaimComesAfterAPod(t *testing.T) {
	way, _ := lossOf(t, ordersDB(deleted), serviceAccount(theRunner, nil), runs(argoRuns), grantIn("shop", agent, workflows, createPods))
	if way != mountVolumeStep {
		t.Errorf("way = %q, want %q", way, mountVolumeStep)
	}
}

func TestComparePaths_AWorkflow(t *testing.T) {
	deployer := account("shop", "deployer")
	base := []option{serviceAccount(agent, nil), serviceAccount(deployer, nil), clusterGrant(deployer, everything), serviceAccount(theRunner, nil)}
	before := snapshot(append(slices.Clone(base), grantIn("shop", agent, workflows))...)
	after := snapshot(append(slices.Clone(base), grantIn("shop", agent, workflows), runs(argoRuns))...)
	c, err := ComparePaths(before, after, after, nil, PathOptions{Goal: GoalClusterAdmin})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Added) != 1 || c.Added[0].From != agent || c.Added[0].Steps[0].Kind != workflowStep {
		t.Errorf("added = %+v, want the way through the new controller", c.Added)
	}
}

func TestPaths_AChangedWorkflowMountsAClaimToo(t *testing.T) {
	const change = "if there is one to change"
	for verbs, isIfThereIsOne := range map[string]bool{"patch": true, "create,patch": false} {
		way, note := lossOf(t, ordersDB(deleted), serviceAccount(theRunner, nil), runs(argoRuns), grantIn("shop", agent, rule("argoproj.io", "workflows", verbs)))
		if way != workflowStep || strings.Contains(note, change) != isIfThereIsOne {
			t.Errorf("%s: way = %q, note = %q", verbs, way, note)
		}
	}
}

// In the namespace of Velero such a pod gets to the storage of the backups, and the note says that first.
func TestPaths_AWorkflowNextToVeleroDestroysItsBackups(t *testing.T) {
	_, note := lossOf(t, ordersDB(deleted), copied(kube.Copy{Namespace: "velero", Name: "nightly", Taken: "2026-12-20", Location: "default"}),
		serviceAccount(theRunner, nil), runs(argoRuns), grantIn("shop", agent, rule("", "persistentvolumeclaims", "delete")), grantIn("velero", agent, workflows))
	if !strings.Contains(note, "can mount the Secret for its storage; Argo Workflows starts the pods that a Workflow describes") {
		t.Errorf("note = %q, want how it gets to the storage", note)
	}
}
