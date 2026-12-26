package audit

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// podSecurity says for namespaces whether their labels forbid privileged pods.
func podSecurity(forbids bool, namespaces ...string) option {
	return func(s *kube.Snapshot) {
		if s.ForbidsHostAccess == nil {
			s.ForbidsHostAccess = map[string]bool{}
		}
		for _, n := range namespaces {
			s.ForbidsHostAccess[n] = forbids
		}
	}
}

// hostPod is a workload whose pods have access to their node.
func hostPod(name string, runsAs Subject) option {
	return func(s *kube.Snapshot) {
		workload("DaemonSet", name, runsAs, nil, nil)(s)
		s.Workloads[len(s.Workloads)-1].HostAccess = "container c is privileged"
	}
}

// finished says that the pods of the workload before it have ended.
func finished(s *kube.Snapshot) { s.Workloads[len(s.Workloads)-1].Finished = true }

func notesOf(r *PathReport, from Subject, goal string) string {
	for i := range r.Paths {
		if r.Paths[i].From == from && r.Paths[i].Goal == goal {
			var notes []string
			for j := range r.Paths[i].Steps {
				notes = append(notes, r.Paths[i].Steps[j].Note)
			}
			return strings.Join(notes, "|")
		}
	}
	return ""
}

func TestPaths_LeadOverTheNodeOfAPrivilegedPod(t *testing.T) {
	ops, infra, agent2 := account("ops", "admin"), account("infra", "net"), account("agents", "net")
	no := false
	admin, adminPod := clusterGrant(ops, everything), workload("Deployment", "ops", ops, nil, nil)
	open, closed := podSecurity(false, "agents", "infra", "ops"), podSecurity(true, "agents")
	creates, execs := grantIn("agents", agent, createPods), grantIn("infra", agent, rule("", "pods/exec", "create"))
	const viaOps = " ServiceAccount/ops/admin > full-control cluster-admin"
	ephemeral, all := rule("", "pods/ephemeralcontainers", "patch"), podSecurity(false, "agents", "infra", "ops")
	const relabels, inPod = "after changing the Pod Security label of agents", "in Deployment/agents/web, if a pod of the next one is on the same node"
	web := workload("Deployment", "web", account("agents", "web"), nil, nil)
	const shared = "over DaemonSet/infra/net, whose container c is privileged, if a pod of the next one is on the same node|"
	for _, tt := range []struct {
		name        string
		objects     []option
		want, notes string
	}{
		{"a pod creator picks any node", []option{admin, adminPod, open, creates}, "run-privileged" + viaOps, "|"},
		{"so does who changes a Deployment", []option{admin, adminPod, open, grantIn("agents", agent, rule("apps", "deployments", "patch"))}, "run-privileged" + viaOps, "|"},
		{"no pod runs as the powerful account", []option{admin, open, creates}, "", ""},
		{"its pod has no token", []option{admin, workload("Deployment", "ops", ops, &no, nil), open, creates}, "", ""},
		{"Pod Security forbids it", []option{admin, adminPod, open, closed, creates}, "", ""},
		{"but the holder can change the label", []option{admin, adminPod, open, closed, creates, grantIn("agents", agent, rule("", "namespaces", "patch"))}, "run-privileged" + viaOps, relabels + "|"},
		{"by its name in the whole cluster", []option{admin, adminPod, open, closed, creates, clusterGrant(agent, rule("", "namespaces", "update", "agents"))}, "run-privileged" + viaOps, relabels + "|"},
		{"of another namespace only", []option{admin, adminPod, open, closed, creates, clusterGrant(agent, rule("", "namespaces", "update", "infra"))}, "", ""},
		{"a condition does not hide the way without one", []option{admin, adminPod, open, hostPod("net", agent2), creates, grantIn("agents", agent, rule("", "pods/exec", "create"))}, "run-privileged" + viaOps, "|"},
		{"nor that of full control elsewhere", []option{admin, adminPod, creates, grantIn("ci", agent, rbacRule("clusterroles", "bind"), rbacRule("rolebindings", "create"))}, "rbac-escalate" + viaOps, "with a privileged pod on its node|"},
		{"a privileged container in a running pod", []option{admin, adminPod, all, web, grantIn("agents", agent, ephemeral)}, "run-privileged" + viaOps, inPod + "|"},
		{"which Pod Security forbids", []option{admin, adminPod, all, closed, web, grantIn("agents", agent, ephemeral)}, "", ""},
		{"or may forbid", []option{admin, adminPod, web, grantIn("agents", agent, ephemeral)}, "run-privileged" + viaOps, inPod + "; unless Pod Security forbids privileged pods in agents, whose labels are not known|"},
		{"and no pod is there", []option{admin, adminPod, all, grantIn("agents", agent, ephemeral)}, "", ""},
		{"another identity without a condition", []option{admin, adminPod, clusterGrant(account("zzz", "admin"), everything), open, hostPod("net", infra), execs, grantIn("zzz", agent, rule("", "serviceaccounts/token", "create"))}, "mint-token ServiceAccount/zzz/admin > full-control cluster-admin", "|"},
		{"a namespace that is open before one to change", []option{admin, adminPod, closed, podSecurity(false, "ci"), creates, grantIn("agents", agent, rule("", "namespaces", "patch")), grantIn("ci", agent, createPods)}, "run-privileged" + viaOps, "|"},
		{"no change of a privileged pod that Pod Security forbids", []option{admin, adminPod, podSecurity(true, "infra"), hostPod("net", infra), grantIn("infra", agent, rule("", "pods,pods/ephemeralcontainers", "patch"))}, "", ""},
		{"or may forbid it", []option{admin, adminPod, hostPod("net", infra), grantIn("infra", agent, rule("", "pods", "patch"))}, "exec-into" + viaOps, strings.TrimSuffix(shared, "|") + "; unless Pod Security forbids privileged pods in infra, whose labels are not known|"},
		{"into the pod of a workload with a longer name", []option{admin, adminPod, open, hostPod("net", infra), workload("Deployment", "net-proxy", infra, nil, nil), grantIn("infra", agent, rule("", "pods/exec", "create", "net-proxy-7d9f8-x2x2x"))}, "", ""},
		{"also when the input lacks that one", []option{admin, adminPod, open, hostPod("net", infra), grantIn("infra", agent, rule("", "pods/exec", "create", "net-proxy-7d9f8-x2x2x"))}, "", ""},
		{"only into another pod", []option{admin, adminPod, open, hostPod("net", infra), grantIn("infra", agent, rule("", "pods/exec", "create", "harmless-0"))}, "", ""},
		{"into the privileged pod by its name", []option{admin, adminPod, open, hostPod("net", infra), grantIn("infra", agent, rule("", "pods/exec", "create", "net-x7k2p"))}, "exec-into" + viaOps, shared},
		{"full control of the namespace changes it too", []option{admin, adminPod, open, closed, grantIn("agents", agent, everything)}, "full-control" + viaOps, "with a privileged pod on its node|"},
		{"and so does giving oneself full control", []option{admin, adminPod, open, closed, grantIn("agents", agent, rbacRule("clusterroles", "bind"), rbacRule("rolebindings", "create"))}, "rbac-escalate" + viaOps, "with a privileged pod on its node|"},
		{"the labels are not known", []option{admin, adminPod, creates}, "run-privileged" + viaOps, "unless Pod Security forbids privileged pods in agents, whose labels are not known|"},
		{"the input lacks the namespace", []option{admin, adminPod, podSecurity(false, "ops"), creates}, "run-privileged" + viaOps, "unless Pod Security forbids privileged pods in agents, whose labels are not known|"},
		{"not known, but the holder can change them", []option{admin, adminPod, creates, grantIn("agents", agent, rule("", "namespaces", "patch"))}, "run-privileged" + viaOps, relabels + ", if that forbids privileged pods|"},
		{"a namespace that is known goes first", []option{admin, adminPod, podSecurity(false, "ci"), creates, grantIn("ci", agent, createPods)}, "run-privileged" + viaOps, "|"},
		{"into a privileged pod", []option{admin, adminPod, open, hostPod("net", infra), execs}, "exec-into" + viaOps, shared},
		{"which Pod Security does not remove", []option{admin, adminPod, podSecurity(true, "infra"), hostPod("net", infra), execs}, "exec-into" + viaOps, shared},
		{"into a pod without access to its node", []option{admin, adminPod, open, workload("DaemonSet", "net", infra, nil, nil), execs}, "", ""},
		{"its own pod is privileged", []option{admin, adminPod, open, hostPod("agent", agent)}, "privileged-pod" + viaOps, "if a pod of the next one is on the same node|"},
		{"a token of an account is not its privileged pod", []option{admin, adminPod, open, hostPod("net", infra), grantIn("infra", agent, rule("", "serviceaccounts/token", "create"))}, "", ""},
		{"acting as a pod creator is enough", []option{admin, adminPod, open, grantIn("agents", user("ci"), createPods), clusterGrant(agent, rule("", "users", "impersonate", "ci"))}, "impersonate User/ci > run-privileged" + viaOps, "||"},
		{"what all accounts of a namespace may do", []option{clusterGrant(group("system:serviceaccounts:ops"), everything), adminPod, open, creates}, "run-privileged ServiceAccount/ops/admin > full-control cluster-admin", "|"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			snap := snapshot(append(slices.Clone(tt.objects), serviceAccount(agent, nil))...)
			for what, opts := range map[string]PathOptions{"from the subject": {From: &agent}, "to the goal": {Goal: GoalClusterAdmin}} {
				r := mustPaths(t, snap, nil, opts)
				if got := route(r, agent, GoalClusterAdmin); got != tt.want {
					t.Errorf("%s: %q, want %q", what, got, tt.want)
				}
				if got := notesOf(r, agent, GoalClusterAdmin); got != tt.notes {
					t.Errorf("%s: notes %q, want %q", what, got, tt.notes)
				}
			}
		})
	}
}

func TestPaths_OverNodesScaleWithNamespacesAndSubjects(t *testing.T) {
	everybody, long := group("system:serviceaccounts"), strings.Repeat("x", 1000)
	for name, build := range map[string]func(n int) []option{
		"pods in every namespace": func(n int) []option {
			opts := []option{}
			for i := range n {
				ns := fmt.Sprintf("n%d", i)
				opts = append(opts, grantIn(ns, agent, createPods, rule("", "namespaces", "patch")), workload("Deployment", "d", account(ns, "a"), nil, nil))
			}
			return opts
		},
		"many who get into one pod with a long name": func(n int) []option {
			opts := []option{hostPod(long, account("infra", "net"))}
			for i := range n {
				opts = append(opts, grantIn("infra", account("infra", fmt.Sprintf("s%d", i)), rule("", "pods/exec", "create")))
			}
			return opts
		},
	} {
		t.Run(name, func(t *testing.T) {
			search := func(n int) uint64 {
				snap := snapshot(append(build(n), serviceAccount(agent, nil), clusterGrant(everybody, rule("", "configmaps", "get")))...)
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				mustPaths(t, snap, nil, PathOptions{Goal: GoalClusterAdmin})
				runtime.ReadMemStats(&after)
				return after.TotalAlloc - before.TotalAlloc
			}
			few, many := search(100), search(400)
			if many > 8*few || many > 20<<20 {
				t.Errorf("4 times the input took %d bytes instead of %d", many, few)
			}
		})
	}
}

// A pod that has ended has no token on its node any more, and no command runs in it.
func TestPaths_LeadOverNoPodThatHasFinished(t *testing.T) {
	installer, infra := account("ops", "installer"), account("infra", "net")
	admin, job := clusterGrant(installer, everything), workload("Job", "install", installer, nil, nil)
	running := workload("Deployment", "ops", installer, nil, nil)
	open := podSecurity(false, "agents", "infra", "ops")
	creates, execs := grantIn("agents", agent, createPods), grantIn("infra", agent, rule("", "pods/exec", "create"))
	const viaInstaller = " ServiceAccount/ops/installer > full-control cluster-admin"
	for _, tt := range []struct {
		name        string
		objects     []option
		want, notes string
	}{
		{"it runs", []option{admin, job, open, creates}, "run-privileged" + viaInstaller, "|"},
		{"it has finished", []option{admin, job, finished, open, creates}, "", ""},
		{"another pod of the account runs", []option{admin, job, finished, running, open, creates}, "run-privileged" + viaInstaller, "|"},
		{"over a privileged pod", []option{admin, running, open, hostPod("net", infra), execs}, "exec-into" + viaInstaller, "over DaemonSet/infra/net, whose container c is privileged, if a pod of the next one is on the same node|"},
		{"over one that has finished", []option{admin, running, open, hostPod("net", infra), finished, execs}, "", ""},
		{"over one by its name", []option{admin, running, open, hostPod("net", infra), finished, grantIn("infra", agent, rule("", "pods/exec", "create", "net-x7k2p"))}, "", ""},
		{"with a new container in one", []option{admin, running, open, workload("Pod", "web", infra, nil, nil), finished, grantIn("infra", agent, rule("", "pods/ephemeralcontainers", "patch"))}, "", ""},
		{"its own privileged pod", []option{admin, running, open, hostPod("agent", agent), finished}, "", ""},
		{"a command in its pod", []option{admin, job, finished, open, grantIn("ops", agent, rule("", "pods/exec", "create"))}, "exec-into" + viaInstaller, "if a pod runs as it: those of the cluster have finished|"},
		{"a new pod that runs as the account", []option{admin, job, finished, open, grantIn("ops", agent, createPods)}, "run-as" + viaInstaller, "|"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := mustPaths(t, snapshot(append(slices.Clone(tt.objects), serviceAccount(agent, nil))...), nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
			if got := route(r, agent, GoalClusterAdmin); got != tt.want {
				t.Errorf("path = %q, want %q", got, tt.want)
			}
			if got := notesOf(r, agent, GoalClusterAdmin); got != tt.notes {
				t.Errorf("notes %q, want %q", got, tt.notes)
			}
		})
	}
}

func TestPaths_AFinishedPodGivesNoAWSRole(t *testing.T) {
	const roleARN = "arn:aws:iam::123456789012:role/admin"
	iam := &eks.Inventory{Roles: []*eks.Role{{Name: "admin", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("p")}}}}
	aws := account("infra", "aws")
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(aws, irsa(roleARN)), grantIn("agents", agent, createPods), podSecurity(false, "agents"), workload("Job", "aws", aws, nil, nil))
	if got := route(mustPaths(t, snap, iam, PathOptions{From: &agent}), agent, GoalAWSAdmin); got == "" {
		t.Fatal("no path while it runs")
	}
	finished(snap)
	if got := route(mustPaths(t, snap, iam, PathOptions{From: &agent}), agent, GoalAWSAdmin); got != "" {
		t.Errorf("path = %q, want none", got)
	}
}

func TestPaths_NameThePrivilegedPodOfTheSubject(t *testing.T) {
	ops := account("ops", "admin")
	snap := snapshot(hostPod("agent", agent), workload("Deployment", "ops", ops, nil, nil))
	ref := kube.ObjectRef{Kind: "DaemonSet", Namespace: "agents", Name: "agent"}
	snap.Sources[ref] = kube.Source{File: "a.yaml", Line: 3}

	r := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: "ops/admin"})

	if got, want := route(r, agent, ops.String()), "privileged-pod ServiceAccount/ops/admin"; got != want {
		t.Fatalf("path = %q, want %q", got, want)
	}
	e := r.Paths[0].Steps[0].Evidence
	if e.Workload == nil || *e.Workload != ref || e.Source == nil || e.Source.Line != 3 || e.Summary != "DaemonSet/agents/agent has access to its node: container c is privileged" {
		t.Errorf("Evidence = %+v", e)
	}
}

func TestPaths_TheNodeGivesTheAWSRoleOfAPodWithoutAKubernetesToken(t *testing.T) {
	const roleARN = "arn:aws:iam::123456789012:role/admin"
	iam := &eks.Inventory{Roles: []*eks.Role{{Name: "admin", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("p")}}}}
	aws, no := account("infra", "aws"), false
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(aws, irsa(roleARN)), workload("Deployment", "aws", aws, &no, nil),
		grantIn("agents", agent, createPods), podSecurity(false, "agents"))

	r := mustPaths(t, snap, iam, PathOptions{From: &agent})

	if got, want := route(r, agent, GoalAWSAdmin), "run-privileged ServiceAccount/infra/aws > iam-role aws-admin"; got != want {
		t.Errorf("path = %q, want %q", got, want)
	}
}

// The way to it is there because of its IAM role, but this goal needs its other token.
func TestPaths_SayWhenThePodOnTheNodeHasNoKubernetesToken(t *testing.T) {
	const roleARN = "arn:aws:iam::123456789012:role/admin"
	iam := &eks.Inventory{Roles: []*eks.Role{{Name: "admin", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("p")}}}}
	aws, no := account("infra", "aws"), false
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(aws, irsa(roleARN)), workload("Deployment", "aws", aws, &no, nil),
		clusterGrant(aws, everything), grantIn("agents", agent, createPods), hostPod("net", agent))

	r := mustPaths(t, snap, iam, PathOptions{From: &agent, Goal: GoalClusterAdmin})

	const want = "unless Pod Security forbids privileged pods in agents, whose labels are not known; if a pod has its token: none in the input mounts it|"
	if got := notesOf(r, agent, GoalClusterAdmin); got != want {
		t.Errorf("notes %q, want %q", got, want)
	}
}

func TestPaths_WhoCanFollowsTheNode(t *testing.T) {
	ops := account("ops", "admin")
	access, _, err := ParseAccess("delete", "persistentvolumeclaims", "", "ops")
	if err != nil {
		t.Fatal(err)
	}
	snap := snapshot(grantIn("ops", ops, rule("", "persistentvolumeclaims", "delete")), workload("Deployment", "ops", ops, nil, nil),
		grantIn("agents", agent, createPods), podSecurity(false, "agents"))

	r := mustPaths(t, snap, nil, PathOptions{Access: access})

	if got, want := route(r, agent, access.String()), "run-privileged ServiceAccount/ops/admin > holds "+access.String(); got != want {
		t.Errorf("path = %q, want %q", got, want)
	}
}
