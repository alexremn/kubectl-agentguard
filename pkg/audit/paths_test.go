package audit

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

func mustPaths(t *testing.T, snap *kube.Snapshot, iam *eks.Inventory, opts PathOptions) *PathReport {
	t.Helper()
	report, err := Paths(snap, iam, opts)
	if err != nil {
		t.Fatalf("Paths() error = %v", err)
	}
	return report
}

// route writes a path as "run-as ServiceAccount/ci/a > full-control cluster-admin", or "" when there is none.
func route(r *PathReport, from Subject, goal string) string {
	for i := range r.Paths {
		p := &r.Paths[i]
		if p.From != from || p.Goal != goal {
			continue
		}
		steps := make([]string, 0, len(p.Steps))
		for j := range p.Steps {
			steps = append(steps, p.Steps[j].Kind+" "+p.Steps[j].To)
		}
		return strings.Join(steps, " > ")
	}
	return ""
}

func rbacRule(resource, verbs string, names ...string) rbacv1.PolicyRule {
	return rule(rbacv1.GroupName, resource, verbs, names...)
}

func TestPaths_FindsTheShortestWayToAGoal(t *testing.T) {
	ci, ops := account("ci", "deployer"), account("ops", "admin")
	toOps := []option{clusterGrant(ops, everything)}
	const viaOps = " ServiceAccount/ops/admin > full-control cluster-admin"
	for _, tt := range []struct {
		name   string
		grants []option
		goal   string
		want   string
	}{
		{"full control is the goal itself", []option{clusterGrant(agent, everything)}, GoalClusterAdmin, "full-control cluster-admin"},
		{"one step before", append(toOps, grantIn("ops", agent, createPods)), GoalClusterAdmin, "run-as" + viaOps},
		{"two steps before", append(toOps, grantIn("ci", agent, createPods), grantIn("ops", ci, rule("", "pods/exec", "create"))), GoalClusterAdmin,
			"run-as ServiceAccount/ci/deployer > exec-into" + viaOps},
		{"the shorter one wins", append(toOps, grantIn("ci", agent, createPods), grantIn("ops", ci, createPods), grantIn("ops", agent, createPods)), GoalClusterAdmin, "run-as" + viaOps},
		{"nobody powerful in the namespace", append(toOps, grantIn("ci", agent, createPods)), GoalClusterAdmin, ""},
		{"a circle", []option{grantIn("ci", agent, createPods), grantIn("agents", ci, createPods)}, GoalClusterAdmin, ""},
		{"full control of a namespace", append(toOps, grantIn("ops", agent, everything)), GoalClusterAdmin, "full-control" + viaOps},
		{"a token for any account", append(toOps, grantIn("ops", agent, rule("", "serviceaccounts/token", "create"))), GoalClusterAdmin, "mint-token" + viaOps},
		{"a token for a named account", append(toOps, clusterGrant(agent, rule("", "serviceaccounts/token", "create", "admin"))), GoalClusterAdmin, "mint-token" + viaOps},
		{"a token for another account", append(toOps, clusterGrant(agent, rule("", "serviceaccounts/token", "create", "other"))), GoalClusterAdmin, ""},
		{"impersonating an account", append(toOps, grantIn("ops", agent, rule("", "serviceaccounts", "impersonate"))), GoalClusterAdmin, "impersonate" + viaOps},
		{"impersonating it as a user, which the API server refuses", append(toOps, clusterGrant(agent, rule("", "users", "impersonate", "system:serviceaccount:ops:admin"))), GoalClusterAdmin, ""},
		{"impersonating any user", append(toOps, clusterGrant(agent, rule("", "users", "impersonate"))), GoalClusterAdmin, ""},
		{"impersonating a powerful user", []option{clusterGrant(user("root"), everything), clusterGrant(agent, rule("", "users", "impersonate"))}, GoalClusterAdmin, "impersonate User/root > full-control cluster-admin"},
		{"impersonating system:masters", []option{clusterGrant(agent, rule("", "users,groups", "impersonate"))}, GoalClusterAdmin, "impersonate cluster-admin"},
		{"impersonating a group takes a user too", []option{clusterGrant(agent, rule("", "groups", "impersonate"))}, GoalClusterAdmin, ""},
		{"binding cluster-admin", []option{clusterGrant(agent, rbacRule("clusterroles", "bind"), rbacRule("clusterrolebindings", "create"))}, GoalClusterAdmin, "rbac-escalate cluster-admin"},
		{"bind without writing bindings", []option{clusterGrant(agent, rbacRule("clusterroles", "bind"))}, GoalClusterAdmin, ""},
		{"writing bindings without bind", []option{clusterGrant(agent, rbacRule("clusterrolebindings", "create"))}, GoalClusterAdmin, ""},
		{"binding cluster-admin in a namespace", append(toOps, grantIn("ops", agent, rbacRule("clusterroles", "bind"), rbacRule("rolebindings", "create"))), GoalClusterAdmin, "rbac-escalate" + viaOps},
		{"escalating a ClusterRole", []option{clusterGrant(agent, rbacRule("clusterroles", "escalate,update"))}, GoalClusterAdmin, "rbac-escalate cluster-admin"},
		{"escalating a Role", append(toOps, grantIn("ops", agent, rbacRule("roles", "escalate,patch"))), GoalClusterAdmin, "rbac-escalate" + viaOps},
		{"escalate with only create", []option{clusterGrant(agent, rbacRule("clusterroles", "escalate,create"))}, GoalClusterAdmin, ""},
		{"mutating webhooks", []option{clusterGrant(agent, rule(admissionGroup, "mutatingwebhookconfigurations", "create"))}, GoalClusterAdmin, "admission-control cluster-admin"},
		{"every Secret", []option{clusterGrant(agent, rule("", "secrets", "list"))}, GoalSecrets, "read-secrets secrets"},
		{"the Secrets of kube-system", []option{grantIn("kube-system", agent, rule("", "secrets", "get"))}, GoalSecrets, "read-secrets secrets"},
		{"a pod of kube-system mounts them", []option{grantIn("kube-system", agent, createPods)}, GoalSecrets, "run-as secrets"},
		{"a pod of another namespace does not", []option{grantIn("ops", agent, createPods)}, GoalSecrets, ""},
		{"the Secrets of another namespace", []option{grantIn("ops", agent, rule("", "secrets", "get"))}, GoalSecrets, ""},
		{"a cluster-admin reads every Secret", []option{clusterGrant(agent, everything)}, GoalSecrets, "full-control secrets"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			snap := snapshot(append(slices.Clone(tt.grants), serviceAccount(agent, nil))...)
			if got := route(mustPaths(t, snap, nil, PathOptions{From: &agent}), agent, tt.goal); got != tt.want {
				t.Errorf("from the subject: %q, want %q", got, tt.want)
			}
			if got := route(mustPaths(t, snap, nil, PathOptions{Goal: tt.goal}), agent, tt.goal); got != tt.want {
				t.Errorf("to the goal: %q, want %q", got, tt.want)
			}
		})
	}
}

func TestPaths_GoOnThroughIAMRoles(t *testing.T) {
	const roleARN = "arn:aws:iam::123456789012:role/admin"
	iam := &eks.Inventory{Roles: []*eks.Role{{Name: "admin", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("p")}}}}
	aws := account("agents", "aws")
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(aws, irsa(roleARN)), grantIn("agents", agent, createPods))

	r := mustPaths(t, snap, iam, PathOptions{From: &agent, Goal: GoalAWSAdmin})

	if got, want := route(r, agent, GoalAWSAdmin), "run-as ServiceAccount/agents/aws > iam-role aws-admin"; got != want {
		t.Errorf("path = %q, want %q", got, want)
	}
	if e := r.Paths[0].Steps[1].Evidence; e.IAM == nil || e.IAM.Role != "admin" {
		t.Errorf("evidence = %+v, want the policy of role admin", e)
	}
	if _, err := Paths(snap, nil, PathOptions{Goal: GoalAWSAdmin}); err == nil {
		t.Error("without the IAM files the question cannot be answered, want an error")
	}
	if w := strings.Join(mustPaths(t, snap, nil, PathOptions{From: &agent}).Warnings, "\n"); !strings.Contains(w, "--iam-dir") {
		t.Errorf("warnings = %q, want one about the IAM roles", w)
	}
	if w := mustPaths(t, snap, nil, PathOptions{Goal: GoalClusterAdmin}).Warnings; len(w) > 0 {
		t.Errorf("warnings = %q, want none for a goal without IAM", w)
	}
}

func TestPaths_ToASubject(t *testing.T) {
	target := account("ops", "db")
	snap := snapshot(serviceAccount(target, nil), serviceAccount(agent, nil), grantIn("ops", agent, createPods), grantIn("agents", user("alice"), createPods))
	r := mustPaths(t, snap, nil, PathOptions{Goal: "ops/db"})
	if got, want := route(r, user("alice"), target.String()), "run-as ServiceAccount/agents/ai-agent > run-as ServiceAccount/ops/db"; got != want {
		t.Errorf("path = %q, want %q", got, want)
	}
	if len(r.Paths) != 2 || r.Paths[0].From != agent || r.Subjects != 2 {
		t.Errorf("paths = %+v, want the shortest first and none from the target", r.Paths)
	}
}

func TestPaths_UnknownNamesAreErrors(t *testing.T) {
	snap, nobody := snapshot(serviceAccount(agent, nil)), account("agents", "nobody")
	for _, opts := range []PathOptions{{From: &nobody}, {Goal: "agents/nobody"}} {
		if _, err := Paths(snap, nil, opts); !errors.Is(err, ErrSubjectNotFound) {
			t.Errorf("%+v: error = %v, want ErrSubjectNotFound", opts, err)
		}
	}
	if _, err := Paths(snap, nil, PathOptions{Goal: "root"}); err == nil {
		t.Error("an unknown goal must be an error")
	}
}

func TestPaths_SayWhenNoPodIsKnownToRunAsTheAccount(t *testing.T) {
	ops := account("ops", "admin")
	opts := make([]option, 0, 4)
	opts = append(opts, serviceAccount(agent, nil), clusterGrant(ops, everything), grantIn("ops", agent, rule("", "pods/exec", "create")))
	note := func(opts ...option) string {
		return mustPaths(t, snapshot(opts...), nil, PathOptions{From: &agent, Goal: GoalClusterAdmin}).Paths[0].Steps[0].Note
	}
	if note(opts...) == "" || note(append(opts, workload("Deployment", "d", ops, nil, nil))...) != "" {
		t.Error("want a note only without a workload of the account")
	}
	off := false
	if note(append(opts, workload("Deployment", "d", ops, &off, nil))...) == "" {
		t.Error("want a note when no workload has the token")
	}
}

type randomGrant struct {
	from  Subject
	rule  int
	scope string
}

var randomRules = []rbacv1.PolicyRule{
	createPods, rule("", "pods/exec", "create"), rule("", "serviceaccounts", "impersonate"), rule("", "secrets", "get"),
	rule("", "serviceaccounts/token", "create", "s1"), rbacRule("clusterroles,clusterrolebindings", "bind,create"), everything, rule("", "configmaps", "get"),
}

// randomPods say which subjects have a pod, which of these pods are privileged, and where Pod Security forbids more of them.
type randomPods struct {
	runs, isPrivileged map[Subject]bool
	forbids            map[string]bool
}

func (p *randomPods) getToNodes(g randomGrant) bool {
	switch g.rule {
	case 0:
		return !p.forbids[g.scope]
	case 1:
		for s := range p.isPrivileged {
			if s.Namespace == g.scope {
				return true
			}
		}
		return false
	default:
		return g.rule == 6
	}
}

// fewestSteps searches forwards, by the meaning of each rule alone: the judge of the graph.
func fewestSteps(grants []randomGrant, pods *randomPods, subjects []Subject, awsAdmin, from Subject) map[string]int {
	type state struct {
		subject  Subject
		actsOnly bool
	}
	steps, goals := map[state]int{{from, false}: 0}, map[string]int{}
	for queue := []state{{from, false}}; len(queue) > 0; queue = queue[1:] {
		at, next := queue[0], steps[queue[0]]+1
		goal := func(names ...string) {
			for _, name := range names {
				if _, known := goals[name]; !known {
					goals[name] = next
				}
			}
		}
		visit := func(to state) {
			if _, known := steps[to]; !known {
				steps[to] = next
				queue = append(queue, to)
			}
		}
		role := state{Subject{Kind: KindIAMRole, Name: "admin"}, false}
		switch at {
		case state{awsAdmin, false}:
			goal(GoalAWSAdmin)
			visit(role)
		case role: // it can let itself into the cluster
			goal(GoalSecrets, GoalClusterAdmin)
			for _, s := range subjects {
				visit(state{s, false})
			}
		}
		if next == 1 && pods.isPrivileged[from] {
			for s := range pods.runs {
				visit(state{s, false})
			}
		}
		for _, g := range grants {
			isCluster := g.scope == clusterScope
			if g.from != at.subject || g.rule == 2 && at.actsOnly { // a request impersonates once
				continue
			}
			isReached := func(s Subject) bool { return isCluster || s.Namespace == g.scope }
			switch g.rule {
			case 0, 3:
				if isCluster {
					goal(GoalSecrets)
				}
			case 4:
				isReached = func(s Subject) bool { return s.Name == "s1" && (isCluster || s.Namespace == g.scope) }
			case 5, 6:
				if isCluster {
					goal(GoalSecrets, GoalClusterAdmin)
				}
			}
			for _, s := range subjects {
				if isReached(s) && g.rule != 3 && g.rule != 7 && (g.rule != 5 || isCluster) || !isCluster && pods.runs[s] && pods.getToNodes(g) {
					visit(state{s, g.rule == 2})
				}
			}
		}
	}
	return goals
}

func TestPaths_AreTheShortestOnRandomClusters(t *testing.T) {
	iam := &eks.Inventory{Roles: []*eks.Role{{Name: "admin", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("p")}}}}
	found := map[string]int{}
	for seed := range uint64(600) {
		random := rand.New(rand.NewPCG(seed, 1))
		subjects := make([]Subject, 0, 6)
		opts, grants := make([]option, 0, 12), make([]randomGrant, 0, 6)
		for i := range 6 {
			subjects = append(subjects, account(fmt.Sprintf("n%d", i%3), fmt.Sprintf("s%d", i)))
			if i == 5 {
				opts = append(opts, serviceAccount(subjects[i], irsa("arn:aws:iam::123456789012:role/admin")))
			} else {
				opts = append(opts, serviceAccount(subjects[i], nil))
			}
		}
		pods := &randomPods{map[Subject]bool{}, map[Subject]bool{}, map[string]bool{}}
		for i, s := range subjects {
			switch random.IntN(6) {
			case 0:
				pods.runs[s] = true
				opts = append(opts, workload("Deployment", "d", s, nil, nil))
			case 1:
				pods.runs[s], pods.isPrivileged[s] = true, true
				opts = append(opts, hostPod("ds", s))
			}
			if i < 3 {
				pods.forbids[s.Namespace] = random.IntN(2) == 0
				opts = append(opts, podSecurity(pods.forbids[s.Namespace], s.Namespace))
			}
		}
		for range 6 {
			g := randomGrant{subjects[random.IntN(6)], random.IntN(len(randomRules)), fmt.Sprintf("n%d", random.IntN(3))}
			if random.IntN(4) == 0 {
				g.scope = clusterScope
				opts = append(opts, clusterGrant(g.from, randomRules[g.rule]))
			} else {
				opts = append(opts, grantIn(g.scope, g.from, randomRules[g.rule]))
			}
			grants = append(grants, g)
		}
		got := map[Subject]map[string]int{}
		r := mustPaths(t, snapshot(opts...), iam, PathOptions{})
		for i := range r.Paths {
			p := &r.Paths[i]
			if got[p.From] == nil {
				got[p.From] = map[string]int{}
			}
			got[p.From][p.Goal] = len(p.Steps)
			found[p.Goal]++
			for j := range p.Steps {
				found[p.Steps[j].Kind]++
			}
		}
		for _, s := range subjects {
			if want := fewestSteps(grants, pods, subjects, subjects[5], s); !maps.Equal(got[s], want) {
				t.Fatalf("seed %d, %s: %v, want %v; grants %+v", seed, s, got[s], want, grants)
			}
		}
	}
	if min(found[GoalClusterAdmin], found[GoalSecrets], found[GoalAWSAdmin]) < 100 || min(found["run-privileged"], found["privileged-pod"]) < 30 {
		t.Errorf("paths by goal and steps by kind = %v: too few to prove anything", found)
	}
}

func TestPaths_ImpersonationGivesNoAWSCredentials(t *testing.T) {
	iam := &eks.Inventory{Roles: []*eks.Role{{Name: "admin", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("p")}}}}
	aws := account("ops", "aws")
	for _, tt := range []struct {
		rule rbacv1.PolicyRule
		want string
	}{
		{rule("", "serviceaccounts", "impersonate"), ""},
		{rule("", "users,groups", "impersonate"), "impersonate ServiceAccount/ops/aws > iam-role aws-admin"}, // system:masters can run the pod
		{rule("", "serviceaccounts/token", "create"), "mint-token ServiceAccount/ops/aws > iam-role aws-admin"},
	} {
		snap := snapshot(serviceAccount(agent, nil), serviceAccount(aws, irsa("arn:aws:iam::123456789012:role/admin")), clusterGrant(agent, tt.rule))
		if got := route(mustPaths(t, snap, iam, PathOptions{From: &agent}), agent, GoalAWSAdmin); got != tt.want {
			t.Errorf("%v: path = %q, want %q", tt.rule.Resources, got, tt.want)
		}
	}
}

// Every namespace has the ServiceAccount "default", and manifests do not declare it.
func TestPaths_ReachWhatAllServiceAccountsOfANamespaceMayDo(t *testing.T) {
	for _, name := range []string{"system:serviceaccounts:ops", "system:serviceaccounts", "system:authenticated"} {
		snap := snapshot(serviceAccount(agent, nil), grantIn("ops", user("dev"), createPods), clusterGrant(group(name), everything))
		want := "run-as Group/" + name + " > full-control cluster-admin"
		if name == "system:authenticated" {
			want = "full-control cluster-admin" // the user is a member too
		}
		if got := route(mustPaths(t, snap, nil, PathOptions{Goal: GoalClusterAdmin}), user("dev"), GoalClusterAdmin); got != want {
			t.Errorf("%s: path = %q, want %q", name, got, want)
		}
	}
	snap := snapshot(grantIn("shop", user("dev"), createPods), clusterGrant(group("system:serviceaccounts:ops"), everything))
	if got := route(mustPaths(t, snap, nil, PathOptions{Goal: GoalClusterAdmin}), user("dev"), GoalClusterAdmin); got != "" {
		t.Errorf("a pod of another namespace: path = %q", got)
	}
}

func TestPaths_ARequestImpersonatesOnce(t *testing.T) {
	bob, carol := user("bob"), user("carol")
	users, both := rule("", "users", "impersonate", "bob", "carol"), rule("", "users,groups", "impersonate")
	for _, tt := range []struct {
		first, second rbacv1.PolicyRule
		want          string
	}{
		{rule("", "users", "impersonate", "bob"), users, ""},
		{rule("", "users", "impersonate", "bob"), both, ""},
		{rule("", "serviceaccounts/token", "create"), users, "mint-token ServiceAccount/agents/ops > impersonate User/carol > full-control cluster-admin"},
	} {
		ops := account("agents", "ops")
		snap := snapshot(serviceAccount(agent, nil), serviceAccount(ops, nil), clusterGrant(agent, tt.first), clusterGrant(bob, tt.second),
			clusterGrant(ops, tt.second), clusterGrant(carol, everything))
		if got := route(mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin}), agent, GoalClusterAdmin); got != tt.want {
			t.Errorf("%v then %v: path = %q, want %q", tt.first.Resources, tt.second.Resources, got, tt.want)
		}
	}
	snap := snapshot(clusterGrant(user("a"), rule("", "users", "impersonate", "bob")), clusterGrant(bob, users))
	if r := mustPaths(t, snap, nil, PathOptions{Access: access(t, "impersonate", "users/carol", "", "")}); len(r.Paths) != 1 || r.Paths[0].From != bob {
		t.Errorf("who can impersonate carol: %+v, want bob alone", r.Paths)
	}
}

func TestPaths_NotesSayWhatTheStepIntoAnIAMRoleDependsOn(t *testing.T) {
	aws, off := account("agents", "aws"), false
	chained := &eks.Inventory{Roles: []*eks.Role{
		{Name: "start", Trust: onlyAgent(), Policies: []*eks.Document{{Name: "assume", Statements: []eks.Statement{{Effect: "Allow", Actions: []string{"sts:AssumeRole"}, Resources: []string{"arn:aws:iam::123456789012:role/admin"}}}}}},
		{Name: "admin", Trust: trusting("arn:aws:iam::123456789012:role/start"), Policies: []*eks.Document{adminPolicy("p")}},
	}}
	opts := make([]option, 0, 4)
	opts = append(opts, serviceAccount(agent, nil), serviceAccount(aws, irsa("arn:aws:iam::123456789012:role/start")), workload("Deployment", "d", aws, &off, nil))
	minted := mustPaths(t, snapshot(append(opts, grantIn("agents", agent, rule("", "serviceaccounts/token", "create")))...), chained, PathOptions{From: &agent, Goal: GoalAWSAdmin})
	if note := minted.Paths[0].Steps[1].Note; !strings.Contains(note, "bound to a pod") {
		t.Errorf("a minted token for the first role of a chain: note = %q", note)
	}
	inside := mustPaths(t, snapshot(append(opts, grantIn("agents", agent, rule("", "pods/exec", "create")))...), chained, PathOptions{From: &agent, Goal: GoalAWSAdmin})
	if note := inside.Paths[0].Steps[0].Note; note != "" {
		t.Errorf("the pod has the token for AWS whatever it says about the other one: note = %q", note)
	}
}

func TestPaths_FullControlOfANamespaceImpersonatesItsServiceAccounts(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), grantIn("agents", agent, everything), clusterGrant(agent, rule("", "groups", "impersonate")))
	if got := route(mustPaths(t, snap, nil, PathOptions{From: &agent}), agent, GoalClusterAdmin); got != "impersonate cluster-admin" {
		t.Errorf("path = %q", got)
	}
}

func TestPaths_ReachTheDefaultServiceAccountByItsName(t *testing.T) {
	for _, name := range []string{"system:serviceaccounts:prod", "system:serviceaccounts"} {
		for _, verb := range []rbacv1.PolicyRule{rule("", "serviceaccounts/token", "create", "default"), rule("", "serviceaccounts", "impersonate", "default")} {
			for _, grant := range []option{grantIn("prod", user("dev"), verb), clusterGrant(user("dev"), verb)} {
				r := mustPaths(t, snapshot(grant, clusterGrant(group(name), everything)), nil, PathOptions{Goal: GoalClusterAdmin})
				if got := route(r, user("dev"), GoalClusterAdmin); !strings.HasSuffix(got, " Group/"+name+" > full-control cluster-admin") {
					t.Errorf("%s, %v: path = %q", name, verb.Resources, got)
				}
			}
		}
	}
	snap := snapshot(grantIn("prod", user("dev"), rule("", "serviceaccounts/token", "create", "other")), clusterGrant(group("system:serviceaccounts"), everything))
	if got := route(mustPaths(t, snap, nil, PathOptions{Goal: GoalClusterAdmin}), user("dev"), GoalClusterAdmin); got != "" {
		t.Errorf("an account that may not exist: path = %q", got)
	}
}

func TestPaths_RefuseToWriteAnEndlessReport(t *testing.T) {
	const subjects = 600
	opts := make([]option, 0, subjects+1)
	for i := range subjects {
		opts = append(opts, grantIn(fmt.Sprintf("n%d", i+1), account(fmt.Sprintf("n%d", i), "sa"), createPods))
	}
	snap := snapshot(append(opts, clusterGrant(account(fmt.Sprintf("n%d", subjects), "sa"), everything))...)
	if _, err := Paths(snap, nil, PathOptions{Goal: GoalClusterAdmin}); err == nil || !strings.Contains(err.Error(), "name a subject") {
		t.Errorf("error = %v, want one that says how to go on", err)
	}
	first := account("n0", "sa")
	if r := mustPaths(t, snap, nil, PathOptions{From: &first, Goal: GoalClusterAdmin}); len(r.Paths) != 1 || len(r.Paths[0].Steps) != subjects+1 {
		t.Errorf("want the one path of %d steps", subjects+1)
	}
	names := make([]string, 5000)
	for i := range names {
		names[i] = fmt.Sprintf("secret-%d", i)
	}
	members := make([]option, 0, 101)
	members = append(members, clusterGrant(group("system:serviceaccounts"), rule("", "secrets", "get", names...)))
	for i := range 100 {
		members = append(members, serviceAccount(account("n", fmt.Sprintf("sa%d", i)), nil))
	}
	if _, err := Paths(snapshot(members...), nil, PathOptions{Access: access(t, "get", "secrets", "", "")}); err == nil {
		t.Error("want an error for many subjects with thousands of names each")
	}
}

// One subject may bind cluster-admin through many grants in many namespaces. Each pair of them used to be a step.
func TestPaths_ManyGrantsInManyNamespacesCostTheirSumAndNotTheirProduct(t *testing.T) {
	search := func(n int) float64 {
		opts := make([]option, 0, 2*n)
		for i := range n {
			opts = append(opts, clusterGrant(agent, rbacRule("clusterroles", "bind", "cluster-admin", fmt.Sprintf("r%d", i))),
				grantIn(fmt.Sprintf("n%d", i), agent, rbacRule("rolebindings", "create")))
		}
		snap := snapshot(opts...)
		return testing.AllocsPerRun(1, func() { mustPaths(t, snap, nil, PathOptions{Goal: GoalClusterAdmin}) })
	}
	if few, many := search(100), search(400); many > 8*few {
		t.Errorf("4 times the grants and namespaces took %.1f times the allocations", many/few)
	}
}

func TestPaths_ScaleWithAccountsThatAllReachEachOther(t *testing.T) {
	search := func(accounts int) (paths int, allocations float64) {
		subjects := make([]Subject, accounts)
		for i := range subjects {
			subjects[i] = account("agents", fmt.Sprintf("sa-%d", i))
		}
		opts := make([]option, 0, accounts+2)
		opts = append(opts, clusterGrant(account("ops", "admin"), everything), grantIn("ops", subjects[0], createPods))
		for _, s := range subjects {
			opts = append(opts, grantIn("agents", s, createPods))
		}
		snap := snapshot(opts...)
		allocations = testing.AllocsPerRun(1, func() { paths = len(mustPaths(t, snap, nil, PathOptions{Goal: GoalClusterAdmin}).Paths) })
		return paths, allocations
	}
	_, few := search(200)
	paths, many := search(800)
	if paths != 801 || many > 6*few {
		t.Errorf("%d paths, 4 times the accounts took %.1f times the allocations", paths, many/few)
	}
}
