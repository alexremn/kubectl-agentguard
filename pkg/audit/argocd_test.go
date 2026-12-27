package audit

import (
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

var theArgoCD = account("argocd", "argocd-application-controller")

// argoCDAs is an application controller of Argo CD that runs as this account.
func argoCDAs(s Subject) option {
	return func(snap *kube.Snapshot) {
		workload("StatefulSet", "argocd-application-controller", s, nil, nil)(snap)
		snap.Workloads[len(snap.Workloads)-1].IsArgoCD = true
	}
}

// Argo CD deploys what an Application names with its own permissions, so whoever may write one acts as Argo CD does.
func TestPaths_AnApplicationIsDeployedWithThePermissionsOfArgoCD(t *testing.T) {
	const viaArgoCD = "argocd-app ServiceAccount/argocd/argocd-application-controller > full-control cluster-admin"
	in := func(namespace, resources, verbs string, names ...string) option {
		return grantIn(namespace, agent, rule("argoproj.io", resources, verbs, names...))
	}
	for _, tt := range []struct {
		name  string
		grant option
		want  string
	}{
		{"a new Application", in("argocd", "applications", "create"), viaArgoCD},
		{"an Application to change", in("argocd", "applications", "patch", "shop"), viaArgoCD},
		{"a new ApplicationSet", in("argocd", "applicationsets", "create"), viaArgoCD},
		{"an ApplicationSet to change", in("argocd", "applicationsets", "update"), viaArgoCD},
		{"every type of Argo CD", in("argocd", "*", "*"), viaArgoCD},
		{"Applications in every namespace", clusterGrant(agent, rule("argoproj.io", "applications", "create")), viaArgoCD},
		{"reading them", in("argocd", "applications,applicationsets", "get,list,watch"), ""},
		{"deleting them", in("argocd", "applications,applicationsets", "delete"), ""},
		{"a project alone", in("argocd", "appprojects", "create,patch,update"), ""},
		{"a workflow of Argo Workflows", in("argocd", "workflows", "create"), ""},
		{"an Application where there is no Argo CD", in("shop", "applications", "create"), ""},
		{"an Application of somebody else", grantIn("argocd", agent, rule("other.io", "applications", "create")), ""},
	} {
		// Another account in the same namespace that may do everything is no Argo CD.
		admin := account("argocd", "admin")
		snap := snapshot(serviceAccount(agent, nil), argoCDAs(theArgoCD), clusterGrant(theArgoCD, everything), tt.grant,
			workload("Deployment", "admin", admin, nil, nil), clusterGrant(admin, everything))
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
		if got := route(report, agent, GoalClusterAdmin); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// Each Argo CD takes the Applications of its own namespace, if it runs.
func TestPaths_AnApplicationReachesTheArgoCDOfItsNamespace(t *testing.T) {
	first, second := account("a", "controller"), account("b", "controller")
	apps := rule("argoproj.io", "applications", "create")
	stopped := func(snap *kube.Snapshot) { snap.Workloads[len(snap.Workloads)-1].Finished = true }
	for _, tt := range []struct {
		name          string
		opts          []option
		first, second bool
	}{
		{"in the first", []option{grantIn("a", agent, apps), argoCDAs(first), argoCDAs(second)}, true, false},
		{"in every namespace", []option{clusterGrant(agent, apps), argoCDAs(first), argoCDAs(second)}, true, true},
		{"the second does not run", []option{clusterGrant(agent, apps), argoCDAs(first), argoCDAs(second), stopped}, true, false},
	} {
		for of, want := range map[Subject]bool{first: tt.first, second: tt.second} {
			snap := snapshot(append(slices.Clone(tt.opts), serviceAccount(agent, nil), serviceAccount(first, nil), serviceAccount(second, nil))...)
			report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: of.Namespace + "/" + of.Name})
			if got := len(report.Paths) == 1; got != want {
				t.Errorf("%s: reaches %s = %t, want %t", tt.name, of, got, want)
			}
		}
	}
}

func TestPaths_SaysHowAnApplicationIsDeployed(t *testing.T) {
	const project, change, limited = "project (AppProject) forbids it", "if there is one to change", "may not start pods in its own namespace"
	of := func(resource, verbs string) option {
		return grantIn("argocd", agent, rule("argoproj.io", resource, verbs))
	}
	for _, tt := range []struct {
		name     string
		grants   []option
		argoCD   []rbacv1.PolicyRule
		argoCDIn string // "" for every namespace
		want     []string
		not      []string
	}{
		{"a new Application", []option{of("applications", "create")}, []rbacv1.PolicyRule{everything}, "", []string{"what an Application names", project}, []string{change, limited}},
		{"an Application to change", []option{of("applications", "patch")}, []rbacv1.PolicyRule{everything}, "", []string{"what an Application names", project, change}, []string{limited}},
		{"a new ApplicationSet", []option{of("applicationsets", "create")}, []rbacv1.PolicyRule{everything}, "", []string{"an ApplicationSet makes Applications", project}, []string{change, limited}},
		{"an ApplicationSet to change", []option{of("applicationsets", "update")}, []rbacv1.PolicyRule{everything}, "", []string{"an ApplicationSet makes Applications", change}, nil},
		{"what needs no luck comes first", []option{of("applications", "patch"), of("applicationsets", "create")}, []rbacv1.PolicyRule{everything}, "", []string{"an ApplicationSet makes"}, []string{change}},
		{"Argo CD with pods in its own namespace", []option{of("applications", "create")}, []rbacv1.PolicyRule{createPods}, "argocd", []string{project}, []string{limited}},
		{"Argo CD with pods in another one", []option{of("applications", "create")}, []rbacv1.PolicyRule{createPods}, "shop", []string{project, limited}, nil},
		{"Argo CD without pods", []option{of("applications", "create")}, []rbacv1.PolicyRule{rule("", "secrets", "get")}, "argocd", []string{project, limited}, nil},
	} {
		grant := clusterGrant(theArgoCD, tt.argoCD...)
		if tt.argoCDIn != "" {
			grant = grantIn(tt.argoCDIn, theArgoCD, tt.argoCD...)
		}
		snap := snapshot(append(slices.Clone(tt.grants), serviceAccount(agent, nil), argoCDAs(theArgoCD), grant)...)
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: "argocd/argocd-application-controller"})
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

// Whether Argo CD takes Applications from another namespace is in its settings, and without a controller nobody can say what
// they reach. Both are a warning, one for all namespaces.
func TestPaths_WarnsWhenItIsNotKnownWhatAnApplicationReaches(t *testing.T) {
	const noController, elsewhere = "the input has no running Argo CD controller", "whether Argo CD takes them from there is not known"
	apps := rule("argoproj.io", "applications", "create")
	other := account("ci", "deploy")
	for _, tt := range []struct {
		name string
		opts []option
		want string // "" for no warning
	}{
		{"no controller", []option{grantIn("argocd", agent, apps)}, "ServiceAccount/agents/ai-agent can write Applications or ApplicationSets of Argo CD in namespace argocd, but " + noController},
		{"no controller, everywhere", []option{clusterGrant(agent, apps)}, "in every namespace, but " + noController},
		{"no controller, two writers in two namespaces", []option{grantIn("b", agent, apps), grantIn("a", other, apps), grantIn("b", other, apps), serviceAccount(other, nil)}, "ServiceAccount/agents/ai-agent and 1 more can write Applications or ApplicationSets of Argo CD in namespaces a, b, but " + noController},
		{"another namespace", []option{grantIn("shop", agent, apps), argoCDAs(theArgoCD)}, "in namespace shop, where no Argo CD controller runs: " + elsewhere},
		{"two other namespaces of one writer", []option{grantIn("shop", agent, apps), grantIn("web", agent, apps), argoCDAs(theArgoCD)}, "ServiceAccount/agents/ai-agent can write Applications or ApplicationSets of Argo CD in namespaces shop, web, where"},
		{"a group, and not each of its members", []option{grantIn("shop", group("system:serviceaccounts:agents"), apps), argoCDAs(theArgoCD)}, "Group/system:serviceaccounts:agents can write"},
		{"all types of that group", []option{grantIn("argocd", agent, rule("argoproj.io", "*", "*"))}, noController},
		{"any group with that type", []option{grantIn("argocd", agent, rule("*", "applications", "create"))}, noController},
		{"the namespace of the controller", []option{grantIn("argocd", agent, apps), argoCDAs(theArgoCD)}, ""},
		{"every namespace, with a controller in one", []option{clusterGrant(agent, apps), argoCDAs(theArgoCD)}, ""},
		{"reading", []option{grantIn("argocd", agent, rule("argoproj.io", "applications", "get"))}, ""},
		{"nobody names Argo CD", []option{clusterGrant(agent, rule("*", "*", "create"))}, ""},
	} {
		report := mustPaths(t, snapshot(append(tt.opts, serviceAccount(agent, nil))...), nil, PathOptions{Goal: GoalClusterAdmin})
		var got []string
		for _, warning := range report.Warnings {
			if strings.Contains(warning, "Argo CD") {
				got = append(got, warning)
			}
		}
		if tt.want == "" && len(got) != 0 || tt.want != "" && (len(got) != 1 || !strings.Contains(got[0], tt.want)) {
			t.Errorf("%s: warnings = %q, want %q", tt.name, got, tt.want)
		}
	}
}
