package audit

import (
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

var theFlux = account("flux-system", "helm-controller")

var (
	releases       = rule("helm.toolkit.fluxcd.io", "helmreleases", "create")
	kustomizations = rule("kustomize.toolkit.fluxcd.io", "kustomizations", "create")
)

// fluxAs is a workload with these controllers of Flux that runs as this account.
func fluxAs(s Subject, controllers ...kube.FluxController) option {
	return func(snap *kube.Snapshot) {
		workload("Deployment", s.Name, s, nil, nil)(snap)
		snap.Workloads[len(snap.Workloads)-1].Flux = controllers
	}
}

func forReleases() kube.FluxController { return kube.FluxController{Resource: "helmreleases"} }

// Flux deploys what a HelmRelease or a Kustomization names with its own permissions, in whichever namespace it is.
func TestPaths_FluxDeploysWithItsOwnPermissions(t *testing.T) {
	const viaFlux = "flux-apply ServiceAccount/flux-system/helm-controller > full-control cluster-admin"
	both := []kube.FluxController{forReleases(), {Resource: "kustomizations"}}
	in := func(namespace, group, resources, verbs string) option {
		return grantIn(namespace, agent, rule(group, resources, verbs))
	}
	const helm, kustomize = "helm.toolkit.fluxcd.io", "kustomize.toolkit.fluxcd.io"
	for _, tt := range []struct {
		name  string
		grant option
		flux  []kube.FluxController
		want  string
	}{
		{"a new HelmRelease", in("shop", helm, "helmreleases", "create"), both, viaFlux},
		{"a HelmRelease to change", in("shop", helm, "helmreleases", "patch"), both, viaFlux},
		{"a new Kustomization", in("shop", kustomize, "kustomizations", "create"), both, viaFlux},
		{"a Kustomization to change", in("shop", kustomize, "kustomizations", "update"), both, viaFlux},
		{"every type of Flux", in("shop", helm, "*", "*"), both, viaFlux},
		{"every namespace", clusterGrant(agent, releases), both, viaFlux},
		{"reading and deleting", in("shop", helm, "helmreleases", "get,list,watch,delete"), both, ""},
		{"a source alone", in("shop", "source.toolkit.fluxcd.io", "*", "*"), both, ""},
		{"a kustomization of somebody else", in("shop", "other.io", "kustomizations", "create"), both, ""},
		{"a Kustomization for the controller of HelmReleases", in("shop", kustomize, "kustomizations", "create"), both[:1], ""},
		{"a HelmRelease for the controller of Kustomizations", in("shop", helm, "helmreleases", "create"), both[1:], ""},
	} {
		admin := account("flux-system", "admin") // in the same namespace, and no controller
		snap := snapshot(serviceAccount(agent, nil), fluxAs(theFlux, tt.flux...), clusterGrant(theFlux, everything), tt.grant,
			workload("Deployment", "admin", admin, nil, nil), clusterGrant(admin, everything))
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
		if got := route(report, agent, GoalClusterAdmin); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// With --default-service-account Flux acts as a ServiceAccount from the namespace of the object, which its author can name.
func TestPaths_ALockedDownFluxActsAsTheAccountsOfTheNamespace(t *testing.T) {
	locked := kube.FluxController{Resource: "helmreleases", IsLockedDown: true}
	lockedOwn := kube.FluxController{Resource: "helmreleases", IsLockedDown: true, OwnNamespaceOnly: true}
	ownOnly := kube.FluxController{Resource: "helmreleases", OwnNamespaceOnly: true}
	deployer, stranger := account("shop", "deployer"), account("web", "deployer")
	const (
		viaFlux     = "flux-apply ServiceAccount/flux-system/helm-controller > full-control cluster-admin"
		viaDeployer = "flux-apply ServiceAccount/shop/deployer > full-control cluster-admin"
		viaStranger = "flux-apply ServiceAccount/web/deployer > full-control cluster-admin"
	)
	for _, tt := range []struct {
		name  string
		grant option
		flux  []kube.FluxController
		admin Subject
		want  string
	}{
		{"nobody there has more", grantIn("shop", agent, releases), []kube.FluxController{locked}, theFlux, ""},
		{"an account there has more", grantIn("shop", agent, releases), []kube.FluxController{locked}, deployer, viaDeployer},
		{"an account elsewhere has more", grantIn("shop", agent, releases), []kube.FluxController{locked}, stranger, ""},
		{"every namespace", clusterGrant(agent, releases), []kube.FluxController{locked}, stranger, viaStranger},
		{"every namespace has that of Flux too", clusterGrant(agent, releases), []kube.FluxController{locked}, theFlux, viaFlux},
		{"another controller is not locked down", grantIn("shop", agent, releases), []kube.FluxController{locked, forReleases()}, theFlux, viaFlux},
		{"locked down, for its own namespace", clusterGrant(agent, releases), []kube.FluxController{lockedOwn}, stranger, ""},
		{"locked down, in its own namespace", clusterGrant(agent, releases), []kube.FluxController{lockedOwn}, theFlux, viaFlux},
		{"for its own namespace, from another", grantIn("shop", agent, releases), []kube.FluxController{ownOnly}, theFlux, ""},
		{"for its own namespace, from there", grantIn("flux-system", agent, releases), []kube.FluxController{ownOnly}, theFlux, viaFlux},
		{"for its own namespace, from every one", clusterGrant(agent, releases), []kube.FluxController{ownOnly}, theFlux, viaFlux},
	} {
		snap := snapshot(serviceAccount(agent, nil), serviceAccount(deployer, nil), serviceAccount(stranger, nil), serviceAccount(theFlux, nil),
			fluxAs(theFlux, tt.flux...), clusterGrant(tt.admin, everything), tt.grant)
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
		if got := route(report, agent, GoalClusterAdmin); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// Acting as an account gives no token of it. So Flux cannot go on as somebody whom that account may impersonate, but it can
// write another object as that account.
func TestPaths_ALockedDownFluxGivesNoCredentials(t *testing.T) {
	locked := kube.FluxController{Resource: "helmreleases", IsLockedDown: true}
	deployer, admin := account("shop", "deployer"), account("web", "admin")
	for _, tt := range []struct {
		name  string
		grant option
		want  string
	}{
		{"impersonation", grantIn("web", deployer, rule("", "serviceaccounts", "impersonate")), ""},
		{"another HelmRelease", grantIn("web", deployer, releases), "flux-apply ServiceAccount/shop/deployer > flux-apply ServiceAccount/web/admin > full-control cluster-admin"},
		{"a pod", grantIn("web", deployer, createPods), "flux-apply ServiceAccount/shop/deployer > run-as ServiceAccount/web/admin > full-control cluster-admin"},
	} {
		snap := snapshot(serviceAccount(agent, nil), serviceAccount(deployer, nil), serviceAccount(admin, nil), fluxAs(theFlux, locked),
			grantIn("shop", agent, releases), tt.grant, clusterGrant(admin, everything))
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
		if got := route(report, agent, GoalClusterAdmin); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestPaths_SaysHowFluxDeploys(t *testing.T) {
	const source, change, limited, choice = "needs a source", "if there is one to change", "may not start pods in its own namespace", "any ServiceAccount in its namespace"
	patch := rule("helm.toolkit.fluxcd.io", "helmreleases", "patch")
	locked := kube.FluxController{Resource: "helmreleases", IsLockedDown: true}
	for _, tt := range []struct {
		name      string
		grants    []option
		flux      kube.FluxController
		fluxMay   option
		want, not []string
	}{
		{"a new one", []option{grantIn("flux-system", agent, releases)}, forReleases(), clusterGrant(theFlux, everything), []string{"a HelmRelease", source}, []string{change, limited, choice}},
		{"a new Kustomization", []option{grantIn("flux-system", agent, kustomizations)}, kube.FluxController{Resource: "kustomizations"}, clusterGrant(theFlux, everything), []string{"a Kustomization", source}, []string{change, limited, choice}},
		{"one to change", []option{grantIn("flux-system", agent, patch)}, forReleases(), clusterGrant(theFlux, everything), []string{source, change}, []string{limited}},
		{"what needs no luck comes first", []option{grantIn("a", agent, patch), grantIn("flux-system", agent, releases)}, forReleases(), clusterGrant(theFlux, everything), nil, []string{change}},
		{"without pods in its own namespace", []option{grantIn("flux-system", agent, releases)}, forReleases(), grantIn("shop", theFlux, createPods), []string{limited}, nil},
		{"locked down", []option{grantIn("flux-system", agent, releases)}, locked, grantIn("shop", theFlux, createPods), []string{choice, source}, []string{change, limited}},
		{"locked down, one to change", []option{grantIn("flux-system", agent, patch)}, locked, clusterGrant(theFlux, everything), []string{choice, change}, []string{limited}},
	} {
		snap := snapshot(append(slices.Clone(tt.grants), serviceAccount(agent, nil), serviceAccount(theFlux, nil), fluxAs(theFlux, tt.flux), tt.fluxMay)...)
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: "flux-system/helm-controller"})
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

// Whoever controls a namespace can write a HelmRelease there, by a role that names nothing or by one that they give themselves.
func TestPaths_ControlOfANamespaceLeadsThroughFlux(t *testing.T) {
	const viaFlux = "ServiceAccount/flux-system/helm-controller > full-control cluster-admin"
	bind := []option{clusterGrant(agent, rule("rbac.authorization.k8s.io", "clusterroles", "bind")), grantIn("shop", agent, rule("rbac.authorization.k8s.io", "rolebindings", "create"))}
	own := kube.FluxController{Resource: "helmreleases", OwnNamespaceOnly: true}
	locked := kube.FluxController{Resource: "helmreleases", IsLockedDown: true}
	const note = "whoever controls a namespace can write a HelmRelease there"
	for _, tt := range []struct {
		name     string
		opts     []option
		flux     kube.FluxController
		want     string
		wantNote string // "" for none: then the way is over a node, because whoever controls a namespace can let privileged pods in
	}{
		{"everything there", []option{grantIn("shop", agent, everything)}, forReleases(), "full-control " + viaFlux, note},
		{"bind and a binding there", bind, forReleases(), "rbac-escalate " + viaFlux, note},
		{"a HelmRelease too, which says more", []option{grantIn("shop", agent, everything, releases)}, forReleases(), "flux-apply " + viaFlux, "a HelmRelease"},
		{"Flux takes no objects from there", []option{grantIn("shop", agent, everything)}, own, "full-control " + viaFlux, ""},
		{"Flux is locked down", []option{grantIn("shop", agent, everything)}, locked, "full-control " + viaFlux, ""},
	} {
		snap := snapshot(append(slices.Clone(tt.opts), serviceAccount(agent, nil), serviceAccount(theFlux, nil), fluxAs(theFlux, tt.flux), clusterGrant(theFlux, everything))...)
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
		if got := route(report, agent, GoalClusterAdmin); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
		}
		if len(report.Paths) != 1 {
			continue
		}
		if got := report.Paths[0].Steps[0].Note; !strings.Contains(got, tt.wantNote) || tt.wantNote == "" && strings.Contains(got, "HelmRelease") {
			t.Errorf("%s: note = %q, want %q in it", tt.name, got, tt.wantNote)
		}
	}
}

// The role that Flux adds to "edit" allows everything in its API groups, also where a controller is not installed. So with another
// controller only a rule that names the type gets a warning.
func TestPaths_WarnsWhenThereIsNoController(t *testing.T) {
	const (
		unknown = ", but the input has no running controller of Flux for them: what they deploy is not known"
		helm    = "can write HelmReleases of Flux" + unknown
		both    = "can write HelmReleases or Kustomizations of Flux" + unknown
	)
	all := rule("helm.toolkit.fluxcd.io,kustomize.toolkit.fluxcd.io", "*", "create")
	other := account("ci", "deploy")
	stopped := func(snap *kube.Snapshot) { snap.Workloads[len(snap.Workloads)-1].Finished = true }
	for _, tt := range []struct {
		name string
		opts []option
		want string // "" for no warning
	}{
		{"no controller", []option{grantIn("shop", agent, releases)}, "ServiceAccount/agents/ai-agent " + helm},
		{"no controller, a Kustomization to change", []option{clusterGrant(agent, rule("kustomize.toolkit.fluxcd.io", "kustomizations", "patch"))}, "ServiceAccount/agents/ai-agent can write Kustomizations of Flux" + unknown},
		{"two writers", []option{grantIn("b", agent, releases, kustomizations), grantIn("a", other, releases), serviceAccount(other, nil)}, "ServiceAccount/agents/ai-agent and 1 more " + both},
		{"a group, and not each of its members", []option{grantIn("shop", group("system:serviceaccounts:agents"), releases)}, "Group/system:serviceaccounts:agents " + helm},
		{"a controller that does not run", []option{grantIn("shop", agent, releases), fluxAs(theFlux, forReleases()), stopped}, unknown},
		{"a controller", []option{grantIn("shop", agent, releases), fluxAs(theFlux, forReleases())}, ""},
		{"only the other controller", []option{grantIn("shop", agent, kustomizations), fluxAs(theFlux, forReleases())}, "ServiceAccount/agents/ai-agent can write Kustomizations of Flux" + unknown},
		{"only the other controller, for all types", []option{grantIn("shop", agent, all), fluxAs(theFlux, forReleases())}, ""},
		{"no controller, for all types", []option{grantIn("shop", agent, all)}, "ServiceAccount/agents/ai-agent " + both},
		{"a controller for its own namespace", []option{grantIn("shop", agent, releases), fluxAs(theFlux, kube.FluxController{Resource: "helmreleases", OwnNamespaceOnly: true})}, ""},
		{"reading", []option{grantIn("shop", agent, rule("helm.toolkit.fluxcd.io", "helmreleases", "get"))}, ""},
		{"nobody names Flux", []option{clusterGrant(agent, rule("*", "*", "create"))}, ""},
	} {
		report := mustPaths(t, snapshot(append(tt.opts, serviceAccount(agent, nil))...), nil, PathOptions{Goal: GoalClusterAdmin})
		var got []string
		for _, warning := range report.Warnings {
			if strings.Contains(warning, "Flux") {
				got = append(got, warning)
			}
		}
		if tt.want == "" && len(got) != 0 || tt.want != "" && (len(got) != 1 || !strings.Contains(got[0], tt.want)) {
			t.Errorf("%s: warnings = %q, want %q", tt.name, got, tt.want)
		}
	}
}
