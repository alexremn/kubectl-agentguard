package audit

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

const (
	noCluster   = "clusterResourceWhitelist: []"
	allClusters = "clusterResourceWhitelist: [{group: '*', kind: '*'}]"
	namespaces  = "clusterResourceWhitelist: [{group: '', kind: Namespace}]"
	noKinds     = "namespaceResourceBlacklist: [{group: '*', kind: '*'}]"
	noBindings  = "namespaceResourceBlacklist: [{group: rbac.authorization.k8s.io, kind: '*'}]"
)

// to are the destinations of a project in this cluster.
func to(namespaces ...string) string {
	return "sourceRepos: ['*'], destinations: [{server: 'https://kubernetes.default.svc', namespace: '" + strings.Join(namespaces, "'}, {server: 'https://kubernetes.default.svc', namespace: '") + "'}]"
}

// appProject is a project in the namespace of theArgoCD.
func appProject(name string, spec ...string) option {
	raw, err := yaml.YAMLToJSON([]byte("{metadata: {name: " + name + ", namespace: argocd}, spec: {" + strings.Join(spec, ", ") + "}}"))
	if err != nil {
		panic(err)
	}
	return func(snap *kube.Snapshot) { snap.AppProjects = append(snap.AppProjects, kube.NewAppProject(raw)) }
}

// elsewhereProject is one that no Argo CD reads, and unplaced one from a file that does not say its namespace.
func elsewhereProject(name string, spec ...string) option { return projectIn("old", name, spec...) }
func unplaced(name string, spec ...string) option         { return projectIn("", name, spec...) }

func projectIn(namespace, name string, spec ...string) option {
	return func(snap *kube.Snapshot) {
		appProject(name, spec...)(snap)
		snap.AppProjects[len(snap.AppProjects)-1].Namespace = namespace
	}
}

// listed is for a cluster that has no other namespaces than those of which the labels are known.
func listed(snap *kube.Snapshot)    { snap.NamespacesListed = true }
func notListed(snap *kube.Snapshot) { snap.NamespacesListed = false }
func inFiles(snap *kube.Snapshot)   { snap.Offline, snap.NamespacesListed = true, false }

// everybodyWaits is a cluster with a powerful account in each of three namespaces.
func everybodyWaits(more ...option) *kube.Snapshot {
	opts := []option{listed, serviceAccount(agent, nil), argoCDAs(theArgoCD), clusterGrant(theArgoCD, everything)}
	for _, namespace := range []string{"shop", "web"} {
		opts = append(opts, serviceAccount(account(namespace, "admin"), nil), clusterGrant(account(namespace, "admin"), everything))
	}
	return snapshot(append(opts, more...)...)
}

var newApplications = rule("argoproj.io", "applications", "create")

// An Application gets what its project allows. In the namespace of Argo CD it can choose any project.
func TestPaths_AnApplicationGetsWhatAProjectAllows(t *testing.T) {
	const (
		all  = "argocd-app ServiceAccount/argocd/argocd-application-controller > full-control cluster-admin"
		shop = "argocd-app ServiceAccount/shop/admin > full-control cluster-admin"

		overNode = "privileged pod on its node, unless Pod Security forbids it there"
	)
	closed, locked := appProject("default", noKinds), podSecurity(true, "shop")
	for _, tt := range []struct {
		name       string
		projects   []option
		want       string
		isOverNode bool
	}{
		{"no projects in the input", nil, all, false},
		{"the default of Argo CD", []option{locked, appProject("default", to("*"), allClusters)}, all, false},
		{"one wide project", []option{locked, closed, appProject("shop", to("shop")), appProject("infra", to("*"), allClusters)}, all, false},
		{"no default project, which Argo CD would make", []option{locked, appProject("shop", to("shop"), noBindings)}, all, false},
		{"nothing allowed", []option{closed}, "", false},
		{"a wide project in another namespace than Argo CD", []option{closed, elsewhereProject("infra", to("*"), allClusters)}, "", false},
		{"a pattern, and Namespaces, for a new one without labels", []option{locked, closed, appProject("shop", to("other-*"), noBindings, namespaces)}, all, true},
		{"a pattern in files, which may not have all namespaces", []option{inFiles, locked, closed, appProject("shop", to("other-*"), noBindings)}, all, true},
		{"a pattern in a cluster that did not say its namespaces", []option{notListed, closed, appProject("shop", to("other-*"), noBindings)}, all, true},
		{"a pattern that starts no pod", []option{inFiles, closed, appProject("shop", to("other-*"), namespaces, "namespaceResourceWhitelist: [{group: '', kind: ConfigMap}]")}, "", false},
		{"a wide project whose namespace is not known", []option{closed, unplaced("infra", to("*"), allClusters)}, all, false},
		{"a closed default whose namespace is not known", []option{unplaced("default", noKinds)}, all, false},
		{"one that denies only what does not exist", []option{appProject("default", to("*"), allClusters, "clusterResourceBlacklist: [{group: '?', kind: '*'}], namespaceResourceBlacklist: [{group: '?', kind: '*'}]")}, all, false},
		{"a namespace of which only the labels are known", []option{podSecurity(false, "bare"), closed, appProject("p", to("ba*"), noBindings)}, all, true},
		{"only another cluster", []option{closed, appProject("prod", "destinations: [{server: 'https://prod.example.com', namespace: '*'}]", allClusters)}, "", false},
		{"one namespace, no privileged pods", []option{locked, closed, appProject("shop", to("shop"), noBindings)}, shop, false},
		{"one namespace, in files that may not have all of them", []option{inFiles, locked, closed, appProject("shop", to("shop"), noBindings)}, shop, false},
		{"only RoleBindings, which give the rest", []option{locked, closed, appProject("shop", to("shop"), "namespaceResourceWhitelist: [{group: rbac.authorization.k8s.io, kind: RoleBinding}]")}, all, true},
		{"the namespace of Argo CD, but no kind", []option{closed, appProject("shop", to("argocd"), noKinds, namespaces)}, "", false},
		{"one namespace, labels not known", []option{closed, appProject("ops", to("ops"), noBindings)}, all, true},
		{"one namespace with privileged pods", []option{podSecurity(false, "shop"), closed, appProject("shop", to("shop"), noBindings)}, all, true},
		{"Roles, with which the label can be changed", []option{locked, closed, appProject("shop", to("shop"))}, all, true},
		{"Namespaces, with which the label can be changed", []option{locked, closed, appProject("shop", to("shop"), noBindings, "clusterResourceWhitelist: [{group: '', kind: Namespace}]")}, all, true},
		{"one namespace, only what starts no pod", []option{closed, appProject("shop", to("shop"), "namespaceResourceWhitelist: [{group: '', kind: ConfigMap}]")}, "", false},
		{"a namespace that the input does not have", []option{locked, closed, appProject("shop", to("other"), noBindings)}, all, true},
		{"a pattern for such namespaces", []option{locked, closed, appProject("shop", to("other-*"), noBindings)}, "", false},
		{"a namespace of nobody, no privileged pods", []option{locked, closed, appProject("web", to("empty"), noBindings), podSecurity(true, "empty")}, "", false},
		{"the namespace of Argo CD", []option{locked, closed, appProject("shop", to("argo*"), noBindings)}, all, false},
		{"the namespace of Argo CD, only what starts no pod", []option{closed, appProject("shop", to("argocd"), "namespaceResourceWhitelist: [{group: '', kind: ConfigMap}]")}, all, false},
		{"a kind for the whole cluster", []option{closed, appProject("shop", to("empty"), "clusterResourceWhitelist: [{group: rbac.authorization.k8s.io, kind: ClusterRoleBinding}]")}, all, false},
		{"namespaces, for the whole cluster", []option{closed, appProject("shop", to("empty"), noKinds, "clusterResourceWhitelist: [{group: '', kind: Namespace}]")}, "", false},
		{"a global project gives the kinds, and has no destination", []option{closed, appProject("global", allClusters), appProject("shop", to("shop"))}, all, false},
	} {
		report := mustPaths(t, everybodyWaits(append(tt.projects, grantIn("argocd", agent, newApplications))...), nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
		if got := route(report, agent, GoalClusterAdmin); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
			continue
		}
		if tt.want != "" && strings.Contains(report.Paths[0].Steps[0].Note, overNode) != tt.isOverNode {
			t.Errorf("%s: note = %q, want the node in it: %t", tt.name, report.Paths[0].Steps[0].Note, tt.isOverNode)
		}
	}
}

// Whoever can change the projects too is not limited by them.
func TestPaths_WhoWritesProjectsIsNotLimitedByThem(t *testing.T) {
	for _, tt := range []struct {
		name   string
		grant  option
		isFree bool
	}{
		{"a new project", grantIn("argocd", agent, rule("argoproj.io", "appprojects", "create")), true},
		{"a project to change", grantIn("argocd", agent, rule("argoproj.io", "appprojects", "patch", "shop")), true},
		{"in every namespace", clusterGrant(agent, rule("argoproj.io", "appprojects", "update")), true},
		{"in another namespace", grantIn("shop", agent, rule("argoproj.io", "appprojects", "create")), false},
		{"reading them", grantIn("argocd", agent, rule("argoproj.io", "appprojects", "get,list,delete")), false},
	} {
		// In another namespace the new project can take the Application from there.
		for namespace, setting := range map[string]bool{"argocd": false, "team": true} {
			snap := everybodyWaits(appProject("default", noKinds), grantIn(namespace, agent, newApplications), tt.grant)
			report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: "argocd/argocd-application-controller"})
			if got := len(report.Paths) == 1; got != tt.isFree {
				t.Errorf("%s, Applications in %s: a path = %t, want %t", tt.name, namespace, got, tt.isFree)
				continue
			}
			if !tt.isFree {
				continue
			}
			if note := report.Paths[0].Steps[0].Note; !strings.Contains(note, "may change the projects") || strings.Contains(note, "is set to take") != setting {
				t.Errorf("%s, Applications in %s: note = %q", tt.name, namespace, note)
			}
		}
	}
}

// Outside the namespace of Argo CD, a project must name the namespace of the Application.
func TestPaths_AnApplicationElsewhereNeedsAProjectForItsNamespace(t *testing.T) {
	const (
		all     = "argocd-app ServiceAccount/argocd/argocd-application-controller > full-control cluster-admin"
		web     = "argocd-app ServiceAccount/web/admin > full-control cluster-admin"
		setting = "if Argo CD is set to take Applications from there"
		warning = "where no Argo CD controller runs"
	)
	standard := appProject("default", to("*"), allClusters)
	for _, tt := range []struct {
		name     string
		projects []option
		want     string
		warns    bool
	}{
		{"no projects in the input", nil, "", true},
		{"only the default of Argo CD", []option{standard}, "", false},
		{"without a default, so there may be other projects too", []option{appProject("p", to("shop"))}, "", true},
		{"a project for another namespace", []option{standard, appProject("p", to("*"), "sourceNamespaces: [other]")}, "", false},
		{"a wide project for this one", []option{standard, appProject("p", to("*"), allClusters, "sourceNamespaces: ['te*']")}, all, false},
		{"a narrow project for this one", []option{standard, podSecurity(true, "shop"), podSecurity(true, "web"), appProject("p", to("web"), noBindings, "sourceNamespaces: [team]")}, web, false},
		{"a project for this one that allows nothing", []option{standard, appProject("p", noKinds, to("web"), "sourceNamespaces: [team]")}, "", false},
	} {
		report := mustPaths(t, everybodyWaits(append(tt.projects, grantIn("team", agent, newApplications))...), nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
		got := route(report, agent, GoalClusterAdmin)
		if got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
		}
		if got != "" && !strings.Contains(report.Paths[0].Steps[0].Note, setting) {
			t.Errorf("%s: note = %q, want %q in it", tt.name, report.Paths[0].Steps[0].Note, setting)
		}
		if got := strings.Contains(strings.Join(report.Warnings, "\n"), warning); got != tt.warns {
			t.Errorf("%s: warnings = %q, want one: %t", tt.name, report.Warnings, tt.warns)
		}
	}
}

// The way that needs no setting comes first.
func TestPaths_AnApplicationNextToArgoCDComesFirst(t *testing.T) {
	snap := everybodyWaits(appProject("default", to("*"), allClusters, "sourceNamespaces: [a-team]"), grantIn("a-team", agent, newApplications), grantIn("argocd", agent, rule("argoproj.io", "applicationsets", "patch")))
	report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
	if len(report.Paths) != 1 || strings.Contains(report.Paths[0].Steps[0].Note, "is set to take") {
		t.Errorf("paths = %+v, want the one in the namespace of Argo CD", report.Paths)
	}
}

func TestPaths_SaysWhichProjectLetsAnApplicationDoIt(t *testing.T) {
	const unknown, from = "unless its project (AppProject) forbids it", "in a repository that the project allows"
	closed := appProject("default", noKinds)
	for _, tt := range []struct {
		name      string
		projects  []option
		goal      string
		want, not []string
	}{
		{"projects not known", nil, "argocd/argocd-application-controller", []string{unknown}, []string{from}},
		{"no default project", []option{appProject("shop", to("shop"))}, "argocd/argocd-application-controller", []string{unknown}, nil},
		{"a wide project", []option{closed, appProject("infra", to("*"))}, "argocd/argocd-application-controller", []string{"the project infra allows it"}, []string{unknown, from}},
		{"a narrow project", []option{closed, appProject("shop", to("shop"), noBindings)}, "shop/admin", []string{"what a project (AppProject) allows"}, []string{unknown, from}},
		{"a name that is too long", []option{closed, appProject(strings.Repeat("x", 5000), to("*"))}, "argocd/argocd-application-controller", []string{strings.Repeat("x", 253) + "... allows it"}, []string{strings.Repeat("x", 254)}},
		{"only two together", []option{closed, appProject("prod", "destinations: [{server: 'https://prod.example.com', namespace: '*'}]", allClusters), appProject("shop", to("shop"), noKinds)}, "argocd/argocd-application-controller", []string{"only if a global one adds to it"}, []string{unknown}},
		{"a narrow project with its own repositories", []option{closed, appProject("shop", "sourceRepos: ['https://git.example.com/shop'], destinations: [{server: '*', namespace: shop}]", noBindings)}, "shop/admin", []string{"what a project (AppProject) allows", from}, nil},
		{"a project with its own repositories", []option{closed, appProject("infra", "sourceRepos: ['https://git.example.com/infra'], destinations: [{server: '*', namespace: '*'}]")}, "argocd/argocd-application-controller", []string{"the project infra allows it", from}, nil},
	} {
		report := mustPaths(t, everybodyWaits(append(tt.projects, grantIn("argocd", agent, newApplications))...), nil, PathOptions{From: &agent, Goal: tt.goal})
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

// A controller that does not control the namespace itself can still do something there, and nobody says what: the step stays.
func TestPaths_AProjectForAControllerWithFewPermissions(t *testing.T) {
	for _, tt := range []struct {
		name  string
		grant option
		spec  []string
		want  bool
	}{
		{"it does not control the namespace", grantIn("shop", theArgoCD, createPods), []string{to("shop")}, true},
		{"nor is it to deploy pods there", grantIn("shop", theArgoCD, createPods), []string{to("shop"), "namespaceResourceWhitelist: [{group: '', kind: ConfigMap}]"}, false},
		{"it controls the namespace", grantIn("shop", theArgoCD, everything), []string{to("shop"), noBindings}, false},
		{"it controls the only namespace that the project names, in files", func(snap *kube.Snapshot) { inFiles(snap); clusterGrant(theArgoCD, everything)(snap) }, []string{to("shop"), noBindings}, false},
		{"it does not control a new one", grantIn("shop", theArgoCD, everything), []string{to("other-*"), noBindings, namespaces}, true},
		{"it controls another namespace", grantIn("web", theArgoCD, everything), []string{to("shop"), noBindings}, true},
	} {
		snap := snapshot(listed, serviceAccount(agent, nil), argoCDAs(theArgoCD), tt.grant, serviceAccount(account("shop", "admin"), nil), podSecurity(true, "shop"),
			grantIn("argocd", agent, newApplications), appProject("default", noKinds), appProject("shop", tt.spec...))
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: "argocd/argocd-application-controller"})
		if got := len(report.Paths) == 1; got != tt.want {
			t.Errorf("%s: a path = %t, want %t", tt.name, got, tt.want)
		}
	}
}

func TestWhoCan_ThroughAProject(t *testing.T) {
	closed := appProject("default", noKinds)
	onlyConfig := "namespaceResourceWhitelist: [{group: '', kind: ConfigMap}]"
	for _, tt := range []struct {
		name                      string
		verb, resource, namespace string
		project                   option
		want                      bool
	}{
		{"secrets of the namespace", "get", "secrets", "shop", appProject("shop", to("shop")), true},
		{"secrets of another one, over a node", "get", "secrets", "web", appProject("shop", to("shop")), true},
		{"secrets of another one", "get", "secrets", "web", appProject("shop", to("shop"), noBindings), false},
		{"in some namespace", "delete", "deployments.apps", "", appProject("shop", to("shop")), true},
		{"in some namespace that is not there yet", "delete", "deployments.apps", "", appProject("shop", to("other-*"), noBindings, namespaces), true},
		{"a harmless kind in one that is not there yet", "create", "configmaps", "", appProject("shop", to("other-*"), onlyConfig, namespaces), true},
		{"not without Namespaces, because none matches", "delete", "deployments.apps", "", appProject("shop", to("other-*"), noBindings), false},
		{"not the Secrets with ConfigMaps alone", "get", "secrets", "shop", appProject("shop", to("shop"), onlyConfig), false},
		{"nor to write them", "create", "secrets", "shop", appProject("shop", to("shop"), onlyConfig), false},
		{"nor to read what it deploys", "get", "configmaps", "shop", appProject("shop", to("shop"), onlyConfig), false},
		{"nor a RoleBinding", "create", "rolebindings.rbac.authorization.k8s.io", "shop", appProject("shop", to("shop"), onlyConfig), false},
		{"nor nodes with StorageClasses alone", "delete", "nodes", "", appProject("shop", to("shop"), noKinds, "clusterResourceWhitelist: [{group: storage.k8s.io, kind: StorageClass}]"), false},
		{"nor in another namespace", "create", "configmaps", "web", appProject("shop", to("shop"), onlyConfig), false},
		{"the Secrets that a pod can mount", "get", "secrets", "shop", appProject("shop", to("shop"), "namespaceResourceWhitelist: [{group: apps, kind: Deployment}]"), true},
		{"one that only the question names", "get", "secrets", "other-1", appProject("shop", to("other-*"), noBindings), true},
		{"a namespace of nobody", "get", "secrets", "empty", appProject("shop", to("empty")), true},
		{"what the project allows, though it starts no pod", "create", "configmaps", "shop", appProject("shop", to("shop"), onlyConfig), true},
		{"a kind without a namespace", "delete", "nodes", "", appProject("shop", to("shop"), noBindings, "clusterResourceWhitelist: [{group: '', kind: Node}]"), true},
		{"a harmless one", "create", "storageclasses.storage.k8s.io", "", appProject("shop", to("shop"), noBindings, "clusterResourceWhitelist: [{group: storage.k8s.io, kind: StorageClass}]"), true},
		{"one that the project does not allow", "delete", "nodes", "", appProject("shop", to("shop"), noBindings), false},
	} {
		access, _, err := ParseAccess(tt.verb, tt.resource, "", tt.namespace)
		if err != nil {
			t.Fatal(err)
		}
		snap := snapshot(listed, serviceAccount(agent, nil), argoCDAs(theArgoCD), clusterGrant(theArgoCD, everything), grantIn("argocd", agent, newApplications), podSecurity(true, "shop", "empty"), closed, tt.project)
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Access: access})
		if got := len(report.Paths) == 1; got != tt.want {
			t.Errorf("%s: %t, want %t", tt.name, got, tt.want)
		}
	}
}

// Each Argo CD has projects of its own.
func TestPaths_ProjectsOfTwoArgoCDs(t *testing.T) {
	second := account("argocd-2", "controller")
	snap := everybodyWaits(argoCDAs(second), clusterGrant(second, everything), appProject("default", noKinds), projectIn("argocd-2", "default", to("*"), allClusters),
		grantIn("argocd", agent, newApplications))
	if got := route(mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin}), agent, GoalClusterAdmin); got != "" {
		t.Errorf("route = %q, want none through the projects of the other one", got)
	}
	grantIn("argocd-2", agent, newApplications)(snap)
	const want = "argocd-app ServiceAccount/argocd-2/controller > full-control cluster-admin"
	if got := route(mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin}), agent, GoalClusterAdmin); got != want {
		t.Errorf("route = %q, want %q", got, want)
	}
}

// Somebody can make the comparison long to hide a path. Then the projects count as open, for Applications in every namespace.
func TestPaths_TooManyProjectsCountAsOpen(t *testing.T) {
	expressions := make([]string, 0, 70_000)
	for i := range cap(expressions) {
		expressions = append(expressions, fmt.Sprintf("/a%d/", i))
	}
	junk := appProject("junk", "sourceNamespaces: ['"+strings.Join(expressions, "', '")+"']")
	for _, namespace := range []string{"argocd", "team"} {
		snap := everybodyWaits(appProject("default", noKinds), junk, grantIn(namespace, agent, newApplications))
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
		if len(report.Paths) != 1 || !strings.Contains(strings.Join(report.Warnings, "\n"), "too many to compare") {
			t.Errorf("Applications in %s: %d paths, warnings %q, want a path and a warning", namespace, len(report.Paths), report.Warnings)
		}
	}
}

func TestPaths_OneWarningForAllThatHaveTooManyProjects(t *testing.T) {
	expressions := make([]string, 0, 70_000)
	for i := range cap(expressions) {
		expressions = append(expressions, fmt.Sprintf("/a%d/", i))
	}
	junk := appProject("junk", "sourceNamespaces: ['"+strings.Join(expressions, "', '")+"']")
	elsewhere := func(snap *kube.Snapshot) {
		junk(snap)
		snap.AppProjects[len(snap.AppProjects)-1].Namespace = "other"
	}
	snap := everybodyWaits(junk, elsewhere, argoCDAs(Subject{Kind: "ServiceAccount", Namespace: "other", Name: "argocd"}), grantIn("argocd", agent, newApplications))
	report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
	var found []string
	for _, w := range report.Warnings {
		if strings.Contains(w, "too many to compare") {
			found = append(found, w)
		}
	}
	if want := "the projects of Argo CD in namespace argocd and 1 more are too many to compare: they count as open"; !slices.Equal(found, []string{want}) {
		t.Errorf("warnings = %q, want %q", found, want)
	}
}

// Whoever makes a claim lose its data needs a kind that can take it away.
func TestPaths_AProjectAndTheLossOfAClaim(t *testing.T) {
	only := func(kind string) []string {
		return []string{to("shop"), "namespaceResourceWhitelist: [{" + kind + "}]"}
	}
	for _, tt := range []struct {
		name string
		spec []string
		want bool
	}{
		{"ConfigMaps", only("group: '', kind: ConfigMap"), false},
		{"claims", only("group: '', kind: PersistentVolumeClaim"), true},
		{"pods", only("group: apps, kind: Deployment"), true},
		{"Namespaces", []string{to("other"), noKinds, namespaces}, true},
	} {
		snap := snapshot(listed, serviceAccount(agent, nil), argoCDAs(theArgoCD), clusterGrant(theArgoCD, everything), ordersDB(corev1.PersistentVolumeReclaimDelete), podSecurity(true, "shop"),
			grantIn("argocd", agent, newApplications), appProject("default", tt.spec...))
		if got := len(mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalDataLoss}).Paths) == 1; got != tt.want {
			t.Errorf("%s: a path = %t, want %t", tt.name, got, tt.want)
		}
	}
}

// Where the controller does not control everything, a project does not lead to more than the controller may do.
func TestWhoCan_AProjectAllowsMoreThanTheController(t *testing.T) {
	for resource, spec := range map[string][]string{
		"storageclasses.storage.k8s.io": {to("shop"), noKinds, "clusterResourceWhitelist: [{group: storage.k8s.io, kind: StorageClass}]"},
		"configmaps":                    {to("other-*"), "namespaceResourceWhitelist: [{group: '', kind: ConfigMap}]", namespaces},
	} {
		access, _, err := ParseAccess("create", resource, "", "")
		if err != nil {
			t.Fatal(err)
		}
		snap := snapshot(listed, serviceAccount(agent, nil), argoCDAs(theArgoCD), grantIn("shop", theArgoCD, createPods), podSecurity(true, "shop"), grantIn("argocd", agent, newApplications),
			appProject("default", spec...))
		if report := mustPaths(t, snap, nil, PathOptions{From: &agent, Access: access}); len(report.Paths) != 0 {
			t.Errorf("%s: paths = %+v, want none", resource, report.Paths)
		}
	}
}

// Control of a namespace leads on to Flux, and the way there keeps the conditions of the Application.
func TestPaths_AnApplicationLeadsToFluxOnItsOwnConditions(t *testing.T) {
	const onlyConfig = "namespaceResourceWhitelist: [{group: '', kind: ConfigMap}]"
	awsNode := serviceAccount(account("kube-system", "aws-node"), nil) // only EKS has it
	for _, tt := range []struct {
		name string
		more option
		want bool
	}{
		{"control of the namespace", appProject("p", to("shop"), "sourceNamespaces: [team]"), true},
		{"ConfigMaps alone, on EKS", appProject("p", to("shop"), onlyConfig, "sourceNamespaces: [team]"), false},
		{"those of kube-system, on another cluster", appProject("p", to("kube-system"), onlyConfig, "sourceNamespaces: [team]"), false},
	} {
		opts := []option{appProject("default", noKinds), tt.more, podSecurity(true, "shop"), grantIn("team", agent, newApplications), serviceAccount(theFlux, nil), fluxAs(theFlux, forReleases())}
		if strings.HasSuffix(tt.name, "on EKS") {
			opts = append(opts, awsNode)
		}
		report := mustPaths(t, everybodyWaits(opts...), nil, PathOptions{From: &agent, Goal: theFlux.Namespace + "/" + theFlux.Name})
		if got := len(report.Paths) == 1; got != tt.want {
			t.Errorf("%s: paths = %+v, want one: %t", tt.name, report.Paths, tt.want)
		}
		if len(report.Paths) != 1 || !tt.want {
			continue
		}
		for _, want := range []string{"is set to take Applications from there", "can write a HelmRelease there"} {
			if note := report.Paths[0].Steps[0].Note; !strings.Contains(note, want) {
				t.Errorf("%s: note = %q, want %q in it", tt.name, note, want)
			}
		}
	}
}

// Beyond the limit on keys nothing is hidden either.
func TestArgoCD_CountsAsOpenBeyondTheLimit(t *testing.T) {
	a := &argoCD{projects: []*kube.AppProject{{}}, isDefaultKnown: true, keysLeft: -1}
	for _, isThere := range []bool{true, false} {
		if reach, isKnown := a.from("team", isThere, false); !reach.isAll || !isKnown || !strings.Contains(reach.note, unknownProjectNote) {
			t.Errorf("in the namespace of Argo CD %t: %+v, known %t", isThere, reach, isKnown)
		}
	}
}
