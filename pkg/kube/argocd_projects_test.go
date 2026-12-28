package kube

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"sigs.k8s.io/yaml"
)

func project(t *testing.T, spec string) AppProject {
	t.Helper()
	raw, err := yaml.YAMLToJSON([]byte("{metadata: {name: p, namespace: argocd}, spec: {" + spec + "}}"))
	if err != nil {
		t.Fatal(err)
	}
	return NewAppProject(raw)
}

const here = "server: 'https://kubernetes.default.svc'"

// The rules are those of isDestinationMatched in Argo CD. What cannot be known here counts as allowed.
func TestAppProject_DeploysTo(t *testing.T) {
	for destinations, want := range map[string]struct {
		here   bool
		shop   bool
		system bool
	}{
		"{" + here + ", namespace: shop}":                                                                      {true, true, false},
		"{" + here + ", namespace: '*'}":                                                                       {true, true, true},
		"{" + here + ", namespace: 'sh*'}":                                                                     {true, true, false},
		"{" + here + ", namespace: 'sho?'}":                                                                    {true, true, false},
		"{server: '*', namespace: '*'}":                                                                        {true, true, true},
		"{server: 'https://*', namespace: shop}":                                                               {true, true, false},
		"{server: 'https://prod.example.com', namespace: '*'}":                                                 {false, false, false},
		"{name: in-cluster, namespace: shop}":                                                                  {true, true, false},
		"{name: prod, namespace: shop}":                                                                        {true, true, false}, // the name of this cluster can be changed
		"{server: 'https://prod.example.com', name: prod, namespace: shop}":                                    {false, false, false},
		"{server: 'https://prod.example.com', name: in-cluster, namespace: shop}":                              {true, true, false},
		"{" + here + ", namespace: '!kube-system'}":                                                            {true, true, false},
		"{" + here + ", namespace: '*'}, {" + here + ", namespace: '!kube-system'}":                            {true, true, false},
		"{" + here + ", namespace: '!kube-*'}, {" + here + ", namespace: '*'}":                                 {true, true, false},
		"{server: '*', namespace: '*'}, {server: '!https://kubernetes.default.svc', namespace: '*'}":           {false, false, false},
		"{server: '!https://kubernetes.default.svc', namespace: '*'}":                                          {false, false, false},
		"{server: '!https://prod.example.com', namespace: '*'}":                                                {true, true, true},
		"{server: '*', namespace: '*'}, {name: prod, namespace: '!shop'}":                                      {true, true, true},   // whether that is this cluster is not known
		"{" + here + ", namespace: '{shop,web}'}":                                                              {true, true, true},   // not read, so it may match
		"{" + here + ", namespace: '*'}, {" + here + ", namespace: '!{shop,web}'}":                             {true, true, true},   // not read, so it may forbid nothing
		"{" + here + ", namespace: '*'}, {server: '!https://kubernetes.default.svc', namespace: '{shop,web}'}": {true, true, true},   // not read, so it may exclude nothing
		"{" + here + ", namespace: '!!shop'}":                                                                  {true, true, true},   // for Argo CD the second one is a part of the name
		"{" + here + "}":                                                                                       {true, false, false}, // for kinds without a namespace
		"":                                                                                                     {false, false, false},
	} {
		p := project(t, "destinations: ["+destinations+"]")
		if p.DeploysHere() != want.here || p.DeploysTo("shop") != want.shop || p.DeploysTo("kube-system") != want.system {
			t.Errorf("%s: here %t, shop %t, kube-system %t, want %+v", destinations, p.DeploysHere(), p.DeploysTo("shop"), p.DeploysTo("kube-system"), want)
		}
	}
}

func TestAppProject_Allows(t *testing.T) {
	for spec, want := range map[string]Kinds{
		"": {Bindings: true, Pods: true, ConfigMaps: true, Claims: true, Any: true},
		"namespaceResourceBlacklist: [{group: '*', kind: '*'}]":                                                                    {},
		"namespaceResourceWhitelist: []":                                                                                           {},
		"namespaceResourceBlacklist: [{group: '', kind: ResourceQuota}]":                                                           {Bindings: true, Pods: true, ConfigMaps: true, Claims: true, Any: true},
		"namespaceResourceBlacklist: [{group: rbac.authorization.k8s.io, kind: '*'}]":                                              {Pods: true, ConfigMaps: true, Claims: true, Any: true},
		"namespaceResourceBlacklist: [{group: rbac.authorization.k8s.io, kind: RoleBinding}]":                                      {Bindings: true, Pods: true, ConfigMaps: true, Claims: true, Any: true}, // a Role can be changed
		"namespaceResourceBlacklist: [{group: rbac.authorization.k8s.io, kind: 'Role*'}]":                                          {Pods: true, ConfigMaps: true, Claims: true, Any: true},
		"namespaceResourceWhitelist: [{group: apps, kind: Deployment}]":                                                            {Pods: true, Any: true},
		"namespaceResourceWhitelist: [{group: '*', kind: '*'}]":                                                                    {Bindings: true, Pods: true, ConfigMaps: true, Claims: true, Any: true},
		"namespaceResourceWhitelist: [{group: '*', kind: Deployment}]":                                                             {Pods: true, Any: true},
		"namespaceResourceWhitelist: [{group: '', kind: ConfigMap}, {group: networking.k8s.io, kind: Ingress}]":                    {ConfigMaps: true, Any: true},
		"namespaceResourceWhitelist: [{group: '', kind: Pod}], namespaceResourceBlacklist: [{group: '', kind: Pod}]":               {},
		"namespaceResourceWhitelist: [{group: example.com, kind: Runner}]":                                                         {Pods: true, Any: true}, // its controller may start pods
		"namespaceResourceWhitelist: [{group: rbac.authorization.k8s.io, kind: RoleBinding}]":                                      {Bindings: true, Any: true},
		"clusterResourceWhitelist: [{group: '*', kind: '*'}]":                                                                      {Cluster: true, Namespaces: true, Bindings: true, Pods: true, ConfigMaps: true, Claims: true, Any: true},
		"clusterResourceWhitelist: [{group: '', kind: Namespace}]":                                                                 {Namespaces: true, Bindings: true, Pods: true, ConfigMaps: true, Claims: true, Any: true},
		"clusterResourceWhitelist: [{group: '', kind: Namespace, name: 'shop-*'}]":                                                 {Namespaces: true, Bindings: true, Pods: true, ConfigMaps: true, Claims: true, Any: true},
		"clusterResourceWhitelist: [{group: apps, kind: Deployment}]":                                                              {Bindings: true, Pods: true, ConfigMaps: true, Claims: true, Any: true}, // has a namespace, so this list does not count for it
		"clusterResourceWhitelist: [{group: rbac.authorization.k8s.io, kind: ClusterRole}]":                                        {Cluster: true, Bindings: true, Pods: true, ConfigMaps: true, Claims: true, Any: true},
		"clusterResourceWhitelist: [{group: '*', kind: '*'}], clusterResourceBlacklist: [{group: '*', kind: '*'}]":                 {Bindings: true, Pods: true, ConfigMaps: true, Claims: true, Any: true},
		"clusterResourceWhitelist: [{group: '*', kind: '*'}], clusterResourceBlacklist: [{group: '*', kind: '*', name: 'admin*'}]": {Cluster: true, Namespaces: true, Bindings: true, Pods: true, ConfigMaps: true, Claims: true, Any: true},
		"clusterResourceWhitelist: [{group: '*', kind: '*'}], clusterResourceBlacklist: [{group: '', kind: Node}]":                 {Cluster: true, Namespaces: true, Bindings: true, Pods: true, ConfigMaps: true, Claims: true, Any: true},
	} {
		p := project(t, spec)
		if got := p.Allows(); got != want {
			t.Errorf("%s: %+v, want %+v", spec, got, want)
		}
	}
}

// A manifest may name a namespace that nothing else in the input is about.
func TestAppProject_Namespaces(t *testing.T) {
	p := project(t, "destinations: [{"+here+", namespace: shop}, {"+here+", namespace: 'web-*'}, {"+here+", namespace: '!web'}, {"+here+"}, {name: x, namespace: ops}]")
	if got, hasPatterns := p.Namespaces(); !slices.Equal(got, []string{"shop", "ops"}) || !hasPatterns {
		t.Errorf("%q, patterns %t, want shop and ops, and patterns", got, hasPatterns)
	}
	remote := project(t, "destinations: [{"+here+", namespace: shop}, {server: 'https://prod.example.com', namespace: '*'}, {server: 'https://prod.example.com', namespace: web}]")
	if got, hasPatterns := remote.Namespaces(); !slices.Equal(got, []string{"shop"}) || hasPatterns {
		t.Errorf("%q, patterns %t, want shop alone", got, hasPatterns)
	}
}

// Argo CD matches the denied patterns against the kind of an object, and not against the star of the allowed kinds.
func TestAppProject_APatternDeniesOnlyTheKindsItMatches(t *testing.T) {
	for _, denied := range []string{"{group: '?', kind: '*'}", "{group: '*', kind: '?'}", "{group: '?*', kind: '*'}", "{group: '[*]', kind: '*'}", "{group: '*', kind: '\\*'}"} {
		p := project(t, "clusterResourceWhitelist: [{group: '*', kind: '*'}], clusterResourceBlacklist: ["+denied+"], namespaceResourceBlacklist: ["+denied+"]")
		if got := p.Allows(); !got.Cluster || !got.Pods {
			t.Errorf("%s: %+v, want the cluster and pods", denied, got)
		}
	}
}

// Lists that take too long to compare forbid nothing.
func TestAppProject_TooManyKindsForbidNothing(t *testing.T) {
	kinds := make([]string, 0, 2000)
	for i := range cap(kinds) {
		kinds = append(kinds, fmt.Sprintf("{group: example.com, kind: K%d}", i))
	}
	list := strings.Join(kinds, ", ")
	many := project(t, "namespaceResourceWhitelist: ["+list+"], namespaceResourceBlacklist: ["+list+"]")
	if got := many.Allows(); !got.Pods {
		t.Errorf("%+v, want pods", got)
	}
	long := project(t, "namespaceResourceWhitelist: [{group: "+strings.Repeat("a", 4000)+", kind: K}], namespaceResourceBlacklist: [{group: '*"+strings.Repeat("a", 2000)+"', kind: K}]")
	if got := long.Allows(); !got.Pods {
		t.Errorf("a long pattern: %+v, want pods", got)
	}
	list = strings.Join(kinds[:20], ", ")
	few := project(t, "namespaceResourceWhitelist: ["+list+"], namespaceResourceBlacklist: ["+list+"]")
	if got := few.Allows(); got != (Kinds{}) {
		t.Errorf("%+v, want nothing", got)
	}
}

func TestAppProject_AllowsResource(t *testing.T) {
	for _, tt := range []struct {
		spec, group, resource string
		isCluster, want       bool
	}{
		{"", "", "configmaps", false, true},
		{"", "", "namespaces", true, false},
		{"namespaceResourceWhitelist: [{group: '', kind: ConfigMap}]", "", "configmaps", false, true},
		{"namespaceResourceWhitelist: [{group: '', kind: ConfigMap}]", "", "secrets", false, false},
		{"namespaceResourceWhitelist: [{group: networking.k8s.io, kind: '*'}]", "networking.k8s.io", "networkpolicies", false, true},
		{"namespaceResourceWhitelist: [{group: networking.k8s.io, kind: NetworkPolicy}]", "networking.k8s.io", "networkpolicies", false, true},
		{"namespaceResourceWhitelist: [{group: networking.k8s.io, kind: 'Net*'}]", "networking.k8s.io", "ingresses", false, true}, // a pattern is not compared
		{"namespaceResourceBlacklist: [{group: '', kind: Secret}]", "", "secrets", false, false},
		{"namespaceResourceBlacklist: [{group: '', kind: 'S*'}]", "", "secrets", false, true},
		{"namespaceResourceBlacklist: [{group: '*', kind: '*'}]", "", "secrets", false, false},
		{"namespaceResourceWhitelist: [{group: gateway.networking.k8s.io, kind: Gateway}]", "gateway.networking.k8s.io", "gateways", false, true},
		{"namespaceResourceWhitelist: [{group: gateway.networking.k8s.io, kind: Gateway}]", "gateway.networking.k8s.io", "httproutes", false, false},
		{"namespaceResourceWhitelist: [{group: '', kind: Endpoints}]", "", "endpoints", false, true},
		{"namespaceResourceWhitelist: [{group: '', kind: Service}]", "", "serviceaccounts", false, false},
		{"namespaceResourceWhitelist: [{group: example.com, kind: Index}]", "example.com", "indices", false, true}, // a plural that its author chose
		{"namespaceResourceBlacklist: [{group: example.com, kind: Index}]", "example.com", "indices", false, true},
		{"namespaceResourceBlacklist: [{group: example.com, kind: Index}]", "example.com", "indexes", false, false},
		{"namespaceResourceWhitelist: [{group: example.com, kind: Person}]", "example.com", "people", false, true},
		{"namespaceResourceWhitelist: [{group: example.com}]", "example.com", "people", false, false}, // no object has an empty kind
		{"namespaceResourceWhitelist: [{group: example.com}]", "example.com", "s", false, false},
		{"clusterResourceWhitelist: [{group: storage.k8s.io, kind: StorageClass}]", "storage.k8s.io", "storageclasses", true, true},
		{"clusterResourceWhitelist: [{group: '*', kind: '*'}], clusterResourceBlacklist: [{group: '', kind: Node, name: a}]", "", "nodes", true, true},
	} {
		p := project(t, tt.spec)
		if got := p.AllowsResource(tt.group, tt.resource, tt.isCluster); got != tt.want {
			t.Errorf("%s: %s.%s = %t, want %t", tt.spec, tt.resource, tt.group, got, tt.want)
		}
	}
}

func TestAppProject_TakesFrom(t *testing.T) {
	for namespaces, want := range map[string]bool{
		"": false, "shop": true, "web": false, "'sh*'": true, "'*'": true, "web, shop": true,
		"'/^sh.p$/'": true, "'/^web/'": false, "'/ho/'": true,
		"'/^(?!web).*$/'": true, // Go cannot read it, Argo CD can
		"'{shop,web}'":    true,
		"'/^" + strings.Repeat("x?", 200) + "$/'": true, // too long to be read
	} {
		p := project(t, "sourceNamespaces: ["+namespaces+"]")
		if got := p.TakesFrom("shop"); got != want {
			t.Errorf("[%s]: %t, want %t", namespaces, got, want)
		}
	}
}

func TestAppProject_AllowsAnySource(t *testing.T) {
	for repos, want := range map[string]bool{"": false, "'*'": true, "'https://github.com/example/*'": false, "'https://a/b', '*'": true, "'*', '!https://a/b'": true} {
		p := project(t, "sourceRepos: ["+repos+"]")
		if got := p.AllowsAnySource(); got != want {
			t.Errorf("[%s]: %t, want %t", repos, got, want)
		}
	}
}

// What cannot be read forbids nothing.
func TestAppProject_AllowsAllIfItCannotBeRead(t *testing.T) {
	for _, raw := range []string{`{"metadata": {"name": "p"}, "spec": {"destinations": "none"}}`, `{"metadata": {"name": "p"}, "spec": 1}`} {
		p := NewAppProject([]byte(raw))
		if p.Name != "p" || !p.DeploysTo("kube-system") || !p.Allows().Cluster || !p.TakesFrom("shop") {
			t.Errorf("%s: %+v, want one that allows everything", raw, p)
		}
	}
	// The API server drops a field in the wrong case, so it limits nothing.
	if p := NewAppProject([]byte(`{"metadata": {"name": "p"}, "spec": {"namespaceresourcewhitelist": []}}`)); !p.Allows().Pods {
		t.Error("a field in the wrong case counts")
	}
}

const controllerManifest = `{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: c, namespace: argocd}, spec: {template: {spec: {containers: [{name: c, args: [argocd-application-controller]}]}}}}`

func argoCDStatefulSet() *appsv1.StatefulSet {
	return &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "argocd"}, Spec: appsv1.StatefulSetSpec{
		Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Args: []string{"argocd-application-controller"}}}}},
	}}
}

func finishedArgoCD() *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "old", Namespace: "argocd"}, Spec: argoCDStatefulSet().Spec.Template.Spec, Status: corev1.PodStatus{Phase: corev1.PodSucceeded}}
}

func names(projects []AppProject) []string {
	found := make([]string, 0, len(projects))
	for i := range projects {
		found = append(found, projects[i].Namespace+"/"+projects[i].Name)
	}
	slices.Sort(found)
	return found
}

func TestLoadFiles_ReadsProjects(t *testing.T) {
	manifest := controllerManifest + `
---
{apiVersion: argoproj.io/v1alpha1, kind: AppProject, metadata: {name: a, namespace: argocd}}
---
{apiVersion: argoproj.io/v1alpha1, kind: AppProjectList, items: [{metadata: {name: b}}]}
---
{apiVersion: other.io/v1, kind: AppProject, metadata: {name: c, namespace: argocd}}
`
	snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "tools")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := names(snap.AppProjects), []string{"/b", "argocd/a"}; !slices.Equal(got, want) {
		t.Errorf("projects = %q, want %q: nobody says where b belongs", got, want)
	}
}

func liveProject(namespace, name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1", "kind": "AppProject", "metadata": map[string]any{"namespace": namespace, "name": name},
		"spec": map[string]any{"destinations": []any{map[string]any{"server": "https://kubernetes.default.svc", "namespace": "shop"}}},
	}}
}

func projectClient(objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := map[schema.GroupVersionResource]string{appProjects: "AppProjectList"}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds, objects...)
}

// Only a cluster with a controller of Argo CD is asked for projects, so nobody else needs the permission.
func TestLoadLive_ReadsProjectsWhereArgoCDRuns(t *testing.T) {
	refuse := func(err error) func(*dynamicfake.FakeDynamicClient) {
		return func(c *dynamicfake.FakeDynamicClient) {
			c.PrependReactor("list", "appprojects", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, err })
		}
	}
	forbidden := apierrors.NewForbidden(appProjects.GroupResource(), "", nil)
	for _, tt := range []struct {
		name      string
		hasArgoCD bool
		refuse    func(*dynamicfake.FakeDynamicClient)
		want      []string
		isRead    bool
		warns     bool
	}{
		{"with a controller", true, nil, []string{"argocd/p"}, true, false},
		{"with one that has finished", false, refuse(forbidden), nil, false, false},
		{"without the permission", true, refuse(forbidden), nil, false, true},
		{"without the type", true, refuse(apierrors.NewNotFound(appProjects.GroupResource(), "")), nil, false, false},
	} {
		core, client := fake.NewClientset(finishedArgoCD()), projectClient(liveProject("argocd", "p"))
		if tt.hasArgoCD {
			core = fake.NewClientset(argoCDStatefulSet())
		}
		if tt.refuse != nil {
			tt.refuse(client)
		}
		snap, err := LoadLive(context.Background(), core, LiveOptions{AppProjects: client})
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got := names(snap.AppProjects); !slices.Equal(got, tt.want) && len(got)+len(tt.want) > 0 {
			t.Errorf("%s: projects = %q, want %q", tt.name, got, tt.want)
		}
		if tt.isRead != (snap.AppProjects != nil) {
			t.Errorf("%s: read = %t, want %t", tt.name, snap.AppProjects != nil, tt.isRead)
		}
		if warnings := strings.Join(snap.Warnings, "\n"); tt.warns != strings.Contains(warnings, "appprojects.argoproj.io") {
			t.Errorf("%s: warnings = %q, want one about projects: %t", tt.name, warnings, tt.warns)
		}
		if tt.isRead && (snap.AppProjects[0].DeploysTo("kube-system") || !snap.AppProjects[0].DeploysTo("shop")) {
			t.Errorf("%s: the destinations are not read: %+v", tt.name, snap.AppProjects[0])
		}
	}
}

func TestSnapshotWith_Projects(t *testing.T) {
	load := func(manifests ...string) *Snapshot {
		t.Helper()
		snap, err := LoadFiles([]string{"-"}, strings.NewReader(strings.Join(append(manifests, controllerManifest), "\n---\n")), "")
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	of := func(name, namespace string) string {
		return "{apiVersion: argoproj.io/v1alpha1, kind: AppProject, metadata: {name: " + name + ", namespace: argocd}, spec: {destinations: [{" + here + ", namespace: " + namespace + "}]}}"
	}
	allowed := func(snap *Snapshot) []string {
		var found []string
		for _, namespace := range []string{"shop", "web", "kube-system"} {
			if slices.ContainsFunc(snap.AppProjects, func(p AppProject) bool { return p.DeploysTo(namespace) }) {
				found = append(found, namespace)
			}
		}
		return found
	}
	notRead := load()
	notRead.Offline = false
	for _, tt := range []struct {
		name        string
		before      *Snapshot
		change      string
		after, both []string
	}{
		{"a project takes the place of the old one", load(of("default", "shop")), of("default", "web"), []string{"web"}, []string{"shop", "web"}},
		{"a new one", load(of("default", "shop")), of("p", "web"), []string{"shop", "web"}, []string{"shop", "web"}},
		{"the first default, which was there with everything", load(of("p", "shop")), of("default", "web"), []string{"shop", "web"}, []string{"shop", "web", "kube-system"}},
		{"one without a namespace, next to that of the cluster", load(of("p", "shop")), strings.Replace(of("p", "web"), ", namespace: argocd", "", 1), []string{"shop", "web"}, []string{"shop", "web"}},
		{"a default without a namespace, for that of the cluster", load(of("default", "shop")), strings.Replace(of("default", "web"), ", namespace: argocd", "", 1), []string{"shop", "web"}, []string{"shop", "web"}},
		{"the default of the cluster, for one without a namespace", load(strings.Replace(of("default", "shop"), ", namespace: argocd", "", 1)), of("default", "web"), []string{"shop", "web"}, []string{"shop", "web"}},
		{"a default elsewhere", load(of("default", "shop")), strings.Replace(of("default", "web"), "namespace: argocd", "namespace: other", 1), []string{"shop", "web"}, []string{"shop", "web", "kube-system"}},
		{"a cluster that did not say its projects", notRead, of("default", "web"), nil, nil},
	} {
		after, both, err := tt.before.With([]string{"-"}, strings.NewReader(tt.change), "default")
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got := allowed(after); !slices.Equal(got, tt.after) {
			t.Errorf("%s: after = %q, want %q", tt.name, got, tt.after)
		}
		if got := allowed(both); !slices.Equal(got, tt.both) {
			t.Errorf("%s: both = %q, want %q", tt.name, got, tt.both)
		}
	}
}
