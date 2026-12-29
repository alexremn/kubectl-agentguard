package kube

import (
	"context"
	"fmt"
	"maps"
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
)

// Only InjectedIdentity without an identity of a cloud is the provider's own login. What is unclear counts as that.
func TestProviderConfig_IsOwn(t *testing.T) {
	for spec, want := range map[string]bool{
		`{"credentials": {"source": "InjectedIdentity"}}`:                                                                           true,
		`{"credentials": {"source": "Secret", "secretRef": {"namespace": "xp", "name": "k", "key": "kubeconfig"}}}`:                 false,
		`{"credentials": {"source": "Environment", "env": {"name": "KUBECONFIG"}}}`:                                                 false,
		`{"credentials": {"source": "Filesystem", "fs": {"path": "/k"}}}`:                                                           false,
		`{"credentials": {"source": "None"}}`:                                                                                       false,
		`{"credentials": {"source": "InjectedIdentity"}, "identity": {"type": "GoogleApplicationCredentials", "source": "Secret"}}`: false,
		`{"credentials": {"source": "InjectedIdentity"}, "identity": null}`:                                                         true,
		`{"credentials": {"source": "InjectedIdentity"}, "identity": {}}`:                                                           true, // not one that the API server takes
		`{"credentials": {"source": "InjectedIdentity"}, "identity": false}`:                                                        true,
		`{"credentials": {"source": "InjectedIdentity"}, "identity": {"type": "AWSWebIdentityCredentials"}}`:                        false,
		`{"credentials": {"source": "Later"}}`:                                                                                      true,
		`{"credentials": {"Source": "Secret"}}`:                                                                                     true, // the API server does not read it either
		`{"credentials": {"source": 5}}`:                                                                                            true,
		`{}`:                                                                                                                        true,
	} {
		c := newProviderConfig(&providerConfigGroup{}, ProviderConfigKind, []byte(`{"metadata": {"name": "default", "namespace": "shop"}, "spec": `+spec+`}`))
		if c.IsOwn != want || c.Name != "default" || c.Namespace != "shop" || c.Kind != ProviderConfigKind {
			t.Errorf("%s: %+v, want default in shop with IsOwn %t", spec, c, want)
		}
	}
	if c := newProviderConfig(&providerConfigGroup{}, ProviderConfigKind, []byte(`{"spec": `)); !c.IsOwn {
		t.Errorf("one that cannot be read: %+v, want IsOwn", c)
	}
}

// Whoever writes the Secret with the kubeconfig chooses the login, so its namespace is kept. The provider for Helm reads the Secret
// of a ProviderConfig with a namespace in that namespace, whatever the ProviderConfig names.
func TestLoadFiles_KeepsTheNamespaceOfAKubeconfigSecret(t *testing.T) {
	const inVault = `spec: {credentials: {source: Secret, secretRef: {namespace: vault, name: kube, key: kubeconfig}}}`
	for manifest, want := range map[string]string{
		"{apiVersion: kubernetes.m.crossplane.io/v1alpha1, kind: ProviderConfig, metadata: {name: a, namespace: shop}, " + inVault + "}":                                                                 "vault",
		"{apiVersion: kubernetes.m.crossplane.io/v1alpha1, kind: ClusterProviderConfig, metadata: {name: a}, " + inVault + "}":                                                                           "vault",
		"{apiVersion: kubernetes.crossplane.io/v1alpha1, kind: ProviderConfig, metadata: {name: a}, " + inVault + "}":                                                                                    "vault",
		"{apiVersion: helm.m.crossplane.io/v1beta1, kind: ProviderConfig, metadata: {name: a, namespace: shop}, " + inVault + "}":                                                                        "shop",
		"{apiVersion: helm.m.crossplane.io/v1beta1, kind: ClusterProviderConfig, metadata: {name: a}, " + inVault + "}":                                                                                  "vault",
		"{apiVersion: helm.crossplane.io/v1beta1, kind: ProviderConfig, metadata: {name: a}, " + inVault + "}":                                                                                           "vault",
		"{apiVersion: kubernetes.crossplane.io/v1alpha1, kind: ProviderConfig, metadata: {name: a}, spec: {credentials: {source: Environment, secretRef: {namespace: vault, name: kube, key: k}}}}":      "",
		"{apiVersion: kubernetes.crossplane.io/v1alpha1, kind: ProviderConfig, metadata: {name: a}, spec: {credentials: {source: InjectedIdentity, secretRef: {namespace: vault, name: kube, key: k}}}}": "",
		"{apiVersion: helm.m.crossplane.io/v1beta1, kind: ProviderConfig, metadata: {name: a, namespace: shop}, " + ownLogin + "}":                                                                       "",
	} {
		snap, err := LoadFiles([]string{"-"}, strings.NewReader(controllerManifest+"\n---\n"+manifest), "")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, configs := range snap.ProviderConfigs {
			for _, c := range configs {
				got = append(got, c.SecretNamespace)
			}
		}
		if !slices.Equal(got, []string{want}) {
			t.Errorf("%s: namespaces of the Secret = %q, want %q", manifest, got, want)
		}
	}
}

func TestLoadLive_KeepsTheNamespaceOfAKubeconfigSecret(t *testing.T) {
	config := liveConfig("helm.m.crossplane.io/v1beta1", "ProviderConfig", "shop", "a", "Secret")
	if err := unstructured.SetNestedField(config.Object, "vault", "spec", "credentials", "secretRef", "namespace"); err != nil {
		t.Fatal(err)
	}
	other := liveConfig("kubernetes.m.crossplane.io/v1alpha1", "ProviderConfig", "shop", "a", "Secret")
	if err := unstructured.SetNestedField(other.Object, "vault", "spec", "credentials", "secretRef", "namespace"); err != nil {
		t.Fatal(err)
	}
	providers := []runtime.Object{runningProvider("provider-helm"), runningProvider("provider-kubernetes")}
	snap, err := LoadLive(context.Background(), fake.NewClientset(providers...), LiveOptions{ProviderConfigs: configClient(config, other)})
	if err != nil {
		t.Fatal(err)
	}
	for group, want := range map[string]string{"helm.m.crossplane.io": "shop", "kubernetes.m.crossplane.io": "vault"} {
		if configs := snap.ProviderConfigs[group]; len(configs) != 1 || configs[0].SecretNamespace != want {
			t.Errorf("%s: %+v, want one with its Secret in %s", group, configs, want)
		}
	}
}

func configNames(configs []ProviderConfig) []string {
	found := make([]string, 0, len(configs))
	for _, c := range configs {
		suffix := ""
		if c.IsOwn {
			suffix = " own"
		}
		found = append(found, c.Kind+" "+c.Namespace+"/"+c.Name+suffix)
	}
	return found
}

func configsByGroup(snap *Snapshot) string {
	lines := make([]string, 0, len(snap.ProviderConfigs))
	for _, group := range slices.Sorted(maps.Keys(snap.ProviderConfigs)) {
		lines = append(lines, group+": "+strings.Join(configNames(snap.ProviderConfigs[group]), ", "))
	}
	return strings.Join(lines, "\n")
}

const (
	ownLogin   = "spec: {credentials: {source: InjectedIdentity}}"
	otherLogin = "spec: {credentials: {source: Secret}}"
)

func TestLoadFiles_ReadsProviderConfigs(t *testing.T) {
	manifest := controllerManifest + `
---
{apiVersion: kubernetes.crossplane.io/v1alpha1, kind: ProviderConfig, metadata: {name: default, namespace: ignored}, ` + ownLogin + `}
---
{apiVersion: kubernetes.m.crossplane.io/v1alpha1, kind: ProviderConfig, metadata: {name: b, namespace: shop}, ` + otherLogin + `}
---
{apiVersion: kubernetes.m.crossplane.io/v1alpha1, kind: ProviderConfig, metadata: {name: a}, ` + ownLogin + `}
---
{apiVersion: kubernetes.m.crossplane.io/v1alpha1, kind: ClusterProviderConfigList, items: [{metadata: {name: default, namespace: ignored}, ` + otherLogin + `}]}
---
{apiVersion: kubernetes.crossplane.io/v1alpha1, kind: ClusterProviderConfig, metadata: {name: no-such-kind}}
---
{apiVersion: other.io/v1, kind: ProviderConfig, metadata: {name: c}}
---
{apiVersion: aws.upbound.io/v1beta1, kind: ProviderConfig, metadata: {name: default}}
`
	snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "tools")
	if err != nil {
		t.Fatal(err)
	}
	const want = `kubernetes.crossplane.io: ProviderConfig /default own
kubernetes.m.crossplane.io: ClusterProviderConfig /default, ProviderConfig shop/b, ProviderConfig tools/a own`
	if got := configsByGroup(snap); got != want {
		t.Errorf("ProviderConfigs:\n%s\nwant:\n%s\n(those of Helm are not known)", got, want)
	}
}

// Whoever gives one ProviderConfig of a provider is taken to give all of that provider, also those of its other group.
func TestLoadFiles_TakesTheProviderConfigsOfAProviderAsComplete(t *testing.T) {
	manifest := controllerManifest + "\n---\n{apiVersion: helm.m.crossplane.io/v1beta1, kind: ProviderConfig, metadata: {name: a, namespace: shop}, " + ownLogin + "}"
	snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := configsByGroup(snap), "helm.crossplane.io: \nhelm.m.crossplane.io: ProviderConfig shop/a own"; got != want {
		t.Errorf("ProviderConfigs:\n%s\nwant:\n%s", got, want)
	}
	if snap, err = LoadFiles([]string{"-"}, strings.NewReader(controllerManifest), ""); err != nil || snap.ProviderConfigs != nil {
		t.Errorf("without one: %v, %v, want them not known", snap.ProviderConfigs, err)
	}
}

// As for every object with a namespace: kubectl would put it in that of the kubeconfig, which the files do not say.
func TestLoadFiles_WarnsAboutAProviderConfigWithoutItsNamespace(t *testing.T) {
	const warning = "namespaced object has"
	for manifest, want := range map[string]bool{
		"{apiVersion: helm.m.crossplane.io/v1beta1, kind: ProviderConfig, metadata: {name: a}, " + ownLogin + "}":                  true,
		"{apiVersion: helm.m.crossplane.io/v1beta1, kind: ProviderConfig, metadata: {name: a, namespace: shop}, " + ownLogin + "}": false,
		"{apiVersion: helm.m.crossplane.io/v1beta1, kind: ClusterProviderConfig, metadata: {name: a}, " + ownLogin + "}":           false,
		"{apiVersion: helm.crossplane.io/v1beta1, kind: ProviderConfig, metadata: {name: a}, " + ownLogin + "}":                    false,
	} {
		snap, err := LoadFiles([]string{"-"}, strings.NewReader(controllerManifest+"\n---\n"+manifest), "")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(strings.Join(snap.Warnings, "\n"), warning); got != want {
			t.Errorf("%s: warnings = %q, want one about the namespace: %t", manifest, snap.Warnings, want)
		}
	}
}

func TestLoadFiles_PutsAProviderConfigWithoutANamespaceInTheChosenOne(t *testing.T) {
	manifest := controllerManifest + "\n---\n{apiVersion: helm.m.crossplane.io/v1beta1, kind: ProviderConfig, metadata: {name: a}, " + ownLogin + "}"
	snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "shop")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(configNames(snap.ProviderConfigs["helm.m.crossplane.io"]), ", "); got != "ProviderConfig shop/a own" || len(snap.Warnings) != 0 {
		t.Errorf("got %q with warnings %q, want it in shop and no warning", got, snap.Warnings)
	}
}

func TestLoadFiles_RefusesAProviderConfigWithoutAName(t *testing.T) {
	manifest := controllerManifest + "\n---\n{apiVersion: helm.m.crossplane.io/v1beta1, kind: ProviderConfig, metadata: {namespace: shop}, " + otherLogin + "}"
	if _, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), ""); err == nil || !strings.Contains(err.Error(), "ProviderConfig has no metadata.name") {
		t.Errorf("error = %v, want one about the name", err)
	}
}

func liveConfig(apiVersion, kind, namespace, name, source string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": apiVersion, "kind": kind, "metadata": map[string]any{"namespace": namespace, "name": name},
		"spec": map[string]any{"credentials": map[string]any{"source": source}},
	}}
}

func configClient(objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := map[schema.GroupVersionResource]string{}
	for name, group := range providerConfigGroups {
		kinds[schema.GroupVersionResource{Group: name, Version: group.version, Resource: "providerconfigs"}] = "ProviderConfigList"
		kinds[schema.GroupVersionResource{Group: name, Version: group.version, Resource: "clusterproviderconfigs"}] = "ClusterProviderConfigList"
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds, objects...)
}

// runningProvider is as Crossplane starts one.
func runningProvider(name string) *appsv1.Deployment {
	return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "xp"}, Spec: appsv1.DeploymentSpec{
		Template: corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{CrossplaneProviderLabel: name}},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "package-runtime", Image: "registry.example/" + name}}},
		},
	}}
}

// Only a cluster with the provider is asked for its ProviderConfigs, so nobody else needs the permission.
func TestLoadLive_ReadsProviderConfigsWhereTheProviderRuns(t *testing.T) {
	refuse := func(err error, resources ...string) func(*dynamicfake.FakeDynamicClient) {
		return func(c *dynamicfake.FakeDynamicClient) {
			c.PrependReactor("list", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
				gvr := action.GetResource()
				if slices.Contains(resources, gvr.Resource+"."+gvr.Group) {
					return true, nil, err
				}
				return false, nil, nil
			})
		}
	}
	forbidden, missing := apierrors.NewForbidden(schema.GroupResource{}, "", nil), apierrors.NewNotFound(schema.GroupResource{}, "")
	const (
		k8s       = "kubernetes.crossplane.io: ProviderConfig /default own"
		k8sModern = "kubernetes.m.crossplane.io: ClusterProviderConfig /default, ProviderConfig shop/a own"
		helm      = "helm.crossplane.io: \nhelm.m.crossplane.io: ProviderConfig shop/h own"
	)
	kindsOfBoth := []string{
		"providerconfigs.helm.crossplane.io/v1beta1", "clusterproviderconfigs.helm.m.crossplane.io/v1beta1", "providerconfigs.helm.m.crossplane.io/v1beta1",
		"providerconfigs.kubernetes.crossplane.io/v1alpha1", "clusterproviderconfigs.kubernetes.m.crossplane.io/v1alpha1", "providerconfigs.kubernetes.m.crossplane.io/v1alpha1",
	}
	for _, tt := range []struct {
		name      string
		providers []runtime.Object
		refuse    func(*dynamicfake.FakeDynamicClient)
		want      string
		warning   string
	}{
		{"with one provider", []runtime.Object{runningProvider("provider-kubernetes")}, nil, k8s + "\n" + k8sModern, ""},
		{"with both", []runtime.Object{runningProvider("provider-kubernetes"), runningProvider("provider-helm")}, nil, helm + "\n" + k8s + "\n" + k8sModern, ""},
		{"with another provider", []runtime.Object{runningProvider("provider-aws")}, refuse(forbidden, "providerconfigs.kubernetes.crossplane.io"), "", ""},
		{"with one that has finished", []runtime.Object{&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "old", Namespace: "xp", Labels: map[string]string{CrossplaneProviderLabel: "provider-kubernetes"}},
			Spec:       runningProvider("provider-kubernetes").Spec.Template.Spec, Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
		}}, refuse(forbidden, "providerconfigs.kubernetes.crossplane.io"), "", ""},
		{"without the permission for one kind", []runtime.Object{runningProvider("provider-kubernetes")}, refuse(forbidden, "clusterproviderconfigs.kubernetes.m.crossplane.io"), k8s,
			"cannot list clusterproviderconfigs.kubernetes.m.crossplane.io: what the ProviderConfigs of Crossplane say is not known"},
		{"without any permission", []runtime.Object{runningProvider("provider-kubernetes")},
			refuse(forbidden, "providerconfigs.kubernetes.crossplane.io", "providerconfigs.kubernetes.m.crossplane.io", "clusterproviderconfigs.kubernetes.m.crossplane.io"), "",
			"cannot list providerconfigs.kubernetes.crossplane.io, clusterproviderconfigs.kubernetes.m.crossplane.io, providerconfigs.kubernetes.m.crossplane.io: what the ProviderConfigs of Crossplane say is not known"},
		{"with an older provider, without the kinds that have a namespace", []runtime.Object{runningProvider("provider-kubernetes")},
			refuse(missing, "providerconfigs.kubernetes.m.crossplane.io", "clusterproviderconfigs.kubernetes.m.crossplane.io"), k8s, ""},
	} {
		client := configClient(
			liveConfig("kubernetes.crossplane.io/v1alpha1", "ProviderConfig", "", "default", "InjectedIdentity"),
			liveConfig("kubernetes.m.crossplane.io/v1alpha1", "ProviderConfig", "shop", "a", "InjectedIdentity"),
			liveConfig("kubernetes.m.crossplane.io/v1alpha1", "ClusterProviderConfig", "", "default", "Secret"),
			liveConfig("helm.m.crossplane.io/v1beta1", "ProviderConfig", "shop", "h", "InjectedIdentity"),
		)
		if tt.refuse != nil {
			tt.refuse(client)
		}
		var asked []string
		client.PrependReactor("list", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
			gvr := action.GetResource()
			asked = append(asked, gvr.Resource+"."+gvr.Group+"/"+gvr.Version)
			return false, nil, nil
		})
		snap, err := LoadLive(context.Background(), fake.NewClientset(tt.providers...), LiveOptions{ProviderConfigs: client})
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if tt.name == "with both" && !slices.Equal(asked, kindsOfBoth) {
			t.Errorf("%s: asked for %q, want %q", tt.name, asked, kindsOfBoth)
		}
		if got := configsByGroup(snap); got != tt.want {
			t.Errorf("%s: ProviderConfigs:\n%s\nwant:\n%s", tt.name, got, tt.want)
		}
		if got := strings.Join(snap.Warnings, "\n"); got != tt.warning {
			t.Errorf("%s: warnings = %q, want %q", tt.name, got, tt.warning)
		}
	}
}

func TestLoadLive_FailsIfProviderConfigsCannotBeListedForAnotherReason(t *testing.T) {
	client := configClient()
	client.PrependReactor("list", "providerconfigs", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInternalError(fmt.Errorf("down"))
	})
	_, err := LoadLive(context.Background(), fake.NewClientset(runningProvider("provider-helm")), LiveOptions{ProviderConfigs: client})
	if err == nil || !strings.Contains(err.Error(), "cannot list providerconfigs.helm.crossplane.io") {
		t.Errorf("error = %v, want one that names the kind", err)
	}
}

// A change replaces a ProviderConfig of the same kind, namespace and name. Where those of a group are not known, it does not say
// them instead.
func TestSnapshotWith_ProviderConfigs(t *testing.T) {
	config := func(group, kind, name, spec string) string {
		namespace, name, _ := strings.Cut(name, "/")
		if name == "" {
			namespace, name = "shop", namespace
		}
		return "{apiVersion: " + group + "/v1alpha1, kind: " + kind + ", metadata: {name: " + name + ", namespace: " + namespace + "}, " + spec + "}"
	}
	const legacy, modern = "kubernetes.crossplane.io", "kubernetes.m.crossplane.io"
	load := func(manifests ...string) *Snapshot {
		t.Helper()
		snap, err := LoadFiles([]string{"-"}, strings.NewReader(strings.Join(append(manifests, controllerManifest), "\n---\n")), "")
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	for _, tt := range []struct {
		name        string
		before      *Snapshot
		change      string
		after, both string
	}{
		{"a changed one", load(config(modern, "ProviderConfig", "a", otherLogin)), config(modern, "ProviderConfig", "a", ownLogin),
			legacy + ": \n" + modern + ": ProviderConfig shop/a own", legacy + ": \n" + modern + ": ProviderConfig shop/a, ProviderConfig shop/a own"},
		{"a new one of the other kind", load(config(modern, "ProviderConfig", "a", otherLogin)), config(modern, "ClusterProviderConfig", "a", ownLogin),
			legacy + ": \n" + modern + ": ClusterProviderConfig /a own, ProviderConfig shop/a", legacy + ": \n" + modern + ": ClusterProviderConfig /a own, ProviderConfig shop/a"},
		{"a new one of the other group", load(config(modern, "ProviderConfig", "a", otherLogin)), config(legacy, "ProviderConfig", "a", ownLogin),
			legacy + ": ProviderConfig /a own\n" + modern + ": ProviderConfig shop/a", legacy + ": ProviderConfig /a own\n" + modern + ": ProviderConfig shop/a"},
		{"one of the same name in another namespace", load(config(modern, "ProviderConfig", "a", otherLogin)), config(modern, "ProviderConfig", "web/a", ownLogin),
			legacy + ": \n" + modern + ": ProviderConfig shop/a, ProviderConfig web/a own", legacy + ": \n" + modern + ": ProviderConfig shop/a, ProviderConfig web/a own"},
		{"one of another name", load(config(modern, "ProviderConfig", "a", otherLogin)), config(modern, "ProviderConfig", "b", ownLogin),
			legacy + ": \n" + modern + ": ProviderConfig shop/a, ProviderConfig shop/b own", legacy + ": \n" + modern + ": ProviderConfig shop/a, ProviderConfig shop/b own"},
		{"one where they are not known", load(), config(modern, "ProviderConfig", "a", otherLogin), "", ""},
		{"one of another provider", load(config(modern, "ProviderConfig", "a", ownLogin)), config("helm.m.crossplane.io", "ProviderConfig", "h", otherLogin),
			legacy + ": \n" + modern + ": ProviderConfig shop/a own", legacy + ": \n" + modern + ": ProviderConfig shop/a own"},
	} {
		after, both, err := tt.before.With([]string{"-"}, strings.NewReader(tt.change), "")
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got := configsByGroup(after); got != tt.after {
			t.Errorf("%s: after:\n%s\nwant:\n%s", tt.name, got, tt.after)
		}
		if got := configsByGroup(both); got != tt.both {
			t.Errorf("%s: both:\n%s\nwant:\n%s", tt.name, got, tt.both)
		}
	}
}
