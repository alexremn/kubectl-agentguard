//go:build integration

package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

const crossplaneWriters = `
{apiVersion: v1, kind: Namespace, metadata: {name: apps-crossplane}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: crossplane, namespace: apps-crossplane}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: provider-kubernetes-1, namespace: apps-crossplane}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: object-agent, namespace: apps-crossplane}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: compose-agent, namespace: apps-crossplane}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: package-agent, namespace: apps-crossplane}}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: apps-crossplane-reader}, rules: [{apiGroups: [""], resources: [secrets], verbs: [get, list, watch]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: apps-crossplane-reader}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: apps-crossplane-reader}, subjects: [{kind: ServiceAccount, name: crossplane, namespace: apps-crossplane}, {kind: ServiceAccount, name: provider-kubernetes-1, namespace: apps-crossplane}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: object-agent, namespace: apps-crossplane}, rules: [{apiGroups: [kubernetes.m.crossplane.io], resources: [objects], verbs: [create]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: object-agent, namespace: apps-crossplane}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: object-agent}, subjects: [{kind: ServiceAccount, name: object-agent, namespace: apps-crossplane}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: apps-crossplane-compose}, rules: [{apiGroups: [apiextensions.crossplane.io], resources: [compositions], verbs: [create]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: apps-crossplane-compose}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: apps-crossplane-compose}, subjects: [{kind: ServiceAccount, name: compose-agent, namespace: apps-crossplane}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: apps-crossplane-package}, rules: [{apiGroups: [pkg.crossplane.io], resources: [providers], verbs: [create]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: apps-crossplane-package}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: apps-crossplane-package}, subjects: [{kind: ServiceAccount, name: package-agent, namespace: apps-crossplane}]}
`

// crossplaneDeployments are Crossplane as its Helm chart writes it, and a provider as Crossplane does.
const crossplaneDeployments = `
{apiVersion: apps/v1, kind: Deployment, metadata: {name: crossplane, namespace: apps-crossplane}, spec: {selector: {matchLabels: {app: crossplane}}, template: {metadata: {labels: {app: crossplane}}, spec: {serviceAccountName: crossplane, containers: [{name: crossplane, image: "xpkg.crossplane.io/crossplane/crossplane:v2.5.0", args: [core, start]}]}}}}
---
{apiVersion: apps/v1, kind: Deployment, metadata: {name: provider-kubernetes-1, namespace: apps-crossplane}, spec: {selector: {matchLabels: {pkg.crossplane.io/provider: provider-kubernetes}}, template: {metadata: {labels: {pkg.crossplane.io/provider: provider-kubernetes, pkg.crossplane.io/revision: provider-kubernetes-1}}, spec: {serviceAccountName: provider-kubernetes-1, containers: [{name: package-runtime, image: "xpkg.crossplane.io/crossplane-contrib/provider-kubernetes:v1.5.0"}]}}}}
`

func TestPaths_CrossplaneInARealCluster(t *testing.T) {
	createForThisTest(t, crossplaneWriters)
	steps := map[string]string{"object-agent": "crossplane-object", "compose-agent": "crossplane-compose", "package-agent": "crossplane-package"}
	ask := func(agent string) (*audit.PathReport, bool) {
		t.Helper()
		report := decode[audit.PathReport](t, runAs(t, volumeListers, "paths", "apps-crossplane/"+agent, "--to", "secrets", "-o", "json"))
		return &report, strings.Contains(strings.Join(report.Warnings, "\n"), "of Crossplane where the input has no running controller")
	}
	for agent := range steps {
		// One warning names all of them, so the types tell whether each one is in it.
		report, _ := ask(agent)
		warnings := strings.Join(report.Warnings, "\n")
		if len(report.Paths) != 0 || !strings.Contains(warnings, "can write Compositions or Objects or Providers of Crossplane") {
			t.Errorf("%s without Crossplane: paths = %+v, warnings = %q", agent, report.Paths, report.Warnings)
		}
	}
	createForThisTest(t, crossplaneDeployments)
	for agent, kind := range steps {
		if report, hasWarning := ask(agent); len(report.Paths) != 1 || len(report.Paths[0].Steps) != 2 || report.Paths[0].Steps[0].Kind != kind || hasWarning {
			t.Errorf("%s: paths = %+v, warnings = %q", agent, report.Paths, report.Warnings)
		}
	}
}

// providerConfigTypes are the two kinds of provider-kubernetes for Objects with a namespace.
const providerConfigTypes = `
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: providerconfigs.kubernetes.m.crossplane.io}
spec:
  group: kubernetes.m.crossplane.io
  scope: Namespaced
  names: {plural: providerconfigs, singular: providerconfig, kind: ProviderConfig}
  versions: [{name: v1alpha1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: clusterproviderconfigs.kubernetes.m.crossplane.io}
spec:
  group: kubernetes.m.crossplane.io
  scope: Cluster
  names: {plural: clusterproviderconfigs, singular: clusterproviderconfig, kind: ClusterProviderConfig}
  versions: [{name: v1alpha1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
`

const kubeconfigProviderConfig = `
{apiVersion: kubernetes.m.crossplane.io/v1alpha1, kind: ProviderConfig, metadata: {name: remote, namespace: configs-crossplane}, spec: {credentials: {source: Secret, secretRef: {namespace: configs-crossplane, name: remote, key: kubeconfig}}}}
`

const ownProviderConfig = `
{apiVersion: kubernetes.m.crossplane.io/v1alpha1, kind: ClusterProviderConfig, metadata: {name: configs-crossplane-own}, spec: {credentials: {source: InjectedIdentity}}}
`

const collectionWriter = `
{apiVersion: v1, kind: ServiceAccount, metadata: {name: collection-agent, namespace: configs-crossplane}}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: collection-agent, namespace: configs-crossplane}, rules: [{apiGroups: [kubernetes.m.crossplane.io], resources: [observedobjectcollections], verbs: [create]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: collection-agent, namespace: configs-crossplane}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: collection-agent}, subjects: [{kind: ServiceAccount, name: collection-agent, namespace: configs-crossplane}]}
`

// The ProviderConfigs decide only for somebody who may read them, and only where the cluster has their kinds.
func TestPaths_TheProviderConfigsOfCrossplaneInARealCluster(t *testing.T) {
	in := func(manifest string) string {
		return strings.ReplaceAll(manifest, "apps-crossplane", "configs-crossplane")
	} // a namespace never goes away here
	createForThisTest(t, in(crossplaneWriters))
	createForThisTest(t, in(crossplaneDeployments))
	createForThisTest(t, collectionWriter)
	askFor := func(group, account string) (paths []audit.Path, warnings string) {
		t.Helper()
		report := decode[audit.PathReport](t, runAs(t, group, "paths", "configs-crossplane/"+account, "--to", "secrets", "-o", "json"))
		return report.Paths, strings.Join(report.Warnings, "\n")
	}
	ask := func(group string) ([]audit.Path, string) { return askFor(group, "object-agent") }
	const cannotList = "cannot list providerconfigs.kubernetes.crossplane.io, clusterproviderconfigs.kubernetes.m.crossplane.io"
	if paths, warnings := ask(volumeListers); len(paths) != 1 || strings.Contains(warnings, "ProviderConfig") {
		t.Errorf("without the kinds: paths = %+v, warnings %q, want the path as without ProviderConfigs", paths, warnings)
	}
	createForThisTest(t, providerConfigTypes)
	for _, kind := range []string{"ProviderConfigList", "ClusterProviderConfigList"} {
		served := &unstructured.UnstructuredList{}
		served.SetAPIVersion("kubernetes.m.crossplane.io/v1alpha1")
		served.SetKind(kind)
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			err := admin.List(context.Background(), served)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal(err)
			}
		}
	}
	if paths, warnings := ask(volumeListers); len(paths) != 0 || strings.Contains(warnings, "ProviderConfig") {
		t.Errorf("without a ProviderConfig: paths = %+v, warnings %q, want neither", paths, warnings)
	}
	if paths, warnings := ask(listers); len(paths) != 1 || !strings.Contains(warnings, cannotList) {
		t.Errorf("without the permission: paths = %+v, warnings %q, want a path and a warning", paths, warnings)
	}
	// An ObservedObjectCollection only makes the provider list, so it leads on only with the login of the provider.
	const lists = "the provider lists what an ObservedObjectCollection names, with its own permissions, as the ClusterProviderConfig configs-crossplane-own says, and keeps what it finds in Objects"
	for _, tt := range []struct{ name, config, want, wantOfList string }{
		{"a kubeconfig", kubeconfigProviderConfig, "the provider reads what an Object refers to with its own permissions; what it describes is made with the login of the ProviderConfig configs-crossplane/remote, which is another one", ""},
		{"the login of the provider", ownProviderConfig, "with its own permissions, as the ClusterProviderConfig configs-crossplane-own says", lists},
	} {
		createForThisTest(t, tt.config)
		paths, warnings := ask(volumeListers)
		if len(paths) != 1 || paths[0].Steps[0].Kind != "crossplane-object" || !strings.Contains(paths[0].Steps[0].Note, tt.want) || strings.Contains(warnings, "ProviderConfig") {
			t.Errorf("with %s: paths = %+v, warnings %q, want a path with %q and no warning", tt.name, paths, warnings, tt.want)
		}
		paths, _ = askFor(volumeListers, "collection-agent")
		if hasPath := len(paths) == 1 && strings.Contains(paths[0].Steps[0].Note, tt.wantOfList); hasPath != (tt.wantOfList != "") || len(paths) > 1 {
			t.Errorf("a collection with %s: paths = %+v, want one with %q, or none if that is empty", tt.name, paths, tt.wantOfList)
		}
	}
}
