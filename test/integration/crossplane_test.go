//go:build integration

package integration

import (
	"strings"
	"testing"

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
