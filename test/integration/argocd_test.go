//go:build integration

package integration

import (
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

const appWriter = `
{apiVersion: v1, kind: Namespace, metadata: {name: apps-argocd}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: controller, namespace: apps-argocd}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: deploy-agent, namespace: apps-argocd}}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: apps-argocd}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}, subjects: [{kind: ServiceAccount, name: controller, namespace: apps-argocd}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: apps, namespace: apps-argocd}, rules: [{apiGroups: [argoproj.io], resources: [applications], verbs: [create]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: apps, namespace: apps-argocd}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: apps}, subjects: [{kind: ServiceAccount, name: deploy-agent, namespace: apps-argocd}]}
`

const appController = `
{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: controller, namespace: apps-argocd}, spec: {serviceName: a, selector: {matchLabels: {a: b}}, template: {metadata: {labels: {a: b}}, spec: {serviceAccountName: controller, containers: [{name: c, image: quay.io/argoproj/argocd:v3.6.7, args: [/usr/local/bin/argocd-application-controller]}]}}}}
`

func TestPaths_AnApplicationInARealCluster(t *testing.T) {
	createForThisTest(t, appWriter)
	const warning = "the input has no running Argo CD controller"
	ask := func() *audit.PathReport {
		t.Helper()
		report := decode[audit.PathReport](t, runAs(t, volumeListers, "paths", "apps-argocd/deploy-agent", "--to", "cluster-admin", "-o", "json"))
		return &report
	}
	if report := ask(); len(report.Paths) != 0 || !strings.Contains(strings.Join(report.Warnings, "\n"), warning) {
		t.Errorf("without a controller: paths = %+v, warnings = %q", report.Paths, report.Warnings)
	}
	createForThisTest(t, appController)
	report := ask()
	if len(report.Paths) != 1 || len(report.Paths[0].Steps) != 2 || report.Paths[0].Steps[0].Kind != "argocd-app" || report.Paths[0].Steps[0].To != "ServiceAccount/apps-argocd/controller" {
		t.Errorf("with a controller: paths = %+v", report.Paths)
	}
	if strings.Contains(strings.Join(report.Warnings, "\n"), warning) {
		t.Errorf("with a controller: warnings = %q", report.Warnings)
	}
}
