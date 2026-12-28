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

const projectType = `
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: appprojects.argoproj.io}
spec:
  group: argoproj.io
  scope: Namespaced
  names: {plural: appprojects, singular: appproject, kind: AppProject}
  versions: [{name: v1alpha1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
`

const closedProject = `
{apiVersion: argoproj.io/v1alpha1, kind: AppProject, metadata: {name: default, namespace: apps-argocd}, spec: {sourceRepos: [], destinations: [], namespaceResourceBlacklist: [{group: "*", kind: "*"}]}}
`

const wideProject = `
{apiVersion: argoproj.io/v1alpha1, kind: AppProject, metadata: {name: infra, namespace: apps-argocd}, spec: {sourceRepos: ["*"], destinations: [{server: "*", namespace: "*"}]}}
`

// The projects decide only for somebody who may read them.
func TestPaths_TheProjectsOfArgoCDInARealCluster(t *testing.T) {
	in := func(manifest string) string { return strings.ReplaceAll(manifest, "apps-argocd", "projects-argocd") } // a namespace never goes away here
	createForThisTest(t, in(appWriter))
	createForThisTest(t, in(appController))
	createForThisTest(t, projectType)
	served := &unstructured.UnstructuredList{}
	served.SetAPIVersion("argoproj.io/v1alpha1")
	served.SetKind("AppProjectList")
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		err := admin.List(context.Background(), served)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	ask := func(group string) (paths int, warnings string) {
		t.Helper()
		report := decode[audit.PathReport](t, runAs(t, group, "paths", "projects-argocd/deploy-agent", "--to", "cluster-admin", "-o", "json"))
		return len(report.Paths), strings.Join(report.Warnings, "\n")
	}
	const warning = "cannot list appprojects.argoproj.io"
	createForThisTest(t, in(closedProject))
	if paths, warnings := ask(volumeListers); paths != 0 || strings.Contains(warnings, warning) {
		t.Errorf("nothing allowed: %d paths, warnings %q", paths, warnings)
	}
	if paths, warnings := ask(listers); paths != 1 || !strings.Contains(warnings, warning) {
		t.Errorf("without the permission: %d paths, warnings %q, want a path and a warning", paths, warnings)
	}
	createForThisTest(t, in(wideProject))
	if paths, _ := ask(volumeListers); paths != 1 {
		t.Errorf("a wide project: %d paths, want 1", paths)
	}
}
