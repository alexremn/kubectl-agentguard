//go:build integration

package integration

import (
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

const releaseWriter = `
{apiVersion: v1, kind: Namespace, metadata: {name: apps-flux}}
---
{apiVersion: v1, kind: Namespace, metadata: {name: apps-tenant}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: controller, namespace: apps-flux}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: deploy-agent, namespace: apps-tenant}}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: apps-flux}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}, subjects: [{kind: ServiceAccount, name: controller, namespace: apps-flux}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: releases, namespace: apps-tenant}, rules: [{apiGroups: [helm.toolkit.fluxcd.io], resources: [helmreleases], verbs: [create]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: releases, namespace: apps-tenant}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: releases}, subjects: [{kind: ServiceAccount, name: deploy-agent, namespace: apps-tenant}]}
`

// fluxDeployment is the controller as the installer of Flux writes it, without a command.
func fluxDeployment(name, arg string) string {
	return `{apiVersion: apps/v1, kind: Deployment, metadata: {name: ` + name + `, namespace: apps-flux}, spec: {selector: {matchLabels: {a: ` + name + `}}, template: {metadata: {labels: {a: ` + name + `}}, spec: {serviceAccountName: controller, containers: [{name: manager, image: "ghcr.io/fluxcd/helm-controller:v1.7.3", args: [` + arg + `]}]}}}}`
}

func TestPaths_AHelmReleaseInARealCluster(t *testing.T) {
	createForThisTest(t, releaseWriter)
	const warning = "the input has no running controller of Flux"
	ask := func() (*audit.PathReport, bool) {
		t.Helper()
		report := decode[audit.PathReport](t, runAs(t, volumeListers, "paths", "apps-tenant/deploy-agent", "--to", "cluster-admin", "-o", "json"))
		return &report, strings.Contains(strings.Join(report.Warnings, "\n"), warning)
	}
	if report, hasWarning := ask(); len(report.Paths) != 0 || !hasWarning {
		t.Errorf("without a controller: paths = %+v, warnings = %q", report.Paths, report.Warnings)
	}
	createForThisTest(t, fluxDeployment("locked", "--default-service-account=default"))
	if report, hasWarning := ask(); len(report.Paths) != 0 || hasWarning {
		t.Errorf("locked down: paths = %+v, warnings = %q", report.Paths, report.Warnings)
	}
	createForThisTest(t, fluxDeployment("open", "--watch-all-namespaces"))
	report, hasWarning := ask()
	if len(report.Paths) != 1 || len(report.Paths[0].Steps) != 2 || report.Paths[0].Steps[0].Kind != "flux-apply" || report.Paths[0].Steps[0].To != "ServiceAccount/apps-flux/controller" || hasWarning {
		t.Errorf("not locked down: paths = %+v, warnings = %q", report.Paths, report.Warnings)
	}
}
