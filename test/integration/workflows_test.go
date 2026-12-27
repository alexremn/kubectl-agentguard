//go:build integration

package integration

import (
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

const workflowWriter = `
{apiVersion: v1, kind: Namespace, metadata: {name: apps-runner}}
---
{apiVersion: v1, kind: Namespace, metadata: {name: apps-jobs}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: controller, namespace: apps-runner}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: deployer, namespace: apps-jobs}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: job-agent, namespace: apps-jobs}}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: apps-jobs}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}, subjects: [{kind: ServiceAccount, name: deployer, namespace: apps-jobs}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: runs, namespace: apps-jobs}, rules: [{apiGroups: [tekton.dev], resources: [taskruns], verbs: [create]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: runs, namespace: apps-jobs}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: runs}, subjects: [{kind: ServiceAccount, name: job-agent, namespace: apps-jobs}]}
`

// tektonDeployment is the controller as the releases of Tekton write it, without a command.
func tektonDeployment(name, args string) string {
	return `{apiVersion: apps/v1, kind: Deployment, metadata: {name: ` + name + `, namespace: apps-runner}, spec: {selector: {matchLabels: {a: ` + name + `}}, template: {metadata: {labels: {a: ` + name + `}}, spec: {serviceAccountName: controller, containers: [{name: tekton-pipelines-controller, image: "ghcr.io/tektoncd/pipeline/controller-10a3e32792f33651396d02b6855a6e36:v1.20.0", args: [` + args + `]}]}}}}`
}

func TestPaths_ATaskRunInARealCluster(t *testing.T) {
	createForThisTest(t, workflowWriter)
	ask := func() (*audit.PathReport, bool) {
		t.Helper()
		report := decode[audit.PathReport](t, runAs(t, volumeListers, "paths", "apps-jobs/job-agent", "--to", "cluster-admin", "-o", "json"))
		return &report, strings.Contains(strings.Join(report.Warnings, "\n"), "can write Tekton TaskRuns where the input has no running controller")
	}
	if report, hasWarning := ask(); len(report.Paths) != 0 || !hasWarning {
		t.Errorf("without a controller: paths = %+v, warnings = %q", report.Paths, report.Warnings)
	}
	createForThisTest(t, tektonDeployment("elsewhere", "-namespace, apps-runner"))
	if report, hasWarning := ask(); len(report.Paths) != 0 || !hasWarning {
		t.Errorf("for another namespace: paths = %+v, warnings = %q", report.Paths, report.Warnings)
	}
	createForThisTest(t, tektonDeployment("everywhere", "-entrypoint-image, a"))
	report, hasWarning := ask()
	if len(report.Paths) != 1 || len(report.Paths[0].Steps) != 2 || report.Paths[0].Steps[0].Kind != "run-workflow" || report.Paths[0].Steps[0].To != "ServiceAccount/apps-jobs/deployer" || hasWarning {
		t.Errorf("for every namespace: paths = %+v, warnings = %q", report.Paths, report.Warnings)
	}
}
