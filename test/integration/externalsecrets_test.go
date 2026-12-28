//go:build integration

package integration

import (
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

const storeWriter = `
{apiVersion: v1, kind: Namespace, metadata: {name: apps-stores}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: external-secrets, namespace: apps-stores}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: store-agent, namespace: apps-stores}}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: apps-stores-reader}, rules: [{apiGroups: [""], resources: [secrets], verbs: [get, list, watch]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: apps-stores-reader}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: apps-stores-reader}, subjects: [{kind: ServiceAccount, name: external-secrets, namespace: apps-stores}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: store-agent, namespace: apps-stores}, rules: [{apiGroups: [external-secrets.io], resources: [secretstores], verbs: [create]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: store-agent, namespace: apps-stores}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: store-agent}, subjects: [{kind: ServiceAccount, name: store-agent, namespace: apps-stores}]}
`

// externalSecretsDeployment is the controller as the Helm chart of External Secrets writes it.
const externalSecretsDeployment = `{apiVersion: apps/v1, kind: Deployment, metadata: {name: external-secrets, namespace: apps-stores}, spec: {selector: {matchLabels: {a: eso}}, template: {metadata: {labels: {a: eso}}, spec: {serviceAccountName: external-secrets, containers: [{name: external-secrets, image: "ghcr.io/external-secrets/external-secrets:v3.0.0", args: [--concurrent=1]}]}}}}`

func TestPaths_ASecretStoreInARealCluster(t *testing.T) {
	createForThisTest(t, storeWriter)
	ask := func() (*audit.PathReport, bool) {
		t.Helper()
		report := decode[audit.PathReport](t, runAs(t, volumeListers, "paths", "apps-stores/store-agent", "--to", "secrets", "-o", "json"))
		return &report, strings.Contains(strings.Join(report.Warnings, "\n"), "can write SecretStores of External Secrets where the input has no running controller")
	}
	if report, hasWarning := ask(); len(report.Paths) != 0 || !hasWarning {
		t.Errorf("without a controller: paths = %+v, warnings = %q", report.Paths, report.Warnings)
	}
	createForThisTest(t, externalSecretsDeployment)
	report, hasWarning := ask()
	if len(report.Paths) != 1 || len(report.Paths[0].Steps) != 2 || report.Paths[0].Steps[0].Kind != "secret-store" || hasWarning {
		t.Errorf("with a controller: paths = %+v, warnings = %q", report.Paths, report.Warnings)
	}
}
