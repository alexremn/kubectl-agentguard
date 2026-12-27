//go:build integration

package integration

import (
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

const issuerWriter = `
{apiVersion: v1, kind: Namespace, metadata: {name: apps-certs}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: cert-manager, namespace: apps-certs}}
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: cert-agent, namespace: apps-certs}}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: apps-certs-reader}, rules: [{apiGroups: [""], resources: [secrets], verbs: [get, list, watch]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: apps-certs-reader}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: apps-certs-reader}, subjects: [{kind: ServiceAccount, name: cert-manager, namespace: apps-certs}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: apps-certs-agent}, rules: [{apiGroups: [cert-manager.io], resources: [issuers], verbs: [create]}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: apps-certs-agent}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: apps-certs-agent}, subjects: [{kind: ServiceAccount, name: cert-agent, namespace: apps-certs}]}
`

// certManagerDeployment is the controller as the installer of cert-manager writes it.
const certManagerDeployment = `{apiVersion: apps/v1, kind: Deployment, metadata: {name: cert-manager, namespace: apps-certs}, spec: {selector: {matchLabels: {a: cm}}, template: {metadata: {labels: {a: cm}}, spec: {serviceAccountName: cert-manager, containers: [{name: cert-manager-controller, image: "quay.io/jetstack/cert-manager-controller:v1.22.0", args: [--cluster-resource-namespace=$(POD_NAMESPACE)], env: [{name: POD_NAMESPACE, valueFrom: {fieldRef: {fieldPath: metadata.namespace}}}]}]}}}}`

func TestPaths_AnIssuerInARealCluster(t *testing.T) {
	createForThisTest(t, issuerWriter)
	ask := func() (*audit.PathReport, bool) {
		t.Helper()
		report := decode[audit.PathReport](t, runAs(t, volumeListers, "paths", "apps-certs/cert-agent", "--to", "secrets", "-o", "json"))
		return &report, strings.Contains(strings.Join(report.Warnings, "\n"), "can write Issuers of cert-manager where the input has no running controller for them that may read Secrets")
	}
	if report, hasWarning := ask(); len(report.Paths) != 0 || !hasWarning {
		t.Errorf("without a controller: paths = %+v, warnings = %q", report.Paths, report.Warnings)
	}
	createForThisTest(t, certManagerDeployment)
	report, hasWarning := ask()
	if len(report.Paths) != 1 || len(report.Paths[0].Steps) != 1 || report.Paths[0].Steps[0].Kind != "cert-issuer" || hasWarning {
		t.Errorf("with a controller: paths = %+v, warnings = %q", report.Paths, report.Warnings)
	}
}
