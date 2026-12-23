package kube

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func mustApply(t *testing.T, base *Snapshot, manifest string) *Snapshot {
	t.Helper()
	after, _, err := base.With([]string{"-"}, strings.NewReader(manifest), "")
	if err != nil {
		t.Fatalf("With(): %v", err)
	}
	return after
}

const deploymentAs = `
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec: {template: {spec: {serviceAccountName: %NAME%}}}
`

func TestWith_ReplacesTheObjectOfTheSameNameAndKeepsTheRest(t *testing.T) {
	const base = `
apiVersion: v1
kind: List
items:
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: web, namespace: shop, annotations: {old: "true"}}}
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: web, namespace: other}}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: web, namespace: shop}, rules: [{apiGroups: [""], resources: [pods], verbs: [get]}]}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: web}}
`
	before := mustLoadStdin(t, base+"---"+strings.ReplaceAll(deploymentAs, "%NAME%", "old"))
	after := mustApply(t, before, `
apiVersion: v1
kind: List
items:
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: web, namespace: shop}}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: web, namespace: shop}, rules: [{apiGroups: [""], resources: [secrets], verbs: [get]}]}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: new, namespace: shop}}
---`+strings.ReplaceAll(deploymentAs, "%NAME%", "new"))

	wantRefs(t, after, "ServiceAccount/other/web", "ServiceAccount/shop/web", "Role/shop/new", "Role/shop/web", "ClusterRole/web", "Deployment/shop/web")
	if got := after.ServiceAccounts[1].Annotations; len(got) != 0 {
		t.Errorf("annotations = %v, want those of the change", got)
	}
	if got := after.Roles[1].Rules[0].Resources; !slices.Equal(got, []string{"secrets"}) {
		t.Errorf("resources = %v, want those of the change", got)
	}
	if got := after.Workloads[0].ServiceAccount; got != "new" {
		t.Errorf("ServiceAccount = %s, want that of the change", got)
	}
	if got := before.Workloads[0].ServiceAccount + " " + before.Roles[0].Rules[0].Resources[0]; got != "old pods" {
		t.Errorf("the base has changed to %q", got)
	}
}

func TestWith_AcceptsAChangeOfOnlyANamespace(t *testing.T) {
	const restricted = "\n---\n" + `{apiVersion: v1, kind: Namespace, metadata: {name: shop, labels: {pod-security.kubernetes.io/enforce: restricted}}}`
	before := mustLoadStdin(t, strings.ReplaceAll(deploymentAs, "%NAME%", "web")+restricted)
	after := mustApply(t, before, `{apiVersion: v1, kind: Namespace, metadata: {name: shop}}`)
	if !before.ForbidsHostAccess["shop"] || after.ForbidsHostAccess["shop"] {
		t.Errorf("forbidden before = %v, after = %v, want only before", before.ForbidsHostAccess, after.ForbidsHostAccess)
	}
	if known := mustApply(t, &Snapshot{}, `{apiVersion: v1, kind: Namespace, metadata: {name: shop}}`).ForbidsHostAccess; len(known) != 1 {
		t.Errorf("ForbidsHostAccess = %v, want the namespace of the change when those of the cluster are not known", known)
	}
}

func TestWith_FailsWhenTheChangeHasNothingToAudit(t *testing.T) {
	_, _, err := (&Snapshot{}).With([]string{"-"}, strings.NewReader("{apiVersion: v1, kind: ConfigMap, metadata: {name: a}}"), "")
	wantError(t, err, "no RBAC or workload objects found")
}

func TestWith_PutsTheWarningsOfTheChangeToTheOthers(t *testing.T) {
	after := mustApply(t, &Snapshot{Warnings: []string{"cannot list pods"}}, `{apiVersion: v1, kind: ServiceAccount, metadata: {name: a}}`)
	if len(after.Warnings) != 2 || !strings.Contains(after.Warnings[1], "no metadata.namespace") {
		t.Errorf("Warnings = %q", after.Warnings)
	}
}

// In a cluster a controller writes the rules of an aggregated ClusterRole. It would write them again.
func TestWith_ForgetsTheRulesThatAControllerFilledIn(t *testing.T) {
	aggregated := rbacv1.ClusterRole{
		ObjectMeta:      metav1.ObjectMeta{Name: "all"},
		AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{"to": "all"}}}},
		Rules:           []rbacv1.PolicyRule{{Verbs: []string{"get"}}},
	}
	own := rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "own"}, Rules: aggregated.Rules}
	const change = `{apiVersion: v1, kind: ServiceAccount, metadata: {name: a, namespace: b}}`
	for _, offline := range []bool{false, true} {
		before := &Snapshot{Offline: offline, ClusterRoles: []rbacv1.ClusterRole{aggregated, own}}
		after := mustApply(t, before, change)
		if got := len(after.ClusterRoles[0].Rules) == 1; got != offline {
			t.Errorf("offline %v: the aggregated role has its rules: %v", offline, got)
		}
		if len(after.ClusterRoles[1].Rules) != 1 || len(before.ClusterRoles[0].Rules) != 1 {
			t.Errorf("offline %v: another role or the base lost its rules", offline)
		}
	}
}

// A controller sets an owner. Whoever writes one into a change could hide the workload behind the owner.
func TestWith_DoesNotBelieveAnOwnerInTheChange(t *testing.T) {
	const owned = `
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: agent, namespace: shop, ownerReferences: [{apiVersion: apps/v1, kind: Deployment, name: web, uid: a, controller: true}]}
spec: {template: {spec: {serviceAccountName: web, containers: [{name: c, securityContext: {privileged: true}}]}}}
`
	after := mustApply(t, &Snapshot{}, strings.ReplaceAll(deploymentAs, "%NAME%", "web")+"---"+owned)
	wantRefs(t, after, "DaemonSet/shop/agent", "Deployment/shop/web")
	if after.Workloads[0].HostAccess == "" {
		t.Error("its access to the node is lost")
	}
}

// kubectl apply reads a link to a file.
func TestWith_FailsOnASymbolicLinkThatCouldHideAManifest(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.yaml"), []byte(role("a")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(writeFile(t, "hidden.txt", role("b")), filepath.Join(dir, "b.yaml")); err != nil {
		t.Fatal(err)
	}
	_, _, err := (&Snapshot{}).With([]string{dir}, strings.NewReader(""), "")
	wantError(t, err, "b.yaml", "symbolic link")
}

func TestWith_ReturnsTheOldAndTheNewObjectsTogetherToo(t *testing.T) {
	const labelled = `{apiVersion: v1, kind: Namespace, metadata: {name: %NAME%, labels: {pod-security.kubernetes.io/enforce: %LEVEL%}}}`
	namespace := func(name, level string) string {
		return "\n---\n" + strings.NewReplacer("%NAME%", name, "%LEVEL%", level).Replace(labelled)
	}
	before := mustLoadStdin(t, role("a")+"---"+strings.ReplaceAll(deploymentAs, "%NAME%", "old")+
		namespace("stays", "restricted")+namespace("opens", "restricted")+namespace("closes", "privileged"))
	_, both, err := before.With([]string{"-"}, strings.NewReader(role("a")+"---"+strings.ReplaceAll(deploymentAs, "%NAME%", "new")+
		namespace("stays", "restricted")+namespace("opens", "privileged")+namespace("closes", "restricted")+namespace("new", "restricted")), "")
	if err != nil {
		t.Fatal(err)
	}
	wantRefs(t, both, "Role/agents/a", "Role/agents/a", "Deployment/shop/web", "Deployment/shop/web")
	if want := map[string]bool{"stays": true, "opens": false, "closes": false, "new": true}; !maps.Equal(both.ForbidsHostAccess, want) {
		t.Errorf("ForbidsHostAccess = %v, want %v: only where both forbid it", both.ForbidsHostAccess, want)
	}
}

func TestWith_DoesNotTakeTheWordOfAChangeForANamespaceThatCouldNotBeRead(t *testing.T) {
	const change = "{apiVersion: v1, kind: Namespace, metadata: {name: shut, labels: {pod-security.kubernetes.io/enforce: restricted}}}\n---\n{apiVersion: v1, kind: Namespace, metadata: {name: open}}"
	for name, tt := range map[string]struct {
		base *Snapshot
		want map[string]bool
	}{
		"a cluster that lists no namespaces": {&Snapshot{}, map[string]bool{"open": false}},
		"a cluster without this one":         {&Snapshot{ForbidsHostAccess: map[string]bool{}}, map[string]bool{"open": false, "shut": true}},
		"files":                              {&Snapshot{Offline: true}, map[string]bool{"open": false, "shut": true}},
	} {
		_, both, err := tt.base.With([]string{"-"}, strings.NewReader(change), "")
		if err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(both.ForbidsHostAccess, tt.want) {
			t.Errorf("%s: ForbidsHostAccess = %v, want %v", name, both.ForbidsHostAccess, tt.want)
		}
	}
}
