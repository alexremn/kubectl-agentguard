package kube

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func mustApply(t *testing.T, base *Snapshot, manifest string) *Snapshot {
	t.Helper()
	after, err := base.With([]string{"-"}, strings.NewReader(manifest), "")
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
	_, err := (&Snapshot{}).With([]string{"-"}, strings.NewReader("{apiVersion: v1, kind: ConfigMap, metadata: {name: a}}"), "")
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
	_, err := (&Snapshot{}).With([]string{dir}, strings.NewReader(""), "")
	wantError(t, err, "b.yaml", "symbolic link")
}

// kubectl apply keeps what it has not set itself, and the API server puts the rules of its default roles back.
func TestWith_CountsWhatAClusterKeepsOfTheOldObject(t *testing.T) {
	selects := func(label string) *rbacv1.AggregationRule {
		return &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{label: "true"}}}}
	}
	reads := func(resource string) []rbacv1.PolicyRule {
		return []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{resource}, Verbs: []string{"get"}}}
	}
	isDefault := map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"}
	live := func() *Snapshot {
		return &Snapshot{
			ServiceAccounts: []corev1.ServiceAccount{{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "b", Annotations: map[string]string{"kept": "old", "set": "old"}}}},
			ClusterRoles: []rbacv1.ClusterRole{
				{ObjectMeta: metav1.ObjectMeta{Name: "aggregated"}, AggregationRule: selects("x"), Rules: reads("filled-in")},
				{ObjectMeta: metav1.ObjectMeta{Name: "default", Labels: isDefault}, Rules: reads("old")},
				{ObjectMeta: metav1.ObjectMeta{Name: "default-aggregated", Labels: isDefault}, AggregationRule: selects("x"), Rules: reads("filled-in")},
				{ObjectMeta: metav1.ObjectMeta{Name: "own", Labels: map[string]string{"kept": "old", "set": "old"}}, Rules: reads("old")},
			},
		}
	}
	const change = `
apiVersion: v1
kind: List
items:
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: a, namespace: b, annotations: {set: new}}}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: aggregated}, rules: [{apiGroups: [""], resources: [new], verbs: [get]}]}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: default}, aggregationRule: {clusterRoleSelectors: [{matchLabels: {z: "true"}}]}}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: default-aggregated}, aggregationRule: {clusterRoleSelectors: [{matchLabels: {z: "true"}}]}}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: own, labels: {set: new}}, rules: [{apiGroups: [""], resources: [new], verbs: [get]}]}
`
	describe := func(s *Snapshot) string {
		text := fmt.Sprintf("a %v\n", s.ServiceAccounts[0].Annotations)
		for i := range s.ClusterRoles {
			role := &s.ClusterRoles[i]
			delete(role.Labels, "kubernetes.io/bootstrapping")
			var resources, selectors []string
			for _, rule := range role.Rules {
				resources = append(resources, rule.Resources...)
			}
			if role.AggregationRule != nil {
				for _, selector := range role.AggregationRule.ClusterRoleSelectors {
					selectors = append(selectors, slices.Collect(maps.Keys(selector.MatchLabels))...)
				}
			}
			text += fmt.Sprintf("%s %v rules %v selects %v\n", role.Name, role.Labels, resources, selectors)
		}
		return text
	}
	before := live()
	if got, want := describe(mustApply(t, before, change)), `a map[kept:old set:new]
aggregated map[] rules [new] selects [x]
default map[] rules [old] selects [z]
default-aggregated map[] rules [] selects [x z]
own map[kept:old set:new] rules [new] selects []
`; got != want {
		t.Errorf("a cluster:\n%s\nwant\n%s", got, want)
	}
	if got, want := describe(before), describe(live()); got != want {
		t.Errorf("the base has changed to\n%s", got)
	}
	files := live()
	files.Offline = true
	if got, want := describe(mustApply(t, files, change)), `a map[set:new]
aggregated map[] rules [new] selects []
default map[] rules [] selects [z]
default-aggregated map[] rules [] selects [z]
own map[set:new] rules [new] selects []
`; got != want {
		t.Errorf("files:\n%s\nwant\n%s", got, want)
	}
}
