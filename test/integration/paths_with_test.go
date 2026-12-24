//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

const beforeTheChange = `
apiVersion: v1
kind: Namespace
metadata: {name: what-if}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: strong, namespace: what-if}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: what-if-strong}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: strong, namespace: what-if}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: what-if-all}
aggregationRule: {clusterRoleSelectors: [{matchLabels: {what-if: "true"}}]}
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: runner, namespace: what-if}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: what-if-all}
subjects: [{kind: ServiceAccount, name: runner, namespace: what-if}]
`

// theChange reaches the runner through the aggregated role, and somebody new directly.
const theChange = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: what-if-part, labels: {what-if: "true"}}
rules: [{apiGroups: [batch], resources: [jobs], verbs: [create]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: newcomer, namespace: what-if}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: what-if-part}
subjects: [{kind: ServiceAccount, name: newcomer, namespace: what-if}]
`

func TestPathsWith_ForetellsWhatPathsSaysOnceTheChangeIsApplied(t *testing.T) {
	createForThisTest(t, beforeTheChange)
	toStrong := []string{"paths", "--to", "what-if/strong", "-o", "json"}
	before := decode[audit.PathReport](t, runAs(t, listers, toStrong...))

	r := runAs(t, listers, slices.Concat(toStrong, []string{"--with", writeManifest(t, theChange)})...)
	foretold := decode[audit.PathChanges](t, r)
	if r.code != 2 || len(foretold.Added) != 2 || len(foretold.Removed) != 0 {
		t.Fatalf("exit code %d, added = %+v, removed = %+v, want the paths of runner and newcomer", r.code, foretold.Added, foretold.Removed)
	}
	part := &rbacv1.ClusterRole{}
	if err := admin.Get(t.Context(), client.ObjectKey{Name: "what-if-part"}, part); !apierrors.IsNotFound(err) {
		t.Fatalf("the change is in the cluster: error = %v", err)
	}

	createForThisTest(t, theChange)
	after := decode[audit.PathReport](t, runAs(t, listers, toStrong...))
	if got, want := senders(after.Paths), senders(slices.Concat(before.Paths, foretold.Added)); !slices.Equal(got, want) {
		t.Errorf("after the change %q reach it, foretold were %q", got, want)
	}
}

// The labels, the default bindings and the aggregated roles are those of a real cluster.
func TestPathsWith_TheObjectsOfTheClusterAgainAreNoChange(t *testing.T) {
	items := make([]any, 0, 200)
	for _, kind := range []string{"ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"} {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(rbacv1.SchemeGroupVersion.WithKind(kind + "List"))
		if err := admin.List(t.Context(), list); err != nil {
			t.Fatal(err)
		}
		for i := range list.Items {
			items = append(items, list.Items[i].Object)
		}
	}
	if len(items) < 100 {
		t.Fatalf("only %d objects: the test proves little", len(items))
	}
	all, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "List", "items": items})
	if err != nil {
		t.Fatal(err)
	}
	r := runAs(t, listers, "paths", "--with", writeManifest(t, string(all)), "-o", "json")
	if c := decode[audit.PathChanges](t, r); r.code != 0 || len(c.Added)+len(c.Removed)+len(c.AddedForPods) != 0 {
		t.Errorf("exit code %d, added = %q, removed = %q, for pods = %+v", r.code, senders(c.Added), senders(c.Removed), c.AddedForPods)
	}
}

func TestPathsWith_ANewPodGetsThePathOfItsAccountAndAnUpdatedOneHadIt(t *testing.T) {
	const pod = `
apiVersion: v1
kind: Pod
metadata: {name: NAME, namespace: what-if-pods}
spec: {serviceAccountName: strong, containers: [{name: c, image: IMAGE}]}
`
	manifest := func(name, image string) string {
		return strings.NewReplacer("NAME", name, "IMAGE", image).Replace(pod)
	}
	// The API server of the test never finishes deleting a namespace, so each test has its own.
	createForThisTest(t, strings.ReplaceAll(beforeTheChange, "what-if", "what-if-pods"))
	createForThisTest(t, manifest("old", "one"))
	for name, want := range map[string]int{"old": 0, "new": 2} {
		r := runAs(t, listers, "paths", "--to", "cluster-admin", "--with", writeManifest(t, manifest(name, "two")), "-o", "json")
		c := decode[audit.PathChanges](t, r)
		if r.code != want || len(c.Added) != 0 || len(c.AddedForPods) != want/2 || want > 0 && c.AddedForPods[0].Workload.Name != name {
			t.Errorf("%s: exit code %d, want %d; added = %+v, for pods = %+v", name, r.code, want, c.Added, c.AddedForPods)
		}
	}
}

// The API server puts the rules of cluster-admin back when it starts.
func TestPathsWith_AnEmptiedDefaultRoleHidesNothing(t *testing.T) {
	const change = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cluster-admin}
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: what-if-emptied}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: emptied, namespace: what-if}]
`
	r := runAs(t, listers, "paths", "--to", "cluster-admin", "--with", writeManifest(t, change), "-o", "json")
	if c := decode[audit.PathChanges](t, r); r.code != 2 || !slices.Equal(senders(c.Added), []string{"ServiceAccount/what-if/emptied"}) {
		t.Errorf("exit code %d, added = %q, want the new account", r.code, senders(c.Added))
	}
}

func senders(paths []audit.Path) []string {
	out := make([]string, 0, len(paths))
	for i := range paths {
		out = append(out, paths[i].From.String())
	}
	slices.Sort(out)
	return out
}

func writeManifest(t *testing.T, manifest string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "change.yaml")
	if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// createForThisTest deletes the objects afterwards: the other tests audit every binding of the cluster.
func createForThisTest(t *testing.T, manifest string) {
	t.Helper()
	mustCreate(t, manifest)
	t.Cleanup(func() {
		documents := yaml.NewYAMLOrJSONDecoder(strings.NewReader(manifest), 4096)
		for {
			object := &unstructured.Unstructured{}
			if err := documents.Decode(object); errors.Is(err, io.EOF) {
				return
			} else if err != nil {
				t.Error(err)
				return
			}
			if err := admin.Delete(context.Background(), object); err != nil {
				t.Error(err)
			}
		}
	})
}
