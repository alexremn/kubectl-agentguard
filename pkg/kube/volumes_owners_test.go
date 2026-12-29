package kube

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// ownerTexts shows the owners of the claims: "shop/db: clusters.postgresql.cnpg.io/orders custom".
func ownerTexts(snap *Snapshot) []string {
	var out []string
	for i := range snap.Volumes.Claims {
		c := &snap.Volumes.Claims[i]
		for _, o := range c.Owners {
			text := fmt.Sprintf("%s/%s: %s.%s/%s (%s)", c.Namespace, c.Name, o.Resource, o.Group, o.Name, o.Kind)
			if o.IsCustom {
				text += " custom"
			}
			if o.IsClusterScoped {
				text += " cluster-scoped"
			}
			out = append(out, text)
		}
	}
	return out
}

func ownedClaim(name, owners string) string {
	return "\n---\n{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: " + name + ", namespace: shop, ownerReferences: [" + owners + "]}, spec: {volumeName: disk}}"
}

func customType(group, kind, plural, scope string) string {
	return "\n---\n{apiVersion: apiextensions.k8s.io/v1, kind: CustomResourceDefinition, metadata: {name: " + plural + "." + group + "}, spec: {group: " + group +
		", scope: " + scope + ", names: {kind: " + kind + ", plural: " + plural + "}}}"
}

const (
	clusterOwner  = `{apiVersion: postgresql.cnpg.io/v1, kind: Cluster, name: orders, uid: "1"}`
	ownersWanted  = "who can delete or change such an owner is not looked at"
	severalOwners = "with more than one owner"
	setOwner      = `{apiVersion: apps/v1, kind: StatefulSet, name: db, uid: "2"}`
)

// An RBAC rule names a resource and an owner reference a kind. In files, a CustomResourceDefinition says which resource it is.
func TestLoadFiles_KnowsTheOwnersOfAClaim(t *testing.T) {
	cnpg := customType("postgresql.cnpg.io", "Cluster", "clusters", "Namespaced")
	for _, tt := range []struct {
		name, manifests string
		want            []string
		warnings        int
	}{
		{"without owners", ownedClaim("db", ""), nil, 0},
		{"a custom resource", cnpg + ownedClaim("db", clusterOwner), []string{"shop/db: clusters.postgresql.cnpg.io/orders (Cluster) custom"}, 0},
		{"the type after the claim", ownedClaim("db", clusterOwner) + cnpg, []string{"shop/db: clusters.postgresql.cnpg.io/orders (Cluster) custom"}, 0},
		{"another version of the owner", cnpg + ownedClaim("db", `{apiVersion: postgresql.cnpg.io/v2, kind: Cluster, name: orders, uid: "1"}`),
			[]string{"shop/db: clusters.postgresql.cnpg.io/orders (Cluster) custom"}, 0},
		{"a custom resource without a namespace", customType("example.org", "Tenant", "tenants", "Cluster") + ownedClaim("db", `{apiVersion: example.org/v1, kind: Tenant, name: t, uid: "1"}`),
			[]string{"shop/db: tenants.example.org/t (Tenant) custom cluster-scoped"}, 0},
		{"a kind whose type the files do not have", ownedClaim("db", clusterOwner), nil, 1},
		{"the type of another API group", customType("example.org", "Cluster", "clusters", "Namespaced") + ownedClaim("db", clusterOwner), nil, 1},
		{"two claims of a kind that is not known", ownedClaim("db", clusterOwner) + ownedClaim("logs", clusterOwner), nil, 1},
		{"a StatefulSet", ownedClaim("db", `{apiVersion: apps/v1, kind: StatefulSet, name: db, uid: "1"}`), []string{"shop/db: statefulsets.apps/db (StatefulSet)"}, 0},
		{"a pod", ownedClaim("db", `{apiVersion: v1, kind: Pod, name: db-0, uid: "1"}`), []string{"shop/db: pods./db-0 (Pod)"}, 0},
		{"an owner without a kind", ownedClaim("db", `{apiVersion: postgresql.cnpg.io/v1, name: orders, uid: "1"}`), nil, 0},
		{"a type of a built-in API group does not say what a StatefulSet is", customType("apps", "StatefulSet", "things", "Cluster") + ownedClaim("db", setOwner), []string{"shop/db: statefulsets.apps/db (StatefulSet)"}, 0},
		{"the same type twice", cnpg + cnpg + ownedClaim("db", clusterOwner), []string{"shop/db: clusters.postgresql.cnpg.io/orders (Cluster) custom"}, 0},
		{"two types that disagree about the resource", cnpg + customType("postgresql.cnpg.io", "Cluster", "others", "Namespaced") + ownedClaim("db", clusterOwner), nil, 1},
		{"two types that disagree about the namespace", cnpg + customType("postgresql.cnpg.io", "Cluster", "clusters", "Cluster") + ownedClaim("db", clusterOwner), nil, 1},
		{"a type without a plural", "\n---\n{apiVersion: apiextensions.k8s.io/v1, kind: CustomResourceDefinition, metadata: {name: x}, spec: {group: postgresql.cnpg.io, names: {kind: Cluster}}}" + ownedClaim("db", clusterOwner), nil, 1},
		{"a claim that is defined twice with the same owner", cnpg + ownedClaim("db", clusterOwner) + ownedClaim("db", clusterOwner), []string{"shop/db: clusters.postgresql.cnpg.io/orders (Cluster) custom"}, 0},
		{"the same owner twice", cnpg + ownedClaim("db", clusterOwner+", "+clusterOwner), []string{"shop/db: clusters.postgresql.cnpg.io/orders (Cluster) custom"}, 0},
		{"an owner without a name", cnpg + ownedClaim("db", `{apiVersion: postgresql.cnpg.io/v1, kind: Cluster, uid: "1"}`), nil, 0},
		{"a type that cannot be read stops nothing", "\n---\n{apiVersion: apiextensions.k8s.io/v1, kind: CustomResourceDefinition, metadata: {name: x}, spec: 1}" + ownedClaim("db", clusterOwner), nil, 1},
	} {
		snap := mustLoadStdin(t, volumeManifests+tt.manifests)
		if got := ownerTexts(snap); !slices.Equal(got, tt.want) {
			t.Errorf("%s: owners = %q, want %q", tt.name, got, tt.want)
		}
		about := slices.DeleteFunc(slices.Clone(snap.Volumes.Warnings), func(w string) bool { return !strings.Contains(w, ownersWanted) })
		if len(about) != tt.warnings {
			t.Errorf("%s: warnings = %q, want %d about owners", tt.name, snap.Volumes.Warnings, tt.warnings)
		}
	}
}

func TestLoadFiles_NamesTheKindOfAnOwnerThatItCannotPlace(t *testing.T) {
	snap := mustLoadStdin(t, volumeManifests+ownedClaim("db", clusterOwner))
	want := "the resource of the kind Cluster (API group postgresql.cnpg.io), which owns a PersistentVolumeClaim, is not known: " + ownersWanted
	if !slices.Contains(snap.Volumes.Warnings, want) {
		t.Errorf("warnings = %q, want %q", snap.Volumes.Warnings, want)
	}
}

// The garbage collector deletes a claim only when all its owners are gone. Who can bring that about is not looked for, so such a
// claim has no owner here, and a warning says so.
func TestLoadFiles_AClaimWithSeveralOwnersHasNoneThatCounts(t *testing.T) {
	cnpg := customType("postgresql.cnpg.io", "Cluster", "clusters", "Namespaced")
	for _, tt := range []struct {
		name, manifests string
		want            string // the warning, or none
	}{
		{"two owners", cnpg + ownedClaim("db", clusterOwner+", "+setOwner), "1 PersistentVolumeClaim " + severalOwners},
		{"two owners of the same name and of two kinds", cnpg + ownedClaim("db", clusterOwner+`, {apiVersion: apps/v1, kind: StatefulSet, name: orders, uid: "2"}`), "1 PersistentVolumeClaim " + severalOwners},
		{"a claim that is defined twice, with an owner whose kind is known and with one whose kind is not", ownedClaim("db", setOwner) + ownedClaim("db", clusterOwner), "1 PersistentVolumeClaim " + severalOwners},
		{"the same, the other way around", ownedClaim("db", clusterOwner) + ownedClaim("db", setOwner), "1 PersistentVolumeClaim " + severalOwners},
		{"two owners of the same kind and name in two API groups", cnpg + ownedClaim("db", clusterOwner+`, {apiVersion: example.org/v1, kind: Cluster, name: orders, uid: "2"}`), "1 PersistentVolumeClaim " + severalOwners},
		{"two owners of the same kind", cnpg + ownedClaim("db", clusterOwner+`, {apiVersion: postgresql.cnpg.io/v1, kind: Cluster, name: other, uid: "3"}`), "1 PersistentVolumeClaim " + severalOwners},
		{"one owner whose kind is known and one whose kind is not", ownedClaim("db", setOwner+", "+clusterOwner), "1 PersistentVolumeClaim " + severalOwners},
		{"a claim that is defined twice with different owners", cnpg + ownedClaim("db", clusterOwner) + ownedClaim("db", setOwner), "1 PersistentVolumeClaim " + severalOwners},
		{"a claim that is defined with one owner and with two", cnpg + ownedClaim("db", clusterOwner) + ownedClaim("db", clusterOwner+", "+setOwner), "1 PersistentVolumeClaim " + severalOwners},
		{"two such claims", cnpg + ownedClaim("db", clusterOwner+", "+setOwner) + ownedClaim("logs", clusterOwner+", "+setOwner), "2 PersistentVolumeClaims " + severalOwners},
		{"the same owner twice is one", cnpg + ownedClaim("db", clusterOwner+", "+clusterOwner), ""},
		{"one owner", cnpg + ownedClaim("db", clusterOwner), ""},
	} {
		snap := mustLoadStdin(t, volumeManifests+tt.manifests)
		about := slices.DeleteFunc(slices.Clone(snap.Volumes.Warnings), func(w string) bool { return !strings.Contains(w, severalOwners) })
		if tt.want == "" {
			if len(about) != 0 || len(ownerTexts(snap)) != 1 {
				t.Errorf("%s: owners = %q, warnings = %q, want one owner and no warning", tt.name, ownerTexts(snap), about)
			}
			continue
		}
		if len(ownerTexts(snap)) != 0 || len(about) != 1 || !strings.HasPrefix(about[0], tt.want) {
			t.Errorf("%s: owners = %q, warnings = %q, want no owner and %q", tt.name, ownerTexts(snap), about, tt.want)
		}
	}
}

// A change can give a claim an owner, and can bring the type that says what its kind is.
func TestWith_AChangeGivesAClaimAnOwner(t *testing.T) {
	const bound = "\n---\n{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: db, namespace: shop}, spec: {volumeName: disk}}"
	cnpg := customType("postgresql.cnpg.io", "Cluster", "clusters", "Namespaced")
	for _, tt := range []struct {
		name, before, change string
		want                 []string
		unknown, several     int
	}{
		{"an owner of a built-in kind", bound, ownedClaim("db", setOwner), []string{"shop/db: statefulsets.apps/db (StatefulSet)"}, 0, 0},
		{"an owner with its type", bound, cnpg + ownedClaim("db", clusterOwner), []string{"shop/db: clusters.postgresql.cnpg.io/orders (Cluster) custom"}, 0, 0},
		{"only the type, for an owner that is there", ownedClaim("db", clusterOwner), cnpg, []string{"shop/db: clusters.postgresql.cnpg.io/orders (Cluster) custom"}, 0, 0},
		{"an owner whose type is there already", cnpg + bound, ownedClaim("db", clusterOwner), []string{"shop/db: clusters.postgresql.cnpg.io/orders (Cluster) custom"}, 0, 0},
		{"an owner without its type", bound, ownedClaim("db", clusterOwner), nil, 1, 0},
		{"a type that disagrees with the one that is there, which holds", cnpg + ownedClaim("db", clusterOwner), customType("postgresql.cnpg.io", "Cluster", "others", "Namespaced"), []string{"shop/db: clusters.postgresql.cnpg.io/orders (Cluster) custom"}, 0, 0},
		{"two types that disagree, in the change", ownedClaim("db", clusterOwner), cnpg + customType("postgresql.cnpg.io", "Cluster", "others", "Namespaced"), nil, 1, 0},
		{"the same owner again", ownedClaim("db", setOwner), ownedClaim("db", setOwner), []string{"shop/db: statefulsets.apps/db (StatefulSet)"}, 0, 0},
		{"a second owner", ownedClaim("db", setOwner), cnpg + ownedClaim("db", clusterOwner), nil, 0, 1},
		{"a second owner, for a claim whose first is of a kind that is not known", ownedClaim("db", clusterOwner), ownedClaim("db", setOwner), nil, 0, 1},
		{"a second owner whose kind is not known", ownedClaim("db", setOwner), ownedClaim("db", clusterOwner), nil, 0, 1},
		{"nothing about the claim", ownedClaim("db", setOwner), "", []string{"shop/db: statefulsets.apps/db (StatefulSet)"}, 0, 0},
	} {
		before := mustLoadStdin(t, volumeManifests+tt.before)
		after, both, err := before.With([]string{"-"}, strings.NewReader("{apiVersion: v1, kind: ServiceAccount, metadata: {name: a, namespace: shop}}"+tt.change), "")
		if err != nil {
			t.Fatal(err)
		}
		for name, snap := range map[string]*Snapshot{"after": after, "both": both} {
			count := func(text string) int {
				return len(slices.DeleteFunc(slices.Clone(snap.Volumes.Warnings), func(w string) bool { return !strings.Contains(w, text) }))
			}
			if got := ownerTexts(snap); !slices.Equal(got, tt.want) || count(ownersWanted) != tt.unknown || count(severalOwners) != tt.several {
				t.Errorf("%s, %s: owners = %q, want %q; warnings = %q, want %d about a kind and %d about several owners", tt.name, name, got, tt.want, snap.Volumes.Warnings, tt.unknown, tt.several)
			}
		}
	}
}

// A change can be nothing but the type: that is how to say what a kind is that the tool could not place.
func TestWith_AChangeThatIsOnlyAType(t *testing.T) {
	before := mustLoadStdin(t, volumeManifests+ownedClaim("db", clusterOwner))
	after, _, err := before.With([]string{"-"}, strings.NewReader(customType("postgresql.cnpg.io", "Cluster", "clusters", "Namespaced")), "")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ownerTexts(after), []string{"shop/db: clusters.postgresql.cnpg.io/orders (Cluster) custom"}; !slices.Equal(got, want) {
		t.Errorf("owners = %q, want %q", got, want)
	}
}

// What a change says about a kind holds for that change only.
func TestWith_ATypeOfAChangeIsNotKeptForTheNextOne(t *testing.T) {
	before := mustLoadStdin(t, volumeManifests+ownedClaim("db", clusterOwner)+customType("example.org", "Tenant", "tenants", "Cluster"))
	const account = "{apiVersion: v1, kind: ServiceAccount, metadata: {name: a, namespace: shop}}"
	if _, _, err := before.With([]string{"-"}, strings.NewReader(account+customType("postgresql.cnpg.io", "Cluster", "clusters", "Namespaced")), ""); err != nil {
		t.Fatal(err)
	}
	after, _, err := before.With([]string{"-"}, strings.NewReader(account), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := ownerTexts(after); len(got) != 0 {
		t.Errorf("owners = %q, want none: this change does not say what a Cluster is", got)
	}
}

// A claim without a volume has no data of its own, but it can get the disk of another one. Its owners are counted the same way.
func TestWith_AWaitingClaimWithSeveralOwnersHasNoneThatCounts(t *testing.T) {
	waiting := &corev1.PersistentVolumeClaim{ObjectMeta: objectMeta("shop", "waiting")}
	waiting.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "StatefulSet", Name: "a", UID: "1"}}
	before, err := LoadLive(context.Background(), fake.NewClientset(waiting), LiveOptions{Volumes: snapshotClient()})
	if err != nil {
		t.Fatal(err)
	}
	if got := before.Volumes.Others; len(got) != 1 || len(got[0].Owners) != 1 {
		t.Fatalf("before: waiting claims = %+v, want one with one owner", got)
	}
	const change = `{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: waiting, namespace: shop, ownerReferences: [{apiVersion: apps/v1, kind: StatefulSet, name: b, uid: "2"}]}}`
	after, both, err := before.With([]string{"-"}, strings.NewReader(change+"\n---\n{apiVersion: v1, kind: ServiceAccount, metadata: {name: a, namespace: shop}}"), "")
	if err != nil {
		t.Fatal(err)
	}
	for name, snap := range map[string]*Snapshot{"after": after, "both": both} {
		if got := snap.Volumes.Others; len(got) != 1 || len(got[0].Owners) != 0 {
			t.Errorf("%s: waiting claims = %+v, want one without an owner that counts", name, got)
		}
	}
}

// ownedCluster has a claim that a custom resource owns, and what the API server says about that kind.
func ownedCluster(resources ...*metav1.APIResourceList) *fake.Clientset {
	claim := &corev1.PersistentVolumeClaim{ObjectMeta: objectMeta("shop", "db"), Spec: corev1.PersistentVolumeClaimSpec{VolumeName: "one"}}
	claim.OwnerReferences = []metav1.OwnerReference{{APIVersion: "postgresql.cnpg.io/v1", Kind: "Cluster", Name: "orders", UID: "1"}}
	client := fake.NewClientset(claim, &corev1.PersistentVolume{ObjectMeta: objectMeta("", "one")})
	client.Discovery().(*fakediscovery.FakeDiscovery).Resources = resources
	return client
}

// Against a cluster, the API server says which resource a kind is, and whether it has a namespace.
func TestLoadLive_AsksTheClusterForTheResourceOfAnOwner(t *testing.T) {
	list := func(groupVersion string, resources ...metav1.APIResource) *metav1.APIResourceList {
		return &metav1.APIResourceList{GroupVersion: groupVersion, APIResources: resources}
	}
	for _, tt := range []struct {
		name      string
		resources []*metav1.APIResourceList
		want      []string
		warnings  int
	}{
		{"a custom resource", []*metav1.APIResourceList{list("postgresql.cnpg.io/v1",
			metav1.APIResource{Name: "clusters/status", Kind: "Cluster", Namespaced: true}, metav1.APIResource{Name: "backups", Kind: "Backup", Namespaced: true},
			metav1.APIResource{Name: "clusters", Kind: "Cluster", Namespaced: true})}, []string{"shop/db: clusters.postgresql.cnpg.io/orders (Cluster) custom"}, 0},
		{"one without a namespace", []*metav1.APIResourceList{list("postgresql.cnpg.io/v1", metav1.APIResource{Name: "clusters", Kind: "Cluster"})},
			[]string{"shop/db: clusters.postgresql.cnpg.io/orders (Cluster) custom cluster-scoped"}, 0},
		{"a version that the cluster does not serve", []*metav1.APIResourceList{list("postgresql.cnpg.io/v2", metav1.APIResource{Name: "clusters", Kind: "Cluster", Namespaced: true})}, nil, 1},
		{"a kind that the cluster does not have", []*metav1.APIResourceList{list("postgresql.cnpg.io/v1", metav1.APIResource{Name: "backups", Kind: "Backup", Namespaced: true})}, nil, 1},
		{"only a subresource of that kind", []*metav1.APIResourceList{list("postgresql.cnpg.io/v1", metav1.APIResource{Name: "clusters/scale", Kind: "Cluster", Namespaced: true})}, nil, 1},
		{"nothing", nil, nil, 1},
		{"two resources of that kind", []*metav1.APIResourceList{list("postgresql.cnpg.io/v1", metav1.APIResource{Name: "clusters", Kind: "Cluster", Namespaced: true},
			metav1.APIResource{Name: "others", Kind: "Cluster", Namespaced: true})}, nil, 1},
		{"the kind in another API group", []*metav1.APIResourceList{list("example.org/v1", metav1.APIResource{Name: "clusters", Kind: "Cluster", Namespaced: true})}, nil, 1},
	} {
		snap, err := LoadLive(context.Background(), ownedCluster(tt.resources...), LiveOptions{Volumes: snapshotClient()})
		if err != nil {
			t.Fatal(err)
		}
		if got := ownerTexts(snap); !slices.Equal(got, tt.want) {
			t.Errorf("%s: owners = %q, want %q", tt.name, got, tt.want)
		}
		about := slices.DeleteFunc(slices.Clone(snap.Volumes.Warnings), func(w string) bool { return !strings.Contains(w, ownersWanted) })
		if len(about) != tt.warnings {
			t.Errorf("%s: warnings = %q, want %d about owners", tt.name, snap.Volumes.Warnings, tt.warnings)
		}
	}
}

// questions counts how often the cluster was asked for the resources of an API version ("resource"), or for its API groups
// ("group").
func questions(client *fake.Clientset, about string) int {
	return len(slices.DeleteFunc(client.Actions(), func(a k8stesting.Action) bool { return a.GetVerb() != "get" || a.GetResource().Resource != about }))
}

// A cluster whose claims have no owners is not asked. Its API groups are asked for anyway, for Velero.
func TestLoadLive_AsksAboutNoKindWithoutOwners(t *testing.T) {
	client := volumeCluster()
	if _, err := LoadLive(context.Background(), client, LiveOptions{Volumes: snapshotClient()}); err != nil {
		t.Fatal(err)
	}
	if resources, groups := questions(client, "resource"), questions(client, "group"); resources != 0 || groups != 1 {
		t.Errorf("asked the cluster %d times for the resources of an API version and %d times for its API groups, want never and once, for Velero", resources, groups)
	}
}

// Whoever may write claims chooses their owner references. The tool asks only about API versions that the cluster serves, so
// invented ones cost no request and cannot keep it from asking about the real one.
func TestLoadLive_AsksOnlyAboutVersionsThatTheClusterServes(t *testing.T) {
	client := ownedCluster(&metav1.APIResourceList{GroupVersion: "postgresql.cnpg.io/v1", APIResources: []metav1.APIResource{{Name: "clusters", Kind: "Cluster", Namespaced: true}}},
		&metav1.APIResourceList{GroupVersion: "example.org/v1", APIResources: []metav1.APIResource{{Name: "things", Kind: "Thing", Namespaced: true}}})
	for i := range 300 {
		claim := &corev1.PersistentVolumeClaim{ObjectMeta: objectMeta("attic", fmt.Sprintf("c%d", i)), Spec: corev1.PersistentVolumeClaimSpec{VolumeName: "one"}}
		claim.OwnerReferences = []metav1.OwnerReference{{APIVersion: fmt.Sprintf("invented%d.example/v1", i), Kind: "Cluster", Name: "x", UID: "1"}}
		if err := client.Tracker().Add(claim); err != nil {
			t.Fatal(err)
		}
	}
	shared := &corev1.PersistentVolumeClaim{ObjectMeta: objectMeta("shop", "shared"), Spec: corev1.PersistentVolumeClaimSpec{VolumeName: "one"}}
	shared.OwnerReferences = []metav1.OwnerReference{{APIVersion: "example.org/v1", Kind: "Thing", Name: "a", UID: "1"}, {APIVersion: "example.org/v1", Kind: "Thing", Name: "b", UID: "2"}}
	if err := client.Tracker().Add(shared); err != nil { // of several owners none decides, so their kind is not asked for
		t.Fatal(err)
	}
	snap, err := LoadLive(context.Background(), client, LiveOptions{Volumes: snapshotClient()})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ownerTexts(snap), []string{"shop/db: clusters.postgresql.cnpg.io/orders (Cluster) custom"}; !slices.Equal(got, want) {
		t.Errorf("owners = %q, want %q", got, want)
	}
	if got := questions(client, "resource"); got != 1 {
		t.Errorf("asked for the resources of %d API versions, want only the one that a claim names and the cluster serves", got)
	}
}

// What the cluster says about a built-in kind counts before a guess: a Node has no namespace.
func TestLoadLive_TakesTheNamespaceOfABuiltInKindFromTheCluster(t *testing.T) {
	client := ownedCluster(&metav1.APIResourceList{GroupVersion: "v1", APIResources: []metav1.APIResource{{Name: "nodes", Kind: "Node"}, {Name: "pods", Kind: "Pod", Namespaced: true}}})
	claim := &corev1.PersistentVolumeClaim{ObjectMeta: objectMeta("shop", "local"), Spec: corev1.PersistentVolumeClaimSpec{VolumeName: "one"}}
	claim.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "Node", Name: "n1", UID: "1"}}
	if err := client.Tracker().Add(claim); err != nil {
		t.Fatal(err)
	}
	snap, err := LoadLive(context.Background(), client, LiveOptions{Volumes: snapshotClient()})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ownerTexts(snap), []string{"shop/local: nodes./n1 (Node) cluster-scoped"}; !slices.Equal(got, want) {
		t.Errorf("owners = %q, want %q", got, want)
	}
}
