package audit

import (
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// ownedBy gives the last claim owners.
func ownedBy(owners ...kube.Owner) option {
	return func(s *kube.Snapshot) {
		c := &s.Volumes.Claims[len(s.Volumes.Claims)-1]
		c.Owners = append(c.Owners, owners...)
	}
}

// The garbage collector deletes a claim whose owner is gone, and an owner that does not exist is gone.
func TestPaths_AClaimGoesWithItsOwner(t *testing.T) {
	const (
		cnpg        = "postgresql.cnpg.io"
		types       = "apiextensions.k8s.io"
		forgedNote  = "the claim can be given an owner that does not exist, and the garbage collector then deletes it"
		ownerNote   = "the garbage collector deletes the claims that this object owns"
		changedNote = "the owner of the claim can be given an owner that does not exist, and the garbage collector then deletes both"
	)
	inShop := func(groups, resources, verbs string, names ...string) option {
		return grantIn("shop", agent, rule(groups, resources, verbs, names...))
	}
	everywhere := func(groups, resources, verbs string, names ...string) option {
		return clusterGrant(agent, rule(groups, resources, verbs, names...))
	}
	database := ownedBy(kube.Owner{Group: cnpg, Resource: "clusters", Kind: "Cluster", Name: "orders", IsCustom: true})
	forAll := ownedBy(kube.Owner{Group: "example.org", Resource: "tenants", Kind: "Tenant", Name: "orders", IsCustom: true, IsClusterScoped: true})
	set := ownedBy(kube.Owner{Group: "apps", Resource: "statefulsets", Kind: "StatefulSet", Name: "orders"})
	pod := ownedBy(kube.Owner{Resource: "pods", Kind: "Pod", Name: "orders-0"})
	for _, tt := range []struct {
		name   string
		owners option
		grant  option
		want   string // when the volume goes with the claim; when it stays there is no way
		note   string
	}{
		{"changing the claim", nil, inShop("", "persistentvolumeclaims", "patch"), "delete-volume", forgedNote},
		{"updating the claim", nil, inShop("", "persistentvolumeclaims", "update"), "delete-volume", forgedNote},
		{"changing this claim", nil, inShop("", "persistentvolumeclaims", "patch", "orders-db"), "delete-volume", forgedNote},
		{"changing every claim", nil, everywhere("", "persistentvolumeclaims", "update"), "delete-volume", forgedNote},
		{"changing another claim", nil, inShop("", "persistentvolumeclaims", "patch", "logs"), "", ""},
		{"changing claims of another namespace", nil, grantIn("agents", agent, rule("", "persistentvolumeclaims", "patch")), "", ""},
		{"making claims", nil, inShop("", "persistentvolumeclaims", "create"), "", ""},
		{"changing the status of the claim, which takes owner references too", nil, inShop("", "persistentvolumeclaims/status", "patch"), "delete-volume", forgedNote},
		{"updating the status of this claim", nil, inShop("", "persistentvolumeclaims/status", "update", "orders-db"), "delete-volume", forgedNote},
		{"reading the status of the claim", nil, inShop("", "persistentvolumeclaims/status", "get"), "", ""},
		{"what else there is of the claim", nil, inShop("", "persistentvolumeclaims/finalizers", "patch,update"), "", ""},
		{"deleting the claim says nothing about an owner", nil, inShop("", "persistentvolumeclaims", "delete"), "delete-volume", ""},

		{"deleting the owner", database, inShop(cnpg, "clusters", "delete"), "delete-volume", ownerNote},
		{"deleting owners", database, inShop(cnpg, "clusters", "deletecollection"), "delete-volume", ownerNote},
		{"deleting this owner", database, inShop(cnpg, "clusters", "delete", "orders"), "delete-volume", ownerNote},
		{"deleting such owners everywhere", database, everywhere(cnpg, "clusters", "delete"), "delete-volume", ownerNote},
		{"deleting another object of that kind", database, inShop(cnpg, "clusters", "delete", "web"), "", ""},
		{"deleting such objects in another namespace", database, grantIn("agents", agent, rule(cnpg, "clusters", "delete")), "", ""},
		{"deleting objects of another kind", database, inShop(cnpg, "backups", "delete"), "", ""},
		{"deleting objects of that name in another API group", database, inShop("example.org", "clusters", "delete"), "", ""},
		{"reading the owner", database, inShop(cnpg, "clusters", "get,list,watch"), "", ""},
		{"making owners", database, inShop(cnpg, "clusters", "create"), "", ""},
		{"deleting what a claim without an owner does not have", nil, inShop(cnpg, "clusters", "delete"), "", ""},

		{"changing the owner", database, inShop(cnpg, "clusters", "patch"), "delete-volume", changedNote},
		{"updating this owner", database, inShop(cnpg, "clusters", "update", "orders"), "delete-volume", changedNote},
		{"changing another object of that kind", database, inShop(cnpg, "clusters", "patch", "web"), "", ""},
		{"changing the status of an owner of a custom kind, which keeps its owner references", database, inShop(cnpg, "clusters/status", "patch"), "", ""},
		{"changing the status of an owner of a built-in kind", set, inShop("apps", "statefulsets/status", "update"), "delete-volume", changedNote},
		{"changing the status of a pod that owns the claim, which keeps its owner references", pod, inShop("", "pods/status", "patch"), "", ""},
		{"changing a pod that owns the claim", pod, inShop("", "pods", "patch"), "delete-volume", changedNote},

		{"deleting the type of the owner", database, everywhere(types, "customresourcedefinitions", "delete", "clusters."+cnpg), "delete-volume", ""},
		{"deleting every type", database, everywhere(types, "customresourcedefinitions", "delete"), "delete-volume", ""},
		{"deleting another type", database, everywhere(types, "customresourcedefinitions", "delete", "backups."+cnpg), "", ""},
		{"deleting every type, without an owner", nil, everywhere(types, "customresourcedefinitions", "delete"), "", ""},
		{"deleting every type, with an owner of a built-in kind", set, everywhere(types, "customresourcedefinitions", "delete"), "", ""},
		{"deleting an owner of a built-in kind", set, inShop("apps", "statefulsets", "delete"), "delete-volume", ownerNote},

		{"deleting an owner without a namespace", forAll, everywhere("example.org", "tenants", "delete"), "delete-volume", ownerNote},
		{"deleting this owner without a namespace", forAll, everywhere("example.org", "tenants", "delete", "orders"), "delete-volume", ownerNote},
		{"a RoleBinding gives no owner without a namespace", forAll, inShop("example.org", "tenants", "delete,patch"), "", ""},
		{"changing an owner without a namespace", forAll, everywhere("example.org", "tenants", "patch"), "delete-volume", changedNote},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for reclaim, want := range map[corev1.PersistentVolumeReclaimPolicy]string{deleted: tt.want, retained: ""} {
				opts := []option{ordersDB(reclaim), tt.grant}
				if tt.owners != nil {
					opts = slices.Insert(opts, 1, tt.owners)
				}
				got, note := lossOf(t, opts...)
				if got != want {
					t.Errorf("%s: way = %q, want %q", reclaim, got, want)
				}
				if want != "" && note != tt.note {
					t.Errorf("%s: note = %q, want %q", reclaim, note, tt.note)
				}
			}
		})
	}
}

// Of two ways of the same length, the one that needs no garbage collector comes first.
func TestPaths_PrefersToDeleteTheClaimItself(t *testing.T) {
	_, note := lossOf(t, ordersDB(deleted), grantIn("shop", agent, rule("", "persistentvolumeclaims", "patch,delete")))
	if note != "" {
		t.Errorf("note = %q, want that of deleting the claim, which has none", note)
	}
}

// Another claim on the same disk takes the data with it, so its owner counts too.
func TestPaths_TheOwnerOfAnotherClaimOnTheSameDisk(t *testing.T) {
	snap := snapshot(ordersDB(deleted), ownedBy(kube.Owner{Group: "example.org", Resource: "stores", Kind: "Store", Name: "s", IsCustom: true}),
		grantIn("shop", agent, rule("example.org", "stores", "delete")), serviceAccount(agent, nil))
	other := &snap.Volumes.Claims[0]
	other.Name, other.SameDisk = "copy", [][2]string{{"shop", "orders-db"}}
	snap.Volumes.Claims = append(snap.Volumes.Claims, kube.Claim{Namespace: "shop", Name: "orders-db", Volumes: []string{"disk"}, Reclaim: deleted, SameDisk: [][2]string{{"shop", "copy"}}})
	if got := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: theClaim}).Paths; len(got) != 1 || got[0].Steps[0].Kind != deleteVolumeStep {
		t.Errorf("paths = %+v, want the one through the owner of the other claim", got)
	}
}

// Each kind of owner has its own grants: what deletes the owners of one claim says nothing about another.
func TestPaths_TheOwnersOfOtherClaimsAreOtherObjects(t *testing.T) {
	const cnpg = "postgresql.cnpg.io"
	claim := func(name string, owner kube.Owner) option {
		return func(s *kube.Snapshot) {
			ordersDB(deleted)(s)
			c := &s.Volumes.Claims[len(s.Volumes.Claims)-1]
			c.Name, c.Volumes, c.Owners = name, []string{"disk-" + name}, []kube.Owner{owner}
		}
	}
	claims := []option{
		claim("a", kube.Owner{Group: cnpg, Resource: "clusters", Kind: "Cluster", Name: "orders", IsCustom: true}),
		claim("b", kube.Owner{Group: "example.org", Resource: "clusters", Kind: "Cluster", Name: "orders", IsCustom: true}),
		claim("c", kube.Owner{Group: cnpg, Resource: "backups", Kind: "Backup", Name: "orders", IsCustom: true}),
		claim("d", kube.Owner{Group: cnpg, Resource: "clusters", Kind: "Cluster", Name: "web", IsCustom: true}),
	}
	for _, tt := range []struct {
		name       string
		grant      rbacv1.PolicyRule
		everywhere bool
		want       []string
	}{
		{"deleting the owners of the first kind", rule(cnpg, "clusters", "delete"), false, []string{"pvc:shop/a", "pvc:shop/d"}},
		{"deleting one of them", rule(cnpg, "clusters", "delete", "web"), false, []string{"pvc:shop/d"}},
		{"deleting those of the same name in another API group", rule("example.org", "clusters", "delete"), false, []string{"pvc:shop/b"}},
		{"changing those of another kind in the same API group", rule(cnpg, "backups", "patch"), false, []string{"pvc:shop/c"}},
		{"deleting the type of one", rule("apiextensions.k8s.io", "customresourcedefinitions", "delete", "backups."+cnpg), true, []string{"pvc:shop/c"}},
	} {
		opts := append(slices.Clone(claims), serviceAccount(agent, nil), grantIn("shop", agent, tt.grant))
		if tt.everywhere {
			opts[len(opts)-1] = clusterGrant(agent, tt.grant)
		}
		var got []string
		for _, p := range mustPaths(t, snapshot(opts...), nil, PathOptions{From: &agent, Goal: GoalDataLoss}).Paths {
			got = append(got, p.Steps[len(p.Steps)-1].To)
		}
		slices.Sort(got)
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: lost = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestWhoCan_FindsWhoCanForgeAnOwner(t *testing.T) {
	snap := snapshot(ordersDB(deleted), serviceAccount(agent, nil), grantIn("shop", agent, rule("", "persistentvolumeclaims", "patch")))
	report := mustPaths(t, snap, nil, PathOptions{Goal: GoalDataLoss})
	if len(report.Paths) != 1 || report.Paths[0].Steps[0].Kind != deleteVolumeStep {
		t.Errorf("paths = %+v, want one that deletes the volume", report.Paths)
	}
}
