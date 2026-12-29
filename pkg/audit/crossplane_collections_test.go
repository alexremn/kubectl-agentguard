package audit

import (
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

const collections = "observedobjectcollections"

// An ObservedObjectCollection makes the provider list objects with the login of its ProviderConfig, and keep them in Objects. So it
// leads to the provider only with the provider's own login: with another one, nothing of this cluster is read.
func TestPaths_ACollectionLeadsToItsProviderWithTheLoginOfTheProvider(t *testing.T) {
	const (
		pc, cpc  = kube.ProviderConfigKind, kube.ClusterProviderConfigKind
		none     = ""
		lists    = "the provider lists what an ObservedObjectCollection names, with its own permissions"
		keeps    = ", and keeps what it finds in Objects, for whoever may read those; "
		unsure   = lists + " if the ProviderConfig says so" + keeps
		written  = lists + " if the ProviderConfig says so, which the subject can write too" + keeps
		makes    = "the provider makes what an Object describes, with its own permissions"
		reads    = "the provider reads what an Object refers to with its own permissions; "
		byChange = "if there is one to change"
	)
	own := func(config string) string { return lists + ", as the " + config + " says" + keeps }
	bySecret := func(config string) string {
		return lists + " if the kubeconfig of the " + config + " says so, which is in a Secret that the subject can write" + keeps
	}
	can := func(group, resource, verbs string) option { return clusterGrant(agent, rule(group, resource, verbs)) }
	in := func(namespace, group, resource, verbs string) option {
		return grantIn(namespace, agent, rule(group, resource, verbs))
	}
	config := func(kind, namespace, name string, isOwn bool) option {
		group := modernObjects
		if kind == pc && namespace == "" {
			group = legacyObjects
		}
		return providerConfig(group, kind, namespace, name, isOwn)
	}
	both := known(legacyObjects, modernObjects)
	collection, inShop := can(legacyObjects, collections, "create"), in("shop", modernObjects, collections, "create")
	for _, tt := range []struct {
		name string
		opts []option
		want string // what the note of the step has, or none
	}{
		{"where the ProviderConfigs are not known", []option{collection}, unsure},
		{"with the login of the provider", []option{collection, config(pc, "", "default", true)}, own("ProviderConfig default")},
		{"with a kubeconfig", []option{collection, config(pc, "", "default", false)}, none},
		{"with one of each", []option{collection, config(pc, "", "a", false), config(pc, "", "b", true)}, own("ProviderConfig b")},
		{"with none", []option{collection, both}, none},
		{"with a new ProviderConfig too", []option{can(legacyObjects, collections+",providerconfigs", "create"), both}, written},
		{"with a new ProviderConfig next to a kubeconfig", []option{can(legacyObjects, collections+",providerconfigs", "create"), config(pc, "", "default", false)}, written},
		{"a changed one", []option{can(legacyObjects, collections, "patch"), config(pc, "", "default", true)}, byChange},
		{"an updated one, with a kubeconfig", []option{can(legacyObjects, collections, "update"), config(pc, "", "default", false)}, none},
		{"only its status", []option{can(legacyObjects, collections+"/status", "create,patch,update"), config(pc, "", "default", true)}, none},
		{"only to read", []option{can(legacyObjects, collections, "get,list,watch,delete"), config(pc, "", "default", true)}, none},
		{"with a kubeconfig that the subject may change", []option{collection, can(legacyObjects, "providerconfigs", "patch"), config(pc, "", "default", false)}, written},
		{"with a kubeconfig that the subject may update by a name", []option{collection, clusterGrant(agent, rule(legacyObjects, "providerconfigs", "update", "default")), config(pc, "", "default", false)}, written},
		{"with a ProviderConfig to change, where there is none", []option{collection, can(legacyObjects, "providerconfigs", "patch,update"), both}, none},
		{"with a kubeconfig, and a ProviderConfig of the other group to change", []option{collection, can(modernObjects, "providerconfigs,clusterproviderconfigs", "patch"), config(pc, "", "default", false), config(cpc, "", "default", false)}, none},
		{"with a kubeconfig, and a ProviderConfig to read", []option{collection, can(legacyObjects, "providerconfigs", "get,list,watch,delete"), config(pc, "", "default", false)}, none},
		{"with a kubeconfig in a Secret that the subject may write", []option{collection, in("vault", "", "secrets", "update"), secretConfig(legacyObjects, pc, "", "default", "vault")}, bySecret("ProviderConfig default")},
		{"with a kubeconfig in a Secret that the subject may patch", []option{collection, in("vault", "", "secrets", "patch"), secretConfig(legacyObjects, pc, "", "default", "vault")}, bySecret("ProviderConfig default")},
		{"with a kubeconfig in a Secret, and new Secrets there", []option{collection, in("vault", "", "secrets", "create"), secretConfig(legacyObjects, pc, "", "default", "vault")}, bySecret("ProviderConfig default")},
		{"with a kubeconfig in a Secret, and Secrets everywhere", []option{collection, can("", "secrets", "update"), secretConfig(legacyObjects, pc, "", "default", "vault")}, bySecret("ProviderConfig default")},
		{"with a kubeconfig in a Secret, and new Secrets everywhere", []option{collection, can("", "secrets", "create"), secretConfig(legacyObjects, pc, "", "default", "vault")}, bySecret("ProviderConfig default")},
		{"with a kubeconfig in a Secret, and Secrets in another namespace", []option{collection, in("shop", "", "secrets", "create,update,patch"), secretConfig(legacyObjects, pc, "", "default", "vault")}, none},
		{"with a kubeconfig in a Secret, and Secrets to read", []option{collection, in("vault", "", "secrets", "get,list,watch,delete"), secretConfig(legacyObjects, pc, "", "default", "vault")}, none},
		{"with a kubeconfig that is in no Secret, and Secrets everywhere", []option{collection, can("", "secrets", "create,update"), config(pc, "", "default", false)}, none},
		{"with two kubeconfigs in Secrets that the subject may write", []option{collection, can("", "secrets", "update"), secretConfig(legacyObjects, pc, "", "a", "other"), secretConfig(legacyObjects, pc, "", "b", "vault")}, bySecret("ProviderConfig a")},
		{"with two kubeconfigs, the second in a Secret that the subject may write", []option{collection, in("vault", "", "secrets", "update"), secretConfig(legacyObjects, pc, "", "a", "other"), secretConfig(legacyObjects, pc, "", "b", "vault")}, bySecret("ProviderConfig b")},
		{"without a namespace, with a Role", []option{in("shop", legacyObjects, collections, "create"), config(pc, "", "default", true)}, none},
		{"of Helm, which has none", []option{can(legacyReleases, collections, "create"), providerConfig(legacyReleases, pc, "", "default", true)}, none},

		{"in a namespace, with a ProviderConfig there", []option{inShop, config(pc, "shop", "a", true)}, own("ProviderConfig shop/a")},
		{"in a namespace, with a ProviderConfig in another", []option{inShop, config(pc, "web", "a", true)}, none},
		{"in a namespace, with one for every namespace", []option{inShop, config(cpc, "", "default", true)}, own("ClusterProviderConfig default")},
		{"in a namespace, with a kubeconfig there and for every namespace", []option{inShop, config(pc, "shop", "a", false), config(cpc, "", "default", false)}, none},
		{"in a namespace, with only one for those without", []option{inShop, both, config(pc, "", "default", true)}, none},
		{"in a namespace, with a new ProviderConfig there", []option{in("shop", modernObjects, collections+",providerconfigs", "create"), both}, written},
		{"in a namespace, with a kubeconfig there that the subject may change", []option{inShop, in("shop", modernObjects, "providerconfigs", "update"), config(pc, "shop", "a", false)}, written},
		{"in a namespace, with a kubeconfig there that the subject may change everywhere", []option{inShop, can(modernObjects, "providerconfigs", "patch"), config(pc, "shop", "a", false)}, written},
		{"in a namespace, with a kubeconfig there, and ProviderConfigs to change in another", []option{inShop, in("web", modernObjects, "providerconfigs", "patch"), config(pc, "shop", "a", false)}, none},
		{"in a namespace, with a kubeconfig in another that the subject may change", []option{inShop, can(modernObjects, "providerconfigs", "patch"), config(pc, "web", "a", false)}, none},
		{"in a namespace, with a kubeconfig for every namespace that the subject may change", []option{inShop, can(modernObjects, "clusterproviderconfigs", "patch"), config(cpc, "", "default", false)}, written},
		{"in a namespace, with a kubeconfig there, and those for every namespace to change", []option{inShop, can(modernObjects, "clusterproviderconfigs", "patch"), config(pc, "shop", "a", false)}, none},
		{"in a namespace, with a kubeconfig for every namespace, and those of a namespace to change", []option{inShop, can(modernObjects, "providerconfigs", "patch"), config(cpc, "", "default", false)}, none},
		{"in a namespace, with a Role to change those for every namespace", []option{inShop, in("shop", modernObjects, "clusterproviderconfigs", "patch"), config(cpc, "", "default", false)}, none},
		{"in every namespace, with a kubeconfig in one that the subject may change there", []option{can(modernObjects, collections, "create"), in("web", modernObjects, "providerconfigs", "patch"), config(pc, "web", "a", false)}, written},
		{"in every namespace, with a kubeconfig in one, and ProviderConfigs to change in another", []option{can(modernObjects, collections, "create"), in("web", modernObjects, "providerconfigs", "patch"), config(pc, "shop", "a", false)}, none},
		{"in every namespace, with a kubeconfig in one that the subject may change everywhere", []option{can(modernObjects, collections, "create"), can(modernObjects, "providerconfigs", "patch"), config(pc, "shop", "a", false)}, written},
		{"in every namespace, with a kubeconfig for every namespace, and those of a namespace to change", []option{can(modernObjects, collections, "create"), can(modernObjects, "providerconfigs", "patch"), config(cpc, "", "default", false)}, none},
		{"in two namespaces, with a new ProviderConfig in the first and its own login in the second", []option{inShop, in("shop", modernObjects, "providerconfigs", "create"), in("web", modernObjects, collections, "create"), config(pc, "web", "a", true)}, own("ProviderConfig web/a")},
		{"in a namespace, with a kubeconfig there in a Secret that the subject may write", []option{inShop, in("vault", "", "secrets", "update"), secretConfig(modernObjects, pc, "shop", "a", "vault")}, bySecret("ProviderConfig shop/a")},
		{"in a namespace, with a kubeconfig in another in a Secret that the subject may write", []option{inShop, in("vault", "", "secrets", "update"), secretConfig(modernObjects, pc, "web", "a", "vault")}, none},
		{"in a namespace, with a kubeconfig for every namespace in a Secret that the subject may write", []option{inShop, in("vault", "", "secrets", "update"), secretConfig(modernObjects, cpc, "", "default", "vault")}, bySecret("ClusterProviderConfig default")},
		{"in every namespace, with a kubeconfig in one in a Secret that the subject may write", []option{can(modernObjects, collections, "create"), in("vault", "", "secrets", "update"), secretConfig(modernObjects, pc, "web", "a", "vault")}, bySecret("ProviderConfig web/a")},
		{"in a namespace, with a new ProviderConfig in another", []option{inShop, in("web", modernObjects, "providerconfigs", "create"), both}, none},

		{"next to an Object, both with the login of the provider", []option{can(legacyObjects, collections+",objects", "create"), config(pc, "", "default", true)}, makes + ", as the ProviderConfig default says; "},
		{"next to a changed Object, both with the login of the provider", []option{collection, can(legacyObjects, "objects", "patch"), config(pc, "", "default", true)}, makes + ", as the ProviderConfig default says; "},
		{"next to an Object, where they are not known", []option{can(legacyObjects, collections+",objects", "create")}, makes + " if the ProviderConfig says so; "},
		{"next to an Object, both with a kubeconfig", []option{can(legacyObjects, collections+",objects", "create"), config(pc, "", "default", false)}, reads},
		{"with the login of the provider, next to an Object with a kubeconfig", []option{inShop, can(legacyObjects, "objects", "create"), config(pc, "", "default", false), config(pc, "shop", "a", true)}, own("ProviderConfig shop/a")},
		{"with a kubeconfig, next to an Object with the login of the provider", []option{collection, in("shop", modernObjects, "objects", "create"), config(pc, "", "default", false), config(pc, "shop", "a", true)}, makes + ", as the ProviderConfig shop/a says; "},
		{"where they are not known, next to an Object with a kubeconfig", []option{collection, in("shop", modernObjects, "objects", "create"), config(pc, "shop", "a", false)}, reads},
		{"with a new ProviderConfig, next to an Object where they are not known", []option{in("shop", modernObjects, collections+",providerconfigs", "create"), can(legacyObjects, "objects", "create"), known(modernObjects)}, makes + " if the ProviderConfig says so; "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := append([]option{serviceAccount(agent, nil), core, kubernetes, clusterGrant(theProvider, readsSecrets), xpHelm(account("xp", "provider-helm-1"))}, tt.opts...)
			report := mustPaths(t, snapshot(opts...), nil, PathOptions{From: &agent, Goal: GoalSecrets})
			if tt.want == none {
				if len(report.Paths) != 0 {
					t.Fatalf("paths = %+v, want none", report.Paths)
				}
				return
			}
			if got, want := route(report, agent, GoalSecrets), "crossplane-object ServiceAccount/xp/provider-kubernetes-0c8c6f65a97f > read-secrets secrets"; got != want {
				t.Fatalf("route = %q, want %q", got, want)
			}
			if note := report.Paths[0].Steps[0].Note; !strings.Contains(note, tt.want) || !strings.Contains(note, "may not start pods in its own namespace") {
				t.Errorf("note = %q, want it to have %q and what limits the provider", note, tt.want)
			}
		})
	}
}

func TestPaths_WarnAboutCollectionsThatNoProviderTakes(t *testing.T) {
	const end = " of Crossplane where the input has no running controller that takes them: what they reach is not known"
	collection := rule(legacyObjects, collections, "create")
	for _, tt := range []struct {
		name string
		opts []option
		want string
	}{
		{"no provider", []option{clusterGrant(agent, collection), core}, "ServiceAccount/agents/ai-agent can write ObservedObjectCollections" + end},
		{"with Objects", []option{clusterGrant(agent, rule(legacyObjects, collections+",objects", "create")), core}, "ServiceAccount/agents/ai-agent can write Objects or ObservedObjectCollections" + end},
		{"only the provider for Helm", []option{clusterGrant(agent, collection), xpHelm(account("xp", "provider-helm-1"))}, "ServiceAccount/agents/ai-agent can write ObservedObjectCollections" + end},
		{"the provider runs", []option{clusterGrant(agent, collection), kubernetes}, ""},
		{"Crossplane itself, for their status", []option{clusterGrant(theXP, collection), core}, ""},
	} {
		report := mustPaths(t, snapshot(append([]option{serviceAccount(agent, nil)}, tt.opts...)...), nil, PathOptions{Goal: GoalSecrets})
		var got []string
		for _, w := range report.Warnings {
			if strings.Contains(w, "of Crossplane") {
				got = append(got, w)
			}
		}
		if strings.Join(got, "\n") != tt.want {
			t.Errorf("%s: warnings = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestWhoCan_FollowsACollectionWithTheLoginOfTheProvider(t *testing.T) {
	access := Access{Verb: "get", Resource: "secrets"}
	for isOwn, want := range map[bool]bool{true: true, false: false} {
		snap := snapshot(serviceAccount(agent, nil), kubernetes, clusterGrant(theProvider, readsSecrets),
			clusterGrant(agent, rule(legacyObjects, collections, "create")), providerConfig(legacyObjects, kube.ProviderConfigKind, "", "default", isOwn))
		report := mustPaths(t, snap, nil, PathOptions{Access: &access})
		if got := slices.ContainsFunc(report.Paths, func(p Path) bool { return p.From == agent }); got != want {
			t.Errorf("own login %t: found = %t, want %t", isOwn, got, want)
		}
	}
}
