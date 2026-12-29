package audit

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

const (
	legacyObjects, modernObjects   = "kubernetes.crossplane.io", "kubernetes.m.crossplane.io"
	legacyReleases, modernReleases = "helm.crossplane.io", "helm.m.crossplane.io"
)

// providerConfig is one that the input has. namespace is empty for one without.
func providerConfig(group, kind, namespace, name string, isOwn bool) option {
	return func(snap *kube.Snapshot) {
		known(group)(snap)
		snap.ProviderConfigs[group] = append(snap.ProviderConfigs[group], kube.ProviderConfig{Kind: kind, Namespace: namespace, Name: name, IsOwn: isOwn})
	}
}

// secretConfig is one with a kubeconfig in a Secret of that namespace.
func secretConfig(group, kind, namespace, name, secretNamespace string) option {
	return func(snap *kube.Snapshot) {
		providerConfig(group, kind, namespace, name, false)(snap)
		snap.ProviderConfigs[group][len(snap.ProviderConfigs[group])-1].SecretNamespace = secretNamespace
	}
}

// known says that the input has all ProviderConfigs of these groups.
func known(groups ...string) option {
	return func(snap *kube.Snapshot) {
		if snap.ProviderConfigs == nil {
			snap.ProviderConfigs = map[string][]kube.ProviderConfig{}
		}
		for _, group := range groups {
			if snap.ProviderConfigs[group] == nil {
				snap.ProviderConfigs[group] = []kube.ProviderConfig{}
			}
		}
	}
}

// What the ProviderConfigs say decides whether an Object leads to its provider, and what the note of the step says: the provider
// needs one to do anything, and only one with its own login makes it apply the Object with its own permissions.
func TestPaths_TheProviderConfigsDecideTheStepThroughAnObject(t *testing.T) {
	const (
		pc, cpc   = kube.ProviderConfigKind, kube.ClusterProviderConfigKind
		viaObject = "crossplane-object ServiceAccount/xp/provider-kubernetes-0c8c6f65a97f > read-secrets secrets"
		viaHelm   = "crossplane-object ServiceAccount/xp/provider-helm-1 > read-secrets secrets"
		none      = ""
		unsure    = "the provider makes what an Object describes, with its own permissions if the ProviderConfig says so; "
		written   = "with its own permissions if the ProviderConfig says so, which the subject can write too; "
		own       = "the provider makes what an Object describes, with its own permissions, as the "
		bySecret  = "the provider makes what an Object describes, with its own permissions if the kubeconfig of the "
		other     = "the provider reads what an Object refers to with its own permissions; what it describes is made with the login of the "
		another   = ", which is another one; "
	)
	can := func(group, resource, verbs string, names ...string) option {
		return clusterGrant(agent, rule(group, resource, verbs, names...))
	}
	in := func(namespace, group, resource, verbs string, names ...string) option {
		return grantIn(namespace, agent, rule(group, resource, verbs, names...))
	}
	config := func(kind, namespace, name string, isOwn bool) option {
		group := modernObjects
		if kind == pc && namespace == "" {
			group = legacyObjects
		}
		return providerConfig(group, kind, namespace, name, isOwn)
	}
	both := known(legacyObjects, modernObjects)
	object, objectInShop := can(legacyObjects, "objects", "create"), in("shop", modernObjects, "objects", "create")
	helm := account("xp", "provider-helm-1")
	for _, tt := range []struct {
		name string
		opts []option
		want string // what the note of the step has, or none
	}{
		{"one with the login of the provider", []option{object, config(pc, "", "default", true)}, own + "ProviderConfig default says; "},
		{"one with a kubeconfig", []option{object, config(pc, "", "default", false)}, other + "ProviderConfig default" + another},
		{"one of each", []option{object, config(pc, "", "a", false), config(pc, "", "b", true), config(pc, "", "c", true)}, own + "ProviderConfig b says; "},
		{"a changed Object", []option{can(legacyObjects, "objects", "patch"), config(pc, "", "default", true)}, own + "ProviderConfig default says; "},
		{"a changed Object, with a kubeconfig", []option{can(legacyObjects, "objects", "update"), config(pc, "", "default", false)}, other + "ProviderConfig default" + another},
		{"none", []option{object, both}, none},
		{"none that is known", []option{object}, unsure},
		{"none that is known in this group", []option{object, config(cpc, "", "default", false)}, unsure},
		{"only one for Objects with a namespace", []option{object, both, config(cpc, "", "default", true)}, none},
		{"only one of Helm", []option{object, both, providerConfig(legacyReleases, pc, "", "default", true)}, none},

		{"in a namespace, with one for every namespace", []option{objectInShop, config(cpc, "", "default", true)}, own + "ClusterProviderConfig default says; "},
		{"in a namespace, with one there", []option{objectInShop, config(pc, "shop", "a", true)}, own + "ProviderConfig shop/a says; "},
		{"in a namespace, with one in another", []option{objectInShop, config(pc, "web", "a", true)}, none},
		{"in a namespace, with a kubeconfig in another", []option{objectInShop, config(pc, "web", "a", false)}, none},
		{"in a namespace, with a kubeconfig there", []option{objectInShop, config(pc, "shop", "a", false)}, other + "ProviderConfig shop/a" + another},
		{"in a namespace, with a kubeconfig for every namespace", []option{objectInShop, config(cpc, "", "default", false)}, other + "ClusterProviderConfig default" + another},
		{"in a namespace, with both and its own login there", []option{objectInShop, config(cpc, "", "default", false), config(pc, "shop", "a", true)}, own + "ProviderConfig shop/a says; "},
		{"in a namespace, with both and its own login for every namespace", []option{objectInShop, config(cpc, "", "default", true), config(pc, "shop", "a", false)}, own + "ClusterProviderConfig default says; "},
		{"in a namespace, with its own login in both", []option{objectInShop, config(cpc, "", "default", true), config(pc, "shop", "a", true)}, own + "ClusterProviderConfig default says; "},
		{"in a namespace, with a kubeconfig in both", []option{objectInShop, config(cpc, "", "default", false), config(pc, "shop", "a", false)}, other + "ClusterProviderConfig default" + another},
		{"in a namespace, with only one for Objects without", []option{objectInShop, both, config(pc, "", "default", true)}, none},
		{"in a namespace, where they are not known", []option{objectInShop, known(legacyObjects)}, unsure},
		{"in every namespace, with one in one of them", []option{can(modernObjects, "objects", "create"), config(pc, "web", "a", true)}, own + "ProviderConfig web/a says; "},
		{"in every namespace, with a kubeconfig in one and its own login in another", []option{can(modernObjects, "objects", "create"), config(pc, "shop", "a", false), config(pc, "web", "a", true)}, own + "ProviderConfig web/a says; "},
		{"in two namespaces, with its own login in the second", []option{objectInShop, in("web", modernObjects, "objects", "create"), config(pc, "shop", "a", false), config(pc, "web", "a", true)}, own + "ProviderConfig web/a says; "},
		{"in two namespaces, with a new ProviderConfig in the second", []option{objectInShop, in("web", modernObjects, "objects,providerconfigs", "create"), config(pc, "shop", "a", false)}, written},
		{"in two namespaces, with a ProviderConfig in the second only", []option{objectInShop, in("web", modernObjects, "objects", "create"), both, config(pc, "web", "a", false)}, other + "ProviderConfig web/a" + another},
		{"both kinds of Object, with its own login for the second", []option{can(legacyObjects+","+modernObjects, "objects", "create"), config(pc, "", "default", false), config(cpc, "", "default", true)}, own + "ClusterProviderConfig default says; "},
		{"a new and a changed Object, with its own login for the changed", []option{object, in("shop", modernObjects, "objects", "patch"), config(pc, "", "default", false), config(pc, "shop", "a", true)}, own + "ProviderConfig shop/a says; "},
		{"both kinds of Object, with a new ProviderConfig for the second and the first not known", []option{object, in("shop", modernObjects, "objects,providerconfigs", "create"), known(modernObjects)}, written},
		{"both kinds of Object, with its own login for the first and a new ProviderConfig for the second", []option{object, in("shop", modernObjects, "objects,providerconfigs", "create"), both, config(pc, "", "default", true)}, own + "ProviderConfig default says; "},
		{"both kinds of Object, with a new ProviderConfig for the first and its own login for the second", []option{can(legacyObjects, "objects,providerconfigs", "create"), objectInShop, both, config(pc, "shop", "a", true)}, own + "ProviderConfig shop/a says; "},
		{"both kinds of Object, where only the second is known", []option{can(legacyObjects+","+modernObjects, "objects", "create"), config(cpc, "", "default", false)}, unsure},
		{"in two namespaces, with its own login in the first", []option{objectInShop, in("web", modernObjects, "objects", "create"), config(pc, "shop", "a", true), config(pc, "web", "a", false)}, own + "ProviderConfig shop/a says; "},

		{"with a new ProviderConfig, next to a kubeconfig", []option{can(legacyObjects, "objects,providerconfigs", "create"), config(pc, "", "default", false)}, written},
		{"with a new ProviderConfig, where there is none", []option{can(legacyObjects, "objects,providerconfigs", "create"), both}, written},
		{"with a new ProviderConfig, next to the login of the provider", []option{can(legacyObjects, "objects,providerconfigs", "create"), config(pc, "", "default", true)}, own + "ProviderConfig default says; "},
		{"with a ProviderConfig to read", []option{object, can(legacyObjects, "providerconfigs", "get,list,watch,delete"), both}, none},
		{"with a ProviderConfig to change, where there is none", []option{object, can(legacyObjects, "providerconfigs", "patch,update"), both}, none},
		{"with the status of a ProviderConfig", []option{object, can(legacyObjects, "providerconfigs/status", "create,patch"), both}, none},
		{"with a ProviderConfig of the other group", []option{object, can(modernObjects, "providerconfigs,clusterproviderconfigs", "create"), both}, none},
		{"with a ProviderConfig of Helm", []option{object, can(legacyReleases, "providerconfigs", "create"), both}, none},
		{"with a Role for a ProviderConfig without a namespace", []option{object, in("shop", legacyObjects, "providerconfigs", "create"), both}, none},
		{"with a new ProviderConfig of the old group, for an Object with a namespace", []option{objectInShop, can(legacyObjects, "providerconfigs", "create"), both}, none},

		{"with a kubeconfig that the subject may change", []option{object, can(legacyObjects, "providerconfigs", "patch"), config(pc, "", "default", false)}, written},
		{"with a kubeconfig in a Secret that the subject may write", []option{object, in("vault", "", "secrets", "update"), secretConfig(legacyObjects, pc, "", "default", "vault")}, bySecret + "ProviderConfig default says so, which is in a Secret that the subject can write; "},
		{"both kinds of Object, with a kubeconfig in a Secret that the subject may write for the second, and the first not known", []option{object, objectInShop, in("vault", "", "secrets", "update"), known(modernObjects), secretConfig(modernObjects, pc, "shop", "a", "vault")}, bySecret + "ProviderConfig shop/a says so, which is in a Secret that the subject can write; "},
		{"with a kubeconfig in a Secret, and Secrets elsewhere", []option{object, in("shop", "", "secrets", "update"), secretConfig(legacyObjects, pc, "", "default", "vault")}, other + "ProviderConfig default" + another},
		{"in a namespace, with a new ProviderConfig there", []option{objectInShop, in("shop", modernObjects, "providerconfigs", "create"), both}, written},
		{"in a namespace, with a new ProviderConfig in another", []option{objectInShop, in("web", modernObjects, "providerconfigs", "create"), both}, none},
		{"in a namespace, with a new ProviderConfig in any", []option{objectInShop, can(modernObjects, "providerconfigs", "create"), both}, written},
		{"in a namespace, with a new one for every namespace", []option{objectInShop, can(modernObjects, "clusterproviderconfigs", "create"), both}, written},
		{"in a namespace, with a Role for one for every namespace", []option{objectInShop, in("shop", modernObjects, "clusterproviderconfigs", "create"), both}, none},
		{"in every namespace, with a new ProviderConfig in one", []option{can(modernObjects, "objects", "create"), in("web", modernObjects, "providerconfigs", "create"), both}, written},

		{"a Release, with the login of the provider", []option{can(legacyReleases, "releases", "create"), providerConfig(legacyReleases, pc, "", "default", true)},
			"the provider makes what a Release describes, with its own permissions, as the ProviderConfig default says; "},
		{"a Release, with a kubeconfig", []option{can(legacyReleases, "releases", "create"), providerConfig(legacyReleases, pc, "", "default", false), config(pc, "", "default", true)},
			"the provider reads what a Release refers to with its own permissions; what it describes is made with the login of the ProviderConfig default" + another},
		{"a Release, with none", []option{can(legacyReleases, "releases", "create"), known(legacyReleases), config(pc, "", "default", true)}, none},
		{"a Release in a namespace", []option{in("shop", modernReleases, "releases", "patch"), providerConfig(modernReleases, pc, "shop", "a", true)}, "as the ProviderConfig shop/a says; "},
		{"a Release in a namespace, with a new ProviderConfig", []option{in("shop", modernReleases, "releases,providerconfigs", "create"), known(modernReleases)}, written},
		{"an Object and a Release, with a ProviderConfig for Objects only", []option{objectInShop, in("shop", modernReleases, "releases", "create"), config(pc, "shop", "a", true), known(modernReleases)}, own + "ProviderConfig shop/a says; "},
		{"an Object and a Release, with a ProviderConfig for Releases only", []option{objectInShop, in("shop", modernReleases, "releases", "create"), both, providerConfig(modernReleases, pc, "shop", "a", true)}, "what a Release describes, with its own permissions, as the ProviderConfig shop/a says; "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := append([]option{serviceAccount(agent, nil), core, kubernetes, clusterGrant(theProvider, readsSecrets), xpHelm(helm), clusterGrant(helm, readsSecrets)}, tt.opts...)
			report := mustPaths(t, snapshot(opts...), nil, PathOptions{From: &agent, Goal: GoalSecrets})
			if tt.want == none {
				if len(report.Paths) != 0 {
					t.Fatalf("paths = %+v, want none", report.Paths)
				}
				return
			}
			if got := route(report, agent, GoalSecrets); got != viaObject && got != viaHelm {
				t.Fatalf("route = %q, want one through the provider", got)
			}
			if note := report.Paths[0].Steps[0].Note; !strings.Contains(note, tt.want) || !strings.Contains(note, "may not start pods in its own namespace") {
				t.Errorf("note = %q, want it to have %q and what limits the provider", note, tt.want)
			}
		})
	}
}

// The probes leave out a rule for everything, so it is counted here, where it holds. Through paths this cannot be seen: all of a
// namespace has a shorter way to the provider.
func TestConfigWriters_CountARuleForEverything(t *testing.T) {
	everything, types := rule("*", "*", "*"), configTypes(modernObjects, false)
	forAll, inOne := types[0], types[1]
	inNamespaces := configWriters{grants: []grant{{namespace: "web", rule: everything}, {namespace: "shop", rule: rule(modernObjects, "providerconfigs", "create")}}}
	if got, want := inNamespaces.of(inOne).made, map[string]bool{"web": true, "shop": true}; !maps.Equal(got, want) {
		t.Errorf("ProviderConfigs: scopes = %v, want %v", got, want)
	}
	if got := inNamespaces.of(forAll).made; len(got) != 0 {
		t.Errorf("ClusterProviderConfigs: scopes = %v, want none, as a Role gives nothing on a kind without a namespace", got)
	}
	everywhere := configWriters{grants: []grant{{rule: everything}}}
	for _, kind := range types {
		if got, want := everywhere.of(kind).made, map[string]bool{clusterScope: true}; !maps.Equal(got, want) {
			t.Errorf("%s: scopes = %v, want %v", kind.kind, got, want)
		}
	}
}

// Nothing new is said about Objects: a step says what the ProviderConfigs mean, and where there is none to name, nothing leads on.
func TestPaths_NoWarningAboutObjectsThatAProviderTakes(t *testing.T) {
	object := clusterGrant(agent, rule(legacyObjects, "objects", "create"))
	for name, config := range map[string]option{
		"a kubeconfig": providerConfig(legacyObjects, kube.ProviderConfigKind, "", "default", false),
		"none":         known(legacyObjects),
	} {
		report := mustPaths(t, snapshot(serviceAccount(agent, nil), object, kubernetes, config), nil, PathOptions{Goal: GoalSecrets})
		if slices.ContainsFunc(report.Warnings, func(w string) bool { return strings.Contains(w, "Crossplane") }) {
			t.Errorf("%s: warnings = %q, want none about Crossplane", name, report.Warnings)
		}
	}
}

// The ProviderConfigs say nothing where no provider runs to read them: the warning about Objects that nothing takes stays.
func TestPaths_WarnAboutObjectsWithoutAProviderWhateverTheProviderConfigsSay(t *testing.T) {
	const want = "ServiceAccount/agents/ai-agent can write Objects of Crossplane where the input has no running controller that takes them: what they reach is not known"
	snap := snapshot(serviceAccount(agent, nil), core, clusterGrant(agent, rule(legacyObjects, "objects", "create")), known(legacyObjects))
	if report := mustPaths(t, snap, nil, PathOptions{Goal: GoalSecrets}); !slices.Contains(report.Warnings, want) {
		t.Errorf("warnings = %q, want %q", report.Warnings, want)
	}
}

func TestWhoCan_FollowsAnObjectOnlyWithAProviderConfigToName(t *testing.T) {
	access := Access{Verb: "get", Resource: "secrets"}
	for name, tt := range map[string]struct {
		config option
		want   bool
	}{
		"the login of the provider": {providerConfig(legacyObjects, kube.ProviderConfigKind, "", "default", true), true},
		"a kubeconfig":              {providerConfig(legacyObjects, kube.ProviderConfigKind, "", "default", false), true},
		"none":                      {known(legacyObjects), false},
	} {
		snap := snapshot(serviceAccount(agent, nil), kubernetes, clusterGrant(theProvider, readsSecrets), clusterGrant(agent, rule(legacyObjects, "objects", "create")), tt.config)
		report := mustPaths(t, snap, nil, PathOptions{Access: &access})
		if got := slices.ContainsFunc(report.Paths, func(p Path) bool { return p.From == agent }); got != tt.want {
			t.Errorf("%s: found = %t, want %t", name, got, tt.want)
		}
	}
}

// A first ProviderConfig opens the way through an Object, and the last one that goes closes it.
func TestComparePaths_AProviderConfig(t *testing.T) {
	const pc = kube.ProviderConfigKind
	base := []option{serviceAccount(agent, nil), clusterGrant(agent, rule(legacyObjects, "objects", "create")), kubernetes, clusterGrant(theProvider, readsSecrets), known(legacyObjects)}
	with := func(configs ...option) *kube.Snapshot { return snapshot(append(slices.Clone(base), configs...)...) }
	other, own := providerConfig(legacyObjects, pc, "", "default", false), providerConfig(legacyObjects, pc, "", "own", true)
	for _, tt := range []struct {
		name                string
		before, after, both *kube.Snapshot
		wantAdded, wantGone int
	}{
		{"a first one", with(), with(own), with(own), 1, 0},
		{"a first one with a kubeconfig", with(), with(other), with(other), 1, 0},
		{"the last one gone", with(own), with(), with(own), 0, 1},
		{"a second one", with(other), with(other, own), with(other, own), 0, 0},
	} {
		c, err := ComparePaths(tt.before, tt.after, tt.both, nil, PathOptions{From: &agent, Goal: GoalSecrets})
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if len(c.Added) != tt.wantAdded || len(c.Removed) != tt.wantGone {
			t.Errorf("%s: added = %+v, removed = %+v, want %d and %d", tt.name, c.Added, c.Removed, tt.wantAdded, tt.wantGone)
		}
		if tt.wantAdded == 1 && c.Added[0].Steps[0].Kind != objectStep {
			t.Errorf("%s: added = %+v, want the way through the Object", tt.name, c.Added)
		}
	}
}
