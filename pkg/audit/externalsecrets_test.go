package audit

import (
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

var (
	theESO = account("eso", "external-secrets")

	stores            = rule("external-secrets.io", "secretstores", "create")
	clusterStores     = rule("external-secrets.io", "clustersecretstores", "create")
	vaultGenerators   = rule("generators.external-secrets.io", "vaultdynamicsecrets", "create")
	clusterGenerators = rule("generators.external-secrets.io", "clustergenerators", "create")
)

// syncs is a running External Secrets with these settings, whose ServiceAccount has more.
func syncs(settings kube.ExternalSecrets, more ...option) option {
	return func(snap *kube.Snapshot) {
		serviceAccount(theESO, nil)(snap)
		workload("Deployment", theESO.Name, theESO, nil, nil)(snap)
		snap.Workloads[len(snap.Workloads)-1].ExternalSecrets = []kube.ExternalSecrets{settings}
		for _, o := range more {
			o(snap)
		}
	}
}

// A store can make External Secrets log in to a server with its own token, so whoever may write one acts as it does.
func TestPaths_AStoreGetsTheTokenOfExternalSecrets(t *testing.T) {
	const via = "secret-store ServiceAccount/eso/external-secrets > read-secrets secrets"
	usual, readsAll := kube.ExternalSecrets{}, clusterGrant(theESO, allSecrets)
	in := func(namespace, group, resource, verbs string, names ...string) option {
		return grantIn(namespace, agent, rule(group, resource, verbs, names...))
	}
	everywhere := func(group, resource, verbs string) option { return clusterGrant(agent, rule(group, resource, verbs)) }
	const group, generators = "external-secrets.io", "generators.external-secrets.io"
	for _, tt := range []struct {
		name  string
		grant option
		runs  option
		want  string
	}{
		{"a new SecretStore in any namespace", in("shop", group, "secretstores", "create"), syncs(usual, readsAll), via},
		{"by server-side apply", in("shop", group, "secretstores", "create,patch", "vault"), syncs(usual, readsAll), via},
		{"one to change", in("shop", group, "secretstores", "patch"), syncs(usual, readsAll), via},
		{"one to replace", in("shop", group, "secretstores", "update"), syncs(usual, readsAll), via},
		{"every type of External Secrets", in("shop", group, "*", "*"), syncs(usual, readsAll), via},
		{"a ClusterSecretStore", everywhere(group, "clustersecretstores", "create"), syncs(usual, readsAll), via},
		{"a ClusterSecretStore to change", everywhere(group, "clustersecretstores", "patch"), syncs(usual, readsAll), via},
		{"a ClusterSecretStore in a Role, which gives nothing", in("shop", group, "clustersecretstores", "create,patch"), syncs(usual, readsAll), ""},
		{"one to patch in a Role, next to a name to create", func(snap *kube.Snapshot) {
			in("shop", group, "clustersecretstores", "patch")(snap)
			clusterGrant(agent, rule(group, "clustersecretstores", "create", "vault"))(snap)
		}, syncs(usual, readsAll), ""},
		{"a VaultDynamicSecret", in("shop", generators, "vaultdynamicsecrets", "create"), syncs(usual, readsAll), via},
		{"a ClusterGenerator", everywhere(generators, "clustergenerators", "create"), syncs(usual, readsAll), via},
		{"a ClusterGenerator in a Role, which gives nothing", in("shop", generators, "clustergenerators", "create"), syncs(usual, readsAll), ""},
		{"another generator", everywhere(generators, "passwords,uuids", "create"), syncs(usual, readsAll), ""},
		{"ExternalSecrets and PushSecrets", everywhere(group, "externalsecrets,pushsecrets,clusterexternalsecrets", "create,patch,update"), syncs(usual, readsAll), ""},
		{"reading and deleting", everywhere(group, "secretstores,clustersecretstores", "get,list,watch,delete"), syncs(usual, readsAll), ""},
		{"their status alone", everywhere(group, "secretstores/status,clustersecretstores/status", "patch,update"), syncs(usual, readsAll), ""},
		{"a SecretStore of somebody else", everywhere("other.io", "secretstores", "create"), syncs(usual, readsAll), ""},
		{"no controller", everywhere(group, "secretstores", "create"), serviceAccount(theESO, nil), ""},
		{"a controller that reads no Secrets", everywhere(group, "secretstores", "create"), syncs(usual), ""},
		{"a controller for this namespace", in("shop", group, "secretstores", "create"), syncs(kube.ExternalSecrets{Namespace: "shop"}, readsAll), via},
		{"a controller for another namespace", in("web", group, "secretstores", "create"), syncs(kube.ExternalSecrets{Namespace: "shop"}, readsAll), ""},
		{"a generator where the controller is for another namespace", in("web", generators, "vaultdynamicsecrets", "create"), syncs(kube.ExternalSecrets{Namespace: "shop"}, readsAll), ""},
		{"every namespace, with a controller for one", everywhere(group, "secretstores", "create"), syncs(kube.ExternalSecrets{Namespace: "shop"}, readsAll), via},
		{"a ClusterSecretStore, with a controller for one namespace", everywhere(group, "clustersecretstores", "create"), syncs(kube.ExternalSecrets{Namespace: "shop"}, readsAll), via},
		{"a ClusterSecretStore that the controller ignores", everywhere(group, "clustersecretstores", "create"), syncs(kube.ExternalSecrets{IgnoresClusterStores: true}, readsAll), ""},
		{"a SecretStore where it ignores only the others", in("shop", group, "secretstores", "create"), syncs(kube.ExternalSecrets{IgnoresClusterStores: true}, readsAll), via},
		{"a ClusterGenerator where it ignores only ClusterSecretStores", everywhere(generators, "clustergenerators", "create"), syncs(kube.ExternalSecrets{IgnoresClusterStores: true}, readsAll), via},
		{"a SecretStore that it does not check", in("shop", group, "secretstores", "create"), syncs(kube.ExternalSecrets{SkipsStoreChecks: true}, readsAll), via},
	} {
		report := mustPaths(t, snapshot(serviceAccount(agent, nil), tt.grant, tt.runs), nil, PathOptions{From: &agent, Goal: GoalSecrets})
		if got := route(report, agent, GoalSecrets); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestPaths_SaysWhatAStoreNeeds(t *testing.T) {
	const change, external, push = "if there is one to change", "if an ExternalSecret or a PushSecret uses it", "if a PushSecret uses it, or an ExternalSecret with --enable-flood-gate=false"
	usual := kube.ExternalSecrets{}
	for _, tt := range []struct {
		name     string
		grants   []option
		settings kube.ExternalSecrets
		want     []string
		not      []string
	}{
		{"a new SecretStore", []option{grantIn("shop", agent, stores)}, usual, []string{"a SecretStore names", "its own ServiceAccount"}, []string{change, external, push}},
		{"one to change", []option{grantIn("shop", agent, rule("external-secrets.io", "secretstores", "patch"))}, usual, []string{"a SecretStore names", change}, []string{external, push}},
		{"a new one by server-side apply", []option{grantIn("shop", agent, rule("external-secrets.io", "secretstores", "create,patch", "vault"))}, usual, []string{"a SecretStore names"}, []string{change}},
		{"a ClusterSecretStore", []option{clusterGrant(agent, clusterStores)}, usual, []string{"a ClusterSecretStore names"}, []string{change, external, push}},
		{"a VaultDynamicSecret", []option{grantIn("shop", agent, vaultGenerators)}, usual, []string{"a VaultDynamicSecret names", external}, []string{change, push}},
		{"a ClusterGenerator", []option{clusterGrant(agent, clusterGenerators)}, usual, []string{"a ClusterGenerator names", external}, []string{change, push}},
		{"without the check", []option{grantIn("shop", agent, stores)}, kube.ExternalSecrets{SkipsStoreChecks: true}, []string{"a SecretStore names", push}, []string{change, external}},
		{"a ClusterSecretStore without the check of the others", []option{clusterGrant(agent, clusterStores, stores)}, kube.ExternalSecrets{SkipsStoreChecks: true}, []string{"a ClusterSecretStore names"}, []string{change, external, push}},
		{"what needs no luck comes first", []option{grantIn("shop", agent, vaultGenerators), grantIn("shop", agent, rule("external-secrets.io", "secretstores", "create,patch"))}, usual, []string{"a SecretStore names"}, []string{change, external, push}},
	} {
		snap := snapshot(append(slices.Clone(tt.grants), serviceAccount(agent, nil), syncs(tt.settings))...)
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: "eso/external-secrets"})
		if len(report.Paths) != 1 {
			t.Errorf("%s: %d paths", tt.name, len(report.Paths))
			continue
		}
		note := report.Paths[0].Steps[0].Note
		for _, want := range tt.want {
			if !strings.Contains(note, want) {
				t.Errorf("%s: note = %q, want %q in it", tt.name, note, want)
			}
		}
		for _, not := range tt.not {
			if strings.Contains(note, not) {
				t.Errorf("%s: note = %q, want no %q", tt.name, note, not)
			}
		}
	}
}

// The token that a store gets is for the API server. AWS takes another one, which only the pod has, or whoever may make one.
func TestPaths_TheTokenOfAStoreIsNotForAWS(t *testing.T) {
	const store = "secret-store ServiceAccount/eso/external-secrets > "
	iam := &eks.Inventory{Roles: []*eks.Role{{Name: "admin", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("p")}}}}
	withRole := func(snap *kube.Snapshot) {
		irsa("arn:aws:iam::123456789012:role/admin")(&snap.ServiceAccounts[len(snap.ServiceAccounts)-1])
	}
	for _, tt := range []struct {
		name string
		more []option
		want string
	}{
		{"no token to make", []option{clusterGrant(theESO, allSecrets)}, ""},
		{"a token of itself to make", []option{clusterGrant(theESO, rule("", "serviceaccounts/token", "create"))}, store + "mint-token ServiceAccount/eso/external-secrets > iam-role aws-admin"},
		{"a pod to run", []option{grantIn("eso", agent, createPods)}, "run-as ServiceAccount/eso/external-secrets > iam-role aws-admin"},
	} {
		snap := snapshot(serviceAccount(agent, nil), grantIn("shop", agent, stores), syncs(kube.ExternalSecrets{}, append(tt.more, withRole)...))
		report := mustPaths(t, snap, iam, PathOptions{From: &agent, Goal: GoalAWSAdmin})
		if got := route(report, agent, GoalAWSAdmin); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// The API server takes the token for everything that the account may do, also for impersonation.
func TestPaths_AStoreLeadsToWhomExternalSecretsCanImpersonate(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), grantIn("shop", agent, stores), syncs(kube.ExternalSecrets{}, clusterGrant(theESO, rule("", "users,groups", "impersonate"))))
	report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
	if got, want := route(report, agent, GoalClusterAdmin), "secret-store ServiceAccount/eso/external-secrets > impersonate cluster-admin"; got != want {
		t.Errorf("route = %q, want %q", got, want)
	}
}

// A way that needs no server comes first, but one over a node comes later: it needs a pod of the account on the same one.
func TestPaths_AStoreComesAfterAPodAndBeforeANode(t *testing.T) {
	for _, tt := range []struct{ name, namespace, want string }{
		{"pods in its namespace", "eso", "run-as"},
		{"pods in another one", "shop", "secret-store"},
	} {
		snap := snapshot(serviceAccount(agent, nil), grantIn(tt.namespace, agent, stores, createPods), syncs(kube.ExternalSecrets{}, clusterGrant(theESO, allSecrets)))
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalSecrets})
		if got, want := route(report, agent, GoalSecrets), tt.want+" ServiceAccount/eso/external-secrets > read-secrets secrets"; got != want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, want)
		}
	}
}

// Whoever controls a namespace gets at the controller over a node, so that needs no step of its own.
func TestPaths_ControlOfANamespaceLeadsToExternalSecrets(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), grantIn("shop", agent, everything), podSecurity(true, "shop"), syncs(kube.ExternalSecrets{}, clusterGrant(theESO, allSecrets)))
	report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalSecrets})
	if got, want := route(report, agent, GoalSecrets), "full-control ServiceAccount/eso/external-secrets > read-secrets secrets"; got != want {
		t.Errorf("route = %q, want %q", got, want)
	}
}

// Every namespace has the ServiceAccount "default", which is a member of the group of the namespace also if the input does not name it.
func TestPaths_AStoreLeadsToTheGroupOfADefaultAccount(t *testing.T) {
	asDefault := func(snap *kube.Snapshot) {
		workload("Deployment", "external-secrets", account("eso", "default"), nil, nil)(snap)
		snap.Workloads[len(snap.Workloads)-1].ExternalSecrets = []kube.ExternalSecrets{{}}
	}
	for _, name := range []string{"system:serviceaccounts:eso", "system:serviceaccounts", "system:authenticated"} {
		snap := snapshot(serviceAccount(agent, nil), grantIn("shop", agent, stores), asDefault, clusterGrant(group(name), allSecrets))
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: "group:" + name})
		if len(report.Paths) != 1 || report.Paths[0].Steps[0].Kind != "secret-store" {
			t.Errorf("%s: paths = %+v, want one through a store", name, report.Paths)
		}
	}
}

func TestPaths_AStoreLeadsToEveryControllerThatTakesIt(t *testing.T) {
	second := account("other", "external-secrets")
	other := func(snap *kube.Snapshot) {
		workload("Deployment", "external-secrets", second, nil, nil)(snap)
		snap.Workloads[len(snap.Workloads)-1].ExternalSecrets = []kube.ExternalSecrets{{}}
	}
	for _, reads := range []Subject{theESO, second} {
		snap := snapshot(serviceAccount(agent, nil), grantIn("shop", agent, stores), syncs(kube.ExternalSecrets{}), other, clusterGrant(reads, allSecrets))
		want := "secret-store " + reads.String() + " > read-secrets secrets"
		if got := route(mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalSecrets}), agent, GoalSecrets); got != want {
			t.Errorf("route = %q, want %q", got, want)
		}
	}
}

// While a rollout goes on, a controller of each setting runs.
func TestPaths_AStoreNeedsNoUseIfOneControllerChecksIt(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), grantIn("shop", agent, stores), syncs(kube.ExternalSecrets{SkipsStoreChecks: true}), syncs(kube.ExternalSecrets{}))
	report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: "eso/external-secrets"})
	if len(report.Paths) != 1 || strings.Contains(report.Paths[0].Steps[0].Note, "uses it") {
		t.Errorf("paths = %+v, want one without a condition", report.Paths)
	}
}

// Many workloads of one ServiceAccount are one controller for each of its settings, so the work does not grow with them.
func TestExternalSecrets_CountsEachControllerOnce(t *testing.T) {
	limited := kube.ExternalSecrets{Namespace: "shop"}
	snap := snapshot()
	for _, settings := range []kube.ExternalSecrets{{}, {}, limited, limited} {
		syncs(settings)(snap)
	}
	r, err := newResolver(snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := r.externalSecrets(), []externalSecrets{{kube.ExternalSecrets{}, theESO, false}, {limited, theESO, false}}; !slices.Equal(got, want) {
		t.Errorf("controllers = %+v, want %+v", got, want)
	}
}

func TestWhoCan_ReadASecretThroughAStore(t *testing.T) {
	access, _, err := ParseAccess("get", "secrets", "", "web")
	if err != nil {
		t.Fatal(err)
	}
	for _, reads := range []bool{true, false} {
		more := grantIn("shop", theESO, allSecrets)
		if reads {
			more = clusterGrant(theESO, allSecrets)
		}
		report := mustPaths(t, snapshot(serviceAccount(agent, nil), grantIn("shop", agent, stores), syncs(kube.ExternalSecrets{}, more)), nil, PathOptions{Access: access})
		if got := slices.ContainsFunc(report.Paths, func(p Path) bool { return p.From == agent && p.Steps[0].Kind == "secret-store" }); got != reads {
			t.Errorf("a controller that reads them (%t): listed = %t", reads, got)
		}
	}
}

func TestPaths_WarnsWhenNoKnownControllerTakesAStore(t *testing.T) {
	const end = " of External Secrets where the input has no running controller that takes them: what they reach is not known"
	who := "ServiceAccount/agents/ai-agent"
	other := account("ci", "deploy")
	stopped := func(snap *kube.Snapshot) { snap.Workloads[len(snap.Workloads)-1].Finished = true }
	for _, tt := range []struct {
		name string
		opts []option
		want string // "" for no warning
	}{
		{"no controller", []option{grantIn("shop", agent, stores)}, who + " can write SecretStores" + end},
		{"one that has finished", []option{grantIn("shop", agent, stores), syncs(kube.ExternalSecrets{}), stopped}, who + " can write SecretStores" + end},
		{"every type", []option{clusterGrant(agent, stores, clusterStores, vaultGenerators, clusterGenerators)}, who + " can write ClusterGenerators or ClusterSecretStores or SecretStores or VaultDynamicSecrets" + end},
		{"one to change", []option{grantIn("shop", agent, rule("external-secrets.io", "secretstores", "patch"))}, who + " can write SecretStores" + end},
		{"their API group", []option{grantIn("shop", agent, rule("external-secrets.io", "*", "*"))}, who + " can write SecretStores" + end},
		{"that of the generators", []option{grantIn("shop", agent, rule("generators.external-secrets.io", "*", "*"))}, who + " can write VaultDynamicSecrets" + end},
		{"two writers", []option{grantIn("shop", agent, stores), serviceAccount(other, nil), grantIn("web", other, stores)}, who + " and 1 more can write SecretStores" + end},
		{"a group, and not each of its members", []option{grantIn("shop", group("system:serviceaccounts:agents"), stores)}, "Group/system:serviceaccounts:agents can write SecretStores" + end},
		{"a controller for another namespace", []option{grantIn("shop", agent, stores), syncs(kube.ExternalSecrets{Namespace: "web"})}, who + " can write SecretStores" + end},
		{"a controller", []option{clusterGrant(agent, stores, clusterStores, vaultGenerators, clusterGenerators), syncs(kube.ExternalSecrets{})}, ""},
		{"the controller itself, for what it does not take", []option{syncs(kube.ExternalSecrets{Namespace: "web", IgnoresClusterStores: true}, clusterGrant(theESO, rule("external-secrets.io", "secretstores,clustersecretstores", "update,patch")), grantIn("shop", theESO, stores))}, ""},
		{"a ClusterSecretStore in a Role", []option{grantIn("shop", agent, clusterStores)}, ""},
		{"ExternalSecrets", []option{grantIn("shop", agent, rule("external-secrets.io", "externalsecrets", "create"))}, ""},
		{"nobody names External Secrets", []option{clusterGrant(agent, rule("*", "*", "create"))}, ""},
	} {
		report := mustPaths(t, snapshot(append(slices.Clone(tt.opts), serviceAccount(agent, nil))...), nil, PathOptions{Goal: GoalClusterAdmin})
		var got []string
		for _, warning := range report.Warnings {
			if strings.Contains(warning, "External Secrets") {
				got = append(got, warning)
			}
		}
		if tt.want == "" && len(got) != 0 || tt.want != "" && !slices.Equal(got, []string{tt.want}) {
			t.Errorf("%s: warnings = %q, want %q", tt.name, got, tt.want)
		}
	}
}
