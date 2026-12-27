package audit

import (
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

var (
	theIssuer  = account("certs", "cert-manager")
	installed  = kube.CertManager{ClusterNamespace: "certs"}
	allSecrets = rule("", "secrets", "get,list,watch")

	issuers        = rule("cert-manager.io", "issuers", "create")
	clusterIssuers = rule("cert-manager.io", "clusterissuers", "create")
)

// issues is a running cert-manager with these settings, whose ServiceAccount has more.
func issues(settings kube.CertManager, more ...option) option {
	return func(snap *kube.Snapshot) {
		serviceAccount(theIssuer, nil)(snap)
		workload("Deployment", theIssuer.Name, theIssuer, nil, nil)(snap)
		snap.Workloads[len(snap.Workloads)-1].CertManagers = []kube.CertManager{settings}
		for _, o := range more {
			o(snap)
		}
	}
}

// cert-manager sends the Secret that an Issuer names to the server that it names. Its threat model says that whoever may write
// Issuers may as well read the Secrets of the namespace.
func TestPaths_AnIssuerReadsSecrets(t *testing.T) {
	const via = issuerStep + " " + GoalSecrets
	readsAll := clusterGrant(theIssuer, allSecrets)
	in := func(namespace, resource, verbs string) option {
		return grantIn(namespace, agent, rule("cert-manager.io", resource, verbs))
	}
	everywhere := func(resource, verbs string) option {
		return clusterGrant(agent, rule("cert-manager.io", resource, verbs))
	}
	named := rule("cert-manager.io", "issuers", "create,patch", "ca")
	inSystem := kube.CertManager{ClusterNamespace: "kube-system"}
	both := func(a, b option) option { return func(snap *kube.Snapshot) { a(snap); b(snap) } }
	for _, tt := range []struct {
		name  string
		grant option
		runs  option
		want  string
	}{
		{"new Issuers everywhere", everywhere("issuers", "create"), issues(installed, readsAll), via},
		{"in kube-system", in("kube-system", "issuers", "create"), issues(installed, readsAll), via},
		{"by server-side apply", grantIn("kube-system", agent, named), issues(installed, readsAll), via},
		{"one to change", in("kube-system", "issuers", "patch"), issues(installed, readsAll), via},
		{"one to replace", in("kube-system", "issuers", "update"), issues(installed, readsAll), via},
		{"every type of cert-manager", in("kube-system", "*", "*"), issues(installed, readsAll), via},
		{"in another namespace", in("shop", "issuers", "create"), issues(installed, readsAll), ""},
		{"reading and deleting", everywhere("issuers,clusterissuers", "get,list,watch,delete"), issues(installed, readsAll), ""},
		{"their status alone", everywhere("issuers/status,clusterissuers/status", "patch,update"), issues(installed, readsAll), ""},
		{"Certificates", everywhere("certificates,certificaterequests", "create,patch"), issues(installed, readsAll), ""},
		{"an Issuer of somebody else", clusterGrant(agent, rule("other.io", "issuers", "create")), issues(installed, readsAll), ""},
		{"no controller", everywhere("issuers", "create"), serviceAccount(theIssuer, nil), ""},
		{"a controller that reads no Secrets", everywhere("issuers", "create"), issues(installed), ""},
		{"a controller that only makes and deletes Secrets", everywhere("issuers", "create"), issues(installed, clusterGrant(theIssuer, rule("", "secrets", "create,delete"))), ""},
		{"a controller that reads a named Secret", everywhere("issuers", "create"), issues(installed, clusterGrant(theIssuer, rule("", "secrets", "get", "ca"))), ""},
		{"a controller that may do everything", everywhere("issuers", "create"), issues(installed, clusterGrant(theIssuer, everything)), via},
		{"a controller that reads those of kube-system", everywhere("issuers", "create"), issues(installed, grantIn("kube-system", theIssuer, allSecrets)), via},
		{"a controller that reads those of another namespace", everywhere("issuers", "create"), issues(installed, grantIn("shop", theIssuer, allSecrets)), ""},
		{"a controller for this namespace", in("kube-system", "issuers", "create"), issues(kube.CertManager{Namespace: "kube-system"}, readsAll), via},
		{"a controller for another namespace", everywhere("issuers", "create"), issues(kube.CertManager{Namespace: "shop"}, readsAll), ""},
		{"a ClusterIssuer, for kube-system", everywhere("clusterissuers", "create"), issues(inSystem, readsAll), via},
		{"a ClusterIssuer to change", everywhere("clusterissuers", "patch"), issues(inSystem, readsAll), via},
		{"a ClusterIssuer, for another namespace", everywhere("clusterissuers", "create"), issues(installed, readsAll), ""},
		{"a ClusterIssuer in a Role, which gives nothing", in("kube-system", "clusterissuers", "create"), issues(inSystem, readsAll), ""},
		{"a ClusterIssuer to patch in a Role, next to a name to create", both(in("kube-system", "clusterissuers", "patch"), clusterGrant(agent, rule("cert-manager.io", "clusterissuers", "create", "ca"))), issues(inSystem, readsAll), ""},
		{"a ClusterIssuer where only one namespace counts", everywhere("clusterissuers", "create"), issues(kube.CertManager{ClusterNamespace: "kube-system", Namespace: "kube-system"}, readsAll), ""},
	} {
		report := mustPaths(t, snapshot(serviceAccount(agent, nil), tt.grant, tt.runs), nil, PathOptions{From: &agent, Goal: GoalSecrets})
		if got := route(report, agent, GoalSecrets); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestWhoCan_ReadASecretThroughAnIssuer(t *testing.T) {
	readsAll := clusterGrant(theIssuer, allSecrets)
	for _, tt := range []struct {
		name           string
		grant          option
		runs           option
		verb, what, in string
		want           bool
	}{
		{"in the namespace", grantIn("shop", agent, issuers), issues(installed, readsAll), "get", "secrets", "shop", true},
		{"a named one", grantIn("shop", agent, issuers), issues(installed, readsAll), "get", "secrets/db", "shop", true},
		{"in some namespace", grantIn("shop", agent, issuers), issues(installed, readsAll), "get", "secrets", "", true},
		{"in another namespace", grantIn("shop", agent, issuers), issues(installed, readsAll), "get", "secrets", "web", false},
		{"from every namespace", clusterGrant(agent, issuers), issues(installed, readsAll), "get", "secrets", "web", true},
		{"a ClusterIssuer, in that of cert-manager", clusterGrant(agent, clusterIssuers), issues(installed, readsAll), "get", "secrets", "certs", true},
		{"a ClusterIssuer, elsewhere", clusterGrant(agent, clusterIssuers), issues(installed, readsAll), "get", "secrets", "shop", false},
		{"listing them", grantIn("shop", agent, issuers), issues(installed, readsAll), "list", "secrets", "shop", false},
		{"ConfigMaps", grantIn("shop", agent, issuers), issues(installed, clusterGrant(theIssuer, rule("", "configmaps,secrets", "get"))), "get", "configmaps", "shop", false},
		{"the one that the controller may read", grantIn("shop", agent, issuers), issues(installed, clusterGrant(theIssuer, rule("", "secrets", "get", "db"))), "get", "secrets/db", "shop", true},
		{"one that the controller may not read", grantIn("shop", agent, issuers), issues(installed, clusterGrant(theIssuer, rule("", "secrets", "get", "db"))), "get", "secrets/ca", "shop", false},
		{"where the controller may not read", grantIn("shop", agent, issuers), issues(installed, grantIn("web", theIssuer, allSecrets)), "get", "secrets", "", false},
	} {
		access, _, err := ParseAccess(tt.verb, tt.what, "", tt.in)
		if err != nil {
			t.Fatal(err)
		}
		report := mustPaths(t, snapshot(serviceAccount(agent, nil), tt.grant, tt.runs), nil, PathOptions{Access: access})
		if got := slices.ContainsFunc(report.Paths, func(p Path) bool { return p.From == agent && p.Steps[0].Kind == issuerStep }); got != tt.want {
			t.Errorf("%s: listed = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// An Issuer can name a ServiceAccount too. cert-manager makes a token of it only where RBAC lets it: by default, that is its own
// ServiceAccount until 1.20, and none in 1.22.
func TestPaths_AnIssuerGetsATokenThatTheControllerMayMake(t *testing.T) {
	deployer, stranger := account("shop", "deployer"), account("web", "deployer")
	const (
		viaDeployer = issuerStep + " ServiceAccount/shop/deployer > full-control cluster-admin"
		viaStranger = issuerStep + " ServiceAccount/web/deployer > full-control cluster-admin"
	)
	tokens := func(names ...string) rbacv1.PolicyRule { return rule("", "serviceaccounts/token", "create", names...) }
	for _, tt := range []struct {
		name  string
		grant option
		runs  option
		admin Subject
		want  string
	}{
		{"none", grantIn("shop", agent, issuers), issues(installed, clusterGrant(theIssuer, allSecrets)), deployer, ""},
		{"every one", grantIn("shop", agent, issuers), issues(installed, clusterGrant(theIssuer, tokens())), deployer, viaDeployer},
		{"every one, for one of another namespace", grantIn("shop", agent, issuers), issues(installed, clusterGrant(theIssuer, tokens())), stranger, ""},
		{"this one", grantIn("shop", agent, issuers), issues(installed, grantIn("shop", theIssuer, tokens("deployer"))), deployer, viaDeployer},
		{"another one", grantIn("shop", agent, issuers), issues(installed, grantIn("shop", theIssuer, tokens("other"))), deployer, ""},
		{"those of another namespace", grantIn("shop", agent, issuers), issues(installed, grantIn("web", theIssuer, tokens())), deployer, ""},
		{"Issuers everywhere, tokens in one namespace", clusterGrant(agent, issuers), issues(installed, grantIn("web", theIssuer, tokens())), stranger, viaStranger},
		{"Issuers everywhere, tokens in another", clusterGrant(agent, issuers), issues(installed, grantIn("shop", theIssuer, tokens())), stranger, ""},
		{"Issuers everywhere, this name", clusterGrant(agent, issuers), issues(installed, clusterGrant(theIssuer, tokens("deployer"))), stranger, viaStranger},
		{"a controller that may do everything", grantIn("shop", agent, issuers), issues(installed, clusterGrant(theIssuer, everything)), deployer, viaDeployer},
	} {
		snap := snapshot(serviceAccount(agent, nil), serviceAccount(deployer, nil), serviceAccount(stranger, nil), clusterGrant(tt.admin, everything), tt.grant, tt.runs)
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalClusterAdmin})
		if got := route(report, agent, GoalClusterAdmin); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
		}
	}

	// So a ClusterIssuer of a default installation gets every Secret until 1.20.
	snap := snapshot(serviceAccount(agent, nil), clusterGrant(agent, clusterIssuers), issues(installed, clusterGrant(theIssuer, allSecrets), grantIn("certs", theIssuer, tokens("cert-manager"))))
	if got, want := route(mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalSecrets}), agent, GoalSecrets), issuerStep+" ServiceAccount/certs/cert-manager > read-secrets secrets"; got != want {
		t.Errorf("route = %q, want %q", got, want)
	}
}

func TestPaths_SaysWhatAnIssuerDoes(t *testing.T) {
	const change = "if there is one to change"
	deployer := account("shop", "deployer")
	runs := issues(kube.CertManager{ClusterNamespace: "kube-system"}, clusterGrant(theIssuer, allSecrets, rule("", "serviceaccounts/token", "create")))
	for _, tt := range []struct {
		name      string
		rule      rbacv1.PolicyRule
		goal      string
		want, not []string
	}{
		{"an Issuer", issuers, GoalSecrets, []string{"a Secret", "an Issuer names"}, []string{change, "token"}},
		{"one to change", rule("cert-manager.io", "issuers", "patch"), GoalSecrets, []string{"an Issuer names", change}, nil},
		{"one by server-side apply, which need not be there", rule("cert-manager.io", "issuers", "create,patch", "ca"), GoalSecrets, []string{"an Issuer names"}, []string{change}},
		{"a ClusterIssuer", clusterIssuers, GoalSecrets, []string{"a Secret in namespace kube-system", "a ClusterIssuer names"}, []string{change}},
		{"what needs no luck comes first", rule("cert-manager.io", "issuers,clusterissuers", "create,patch"), GoalSecrets, nil, []string{change}},
		{"a token", issuers, "shop/deployer", []string{"a token of the ServiceAccount", "an Issuer names"}, []string{change}},
	} {
		report := mustPaths(t, snapshot(serviceAccount(agent, nil), serviceAccount(deployer, nil), clusterGrant(agent, tt.rule), runs), nil, PathOptions{From: &agent, Goal: tt.goal})
		if len(report.Paths) != 1 || report.Paths[0].Steps[0].Kind != issuerStep {
			t.Errorf("%s: paths = %+v", tt.name, report.Paths)
			continue
		}
		note := report.Paths[0].Steps[0].Note
		if slices.ContainsFunc(tt.want, func(s string) bool { return !strings.Contains(note, s) }) || slices.ContainsFunc(tt.not, func(s string) bool { return strings.Contains(note, s) }) {
			t.Errorf("%s: note = %q, want %q and not %q in it", tt.name, note, tt.want, tt.not)
		}
	}
}

// Ways that need nothing else are the ones to show.
func TestPaths_AnIssuerComesAfterWhatNeedsLess(t *testing.T) {
	deployer := account("shop", "deployer")
	for _, tt := range []struct {
		name string
		more rbacv1.PolicyRule
		want string
	}{
		{"a pod", createPods, "run-as"},
		{"a token of its own", rule("", "serviceaccounts/token", "create"), "mint-token"},
	} {
		snap := snapshot(serviceAccount(agent, nil), serviceAccount(deployer, nil), grantIn("shop", agent, issuers, tt.more), issues(installed, clusterGrant(theIssuer, rule("", "serviceaccounts/token", "create"))))
		if got, want := route(mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: "shop/deployer"}), agent, deployer.String()), tt.want+" ServiceAccount/shop/deployer"; got != want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, want)
		}
	}
	changed := rule("cert-manager.io", "issuers", "patch")
	for _, tt := range []struct {
		name  string
		grant option
		want  string
	}{
		{"reading them", clusterGrant(agent, issuers, readSecrets), "read-secrets"},
		{"binding cluster-admin in kube-system", grantIn("kube-system", agent, issuers, rbacRule("clusterroles", "bind"), rbacRule("rolebindings", "create")), "rbac-escalate"},
		{"binding cluster-admin", clusterGrant(agent, issuers, rbacRule("clusterroles", "bind"), rbacRule("clusterrolebindings", "create")), "rbac-escalate"},
		{"impersonating system:masters", clusterGrant(agent, issuers, rule("", "users,groups", "impersonate")), "impersonate"},
		{"a webhook, which needs no Issuer to change", clusterGrant(agent, changed, rule("admissionregistration.k8s.io", "mutatingwebhookconfigurations", "create")), "admission-control"},
	} {
		snap := snapshot(serviceAccount(agent, nil), tt.grant, issues(installed, clusterGrant(theIssuer, allSecrets)))
		if got, want := route(mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalSecrets}), agent, GoalSecrets), tt.want+" secrets"; got != want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, want)
		}
	}
}

func TestPaths_WarnsWhenNothingTakesAnIssuer(t *testing.T) {
	const (
		end  = " of cert-manager where the input has no running controller for them that may read Secrets: which ones these get is not known"
		who  = "ServiceAccount/agents/ai-agent can write "
		both = who + "ClusterIssuers or Issuers" + end
	)
	limited, readsAll := kube.CertManager{Namespace: "web"}, clusterGrant(theIssuer, allSecrets)
	stopped := func(snap *kube.Snapshot) { snap.Workloads[len(snap.Workloads)-1].Finished = true }
	for _, tt := range []struct {
		name string
		opts []option
		want string // "" for no warning
	}{
		{"an Issuer", []option{grantIn("shop", agent, issuers)}, who + "Issuers" + end},
		{"a ClusterIssuer to change", []option{clusterGrant(agent, rule("cert-manager.io", "clusterissuers", "patch"))}, who + "ClusterIssuers" + end},
		{"every type of cert-manager", []option{clusterGrant(agent, rule("cert-manager.io", "*", "*"))}, both},
		{"nobody names either", []option{clusterGrant(agent, rule("*", "*", "create"))}, ""},
		{"reading", []option{clusterGrant(agent, rule("cert-manager.io", "issuers,clusterissuers", "get"))}, ""},
		{"Certificates", []option{clusterGrant(agent, rule("cert-manager.io", "certificates", "create"))}, ""},
		{"a group, and not each of its members", []option{grantIn("shop", group("system:serviceaccounts:agents"), issuers)}, "Group/system:serviceaccounts:agents can write Issuers" + end},
		{"a controller", []option{clusterGrant(agent, issuers, clusterIssuers), issues(installed, readsAll)}, ""},
		{"a controller whose permissions are not in the input", []option{grantIn("shop", agent, issuers), issues(installed)}, who + "Issuers" + end},
		{"a controller that does not run", []option{grantIn("shop", agent, issuers), issues(installed, readsAll), stopped}, who + "Issuers" + end},
		{"a controller for another namespace", []option{grantIn("shop", agent, issuers), issues(limited, readsAll)}, who + "Issuers" + end},
		{"every namespace, a controller for one", []option{clusterGrant(agent, issuers), issues(limited, readsAll)}, ""},
		{"cert-manager itself, which may change the status of all", []option{issues(limited, readsAll, clusterGrant(theIssuer, rule("cert-manager.io", "issuers,clusterissuers", "patch,update")))}, ""},
		{"a ClusterIssuer, a controller for one namespace", []option{clusterGrant(agent, clusterIssuers), issues(limited, readsAll)}, who + "ClusterIssuers" + end},
	} {
		report := mustPaths(t, snapshot(append(tt.opts, serviceAccount(agent, nil))...), nil, PathOptions{Goal: GoalSecrets})
		var got []string
		for _, warning := range report.Warnings {
			if strings.Contains(warning, "of cert-manager") {
				got = append(got, warning)
			}
		}
		if tt.want == "" && len(got) != 0 || tt.want != "" && !slices.Equal(got, []string{tt.want}) {
			t.Errorf("%s: warnings = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// In the namespace of Velero, a Secret has the credentials for the storage of the backups.
func TestPaths_AnIssuerNextToVeleroDestroysItsBackups(t *testing.T) {
	for namespace, isLost := range map[string]bool{"velero": true, "shop": false} {
		way, note := lossOf(t, ordersDB(corev1.PersistentVolumeReclaimDelete), copied(kube.Copy{Namespace: "velero", Name: "nightly", Taken: "2026-12-20", Location: "default"}),
			issues(installed, clusterGrant(theIssuer, allSecrets)), grantIn("shop", agent, rule("", "persistentvolumeclaims", "delete")), grantIn(namespace, agent, issuers))
		if (way != "") != isLost || isLost && !strings.Contains(note, storageNote+"; cert-manager sends a Secret") {
			t.Errorf("%s: way = %q, note = %q", namespace, way, note)
		}
	}
}

// What cert-manager may read by name counts if it is the Secret for the storage. Reading it without cert-manager is the shorter story.
func TestPaths_AnIssuerNextToVeleroReadsTheSecretForItsStorage(t *testing.T) {
	runsVelero := workload("Deployment", "velero", account("velero", "velero"), nil, nil)
	reads := func(name string) option { return grantIn("velero", theIssuer, rule("", "secrets", "get", name)) }
	for _, tt := range []struct {
		name  string
		reads option
		more  []option
		want  string // in the note, "" for no path
	}{
		{"by its name", reads("cloud-credentials"), []option{runsVelero}, "create on issuers"},
		{"another one", reads("other"), []option{runsVelero}, ""},
		{"another one, where no pod of Velero tells which it is", reads("other"), nil, "create on issuers"},
		{"without cert-manager", clusterGrant(theIssuer, allSecrets), []option{runsVelero, grantIn("velero", agent, readSecrets)}, "get on secrets"},
	} {
		opts := []option{ordersDB(corev1.PersistentVolumeReclaimDelete), copied(kube.Copy{Namespace: "velero", Name: "nightly", Taken: "2026-12-20", Location: "default", Secrets: []string{"cloud-credentials"}}),
			issues(installed, tt.reads),
			grantIn("shop", agent, rule("", "persistentvolumeclaims", "delete")), grantIn("velero", agent, issuers)}
		way, note := lossOf(t, append(opts, tt.more...)...)
		if (way != "") != (tt.want != "") || !strings.Contains(note, tt.want) {
			t.Errorf("%s: way = %q, note = %q, want %q in it", tt.name, way, note, tt.want)
		}
	}
}

// EKS Pod Identity takes only a token that is bound to a pod, and that of an Issuer is not.
func TestRoleNote_ATokenOfAnIssuerIsNotBoundToAPod(t *testing.T) {
	for kind, want := range map[string]bool{"mint-token": true, issuerStep: true, "run-as": false, workflowStep: false} {
		if got := isMinted([]PathStep{{Kind: "exec-into"}, {Kind: kind}}); got != want {
			t.Errorf("%s: isMinted = %v, want %v", kind, got, want)
		}
	}
	if isMinted(nil) {
		t.Error("no step: isMinted = true")
	}
}

// A manifest can name the controller any number of times.
func TestCertManagers_TakesEachSettingOnce(t *testing.T) {
	limited := kube.CertManager{ClusterNamespace: "kube-system", Namespace: "shop"}
	snap := snapshot(issues(installed, clusterGrant(theIssuer, allSecrets)), issues(installed), issues(limited))
	for i := range snap.Workloads {
		snap.Workloads[i].CertManagers = slices.Repeat(snap.Workloads[i].CertManagers, 3)
	}
	r, err := newResolver(snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	controllers := r.certManagers(nil)
	got := make([]kube.CertManager, 0, len(controllers))
	for _, c := range controllers {
		got = append(got, c.CertManager)
	}
	if !slices.Equal(got, []kube.CertManager{installed, limited}) {
		t.Errorf("controllers = %+v, want each setting once", got)
	}
}

func TestComparePaths_AnIssuer(t *testing.T) {
	base := []option{serviceAccount(agent, nil), clusterGrant(agent, issuers)}
	before := snapshot(base...)
	after := snapshot(append(slices.Clone(base), issues(installed, clusterGrant(theIssuer, allSecrets)))...)
	c, err := ComparePaths(before, after, after, nil, PathOptions{From: &agent, Goal: GoalSecrets})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Added) != 1 || c.Added[0].Steps[0].Kind != issuerStep {
		t.Errorf("added = %+v, want the way through the new controller", c.Added)
	}
}
