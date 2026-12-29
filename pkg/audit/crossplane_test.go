package audit

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

var (
	theXP       = account("xp", "crossplane")
	theRBAC     = account("xp", "rbac-manager")
	theProvider = account("xp", "provider-kubernetes-0c8c6f65a97f")
	theNamed    = account("xp", "deployer") // of a package with a runtime config that names it

	compositions = rule("apiextensions.crossplane.io", "compositions", "create")
	packages     = rule("pkg.crossplane.io", "providers", "create")
	readsSecrets = rule("", "secrets", "get")
)

// runsPart is a workload that runs as s, with these parts of Crossplane.
func runsPart(s Subject, labels map[string]string, parts ...kube.CrossplanePart) option {
	return func(snap *kube.Snapshot) {
		serviceAccount(s, nil)(snap)
		workload("Deployment", s.Name, s, nil, labels)(snap)
		snap.Workloads[len(snap.Workloads)-1].Crossplane = parts
	}
}

// all are several options in one.
func all(opts ...option) option {
	return func(snap *kube.Snapshot) {
		for _, o := range opts {
			o(snap)
		}
	}
}

func packageLabels(kind, revision string) map[string]string {
	return map[string]string{"pkg.crossplane.io/" + kind: "a", kube.CrossplaneRevisionLabel: revision}
}

var (
	core       = runsPart(theXP, nil, kube.CrossplanePart{Is: kube.CrossplaneCore, Packages: "xp"})
	operating  = runsPart(theXP, nil, kube.CrossplanePart{Is: kube.CrossplaneCore, Packages: "xp", RunsOperations: true})
	external   = runsPart(theXP, nil, kube.CrossplanePart{Is: kube.CrossplaneCore})
	rbacPart   = runsPart(theRBAC, nil, kube.CrossplanePart{Is: kube.CrossplaneRBACManager})
	kubernetes = runsPart(theProvider, packageLabels("provider", theProvider.Name), kube.CrossplanePart{Is: kube.CrossplaneKubernetes})
	named      = runsPart(theNamed, packageLabels("function", "function-a-1"))
)

func xpHelm(s Subject) option {
	return runsPart(s, packageLabels("provider", s.Name), kube.CrossplanePart{Is: kube.CrossplaneHelm})
}

// Crossplane and its providers make what others describe, so whoever may write that gets what they may do.
func TestPaths_LeadThroughCrossplane(t *testing.T) {
	const (
		objects, releases = "kubernetes.crossplane.io", "helm.crossplane.io"
		ext, pkg, ops     = "apiextensions.crossplane.io", "pkg.crossplane.io", "ops.crossplane.io"
	)
	can := func(group, resource, verbs string, names ...string) option {
		return clusterGrant(agent, rule(group, resource, verbs, names...))
	}
	in := func(group, resource, verbs string) option {
		return grantIn("shop", agent, rule(group, resource, verbs))
	}
	providers := all(core, kubernetes, clusterGrant(theProvider, readsSecrets))
	composes := all(core, clusterGrant(theXP, readsSecrets))
	const (
		viaObject  = "crossplane-object ServiceAccount/xp/provider-kubernetes-0c8c6f65a97f > read-secrets secrets"
		viaCompose = "crossplane-compose ServiceAccount/xp/crossplane > read-secrets secrets"
		viaPackage = "crossplane-package ServiceAccount/xp/crossplane > read-secrets secrets"
		viaNamed   = "crossplane-package ServiceAccount/xp/deployer > read-secrets secrets"
		viaOwn     = "crossplane-package ServiceAccount/xp/provider-kubernetes-0c8c6f65a97f > read-secrets secrets"
	)
	helm := account("xp", "provider-helm-1")
	named := all(core, named, clusterGrant(theNamed, readsSecrets))
	theFunction := account("xp", "function-a-1")
	elsewhere := runsPart(account("web", "deployer"), packageLabels("function", "function-a-1"))
	for _, tt := range []struct {
		name  string
		grant option
		runs  option
		want  string
	}{
		{"a new Object", can(objects, "objects", "create"), providers, viaObject},
		{"a changed Object", can(objects, "objects", "patch"), providers, viaObject},
		{"an updated Object", can(objects, "objects", "update"), providers, viaObject},
		{"a changed Object with a name", can(objects, "objects", "patch", "db"), providers, viaObject},
		{"apply of an Object with a name", can(objects, "objects", "patch,create", "db"), providers, viaObject},
		{"reading Objects", can(objects, "objects", "get,list,watch,delete"), providers, ""},
		{"the status of Objects", can(objects, "objects/status", "patch,update"), providers, ""},
		{"an Object in a namespace", in("kubernetes.m.crossplane.io", "objects", "create"), providers, viaObject},
		{"a Role for the kind without a namespace", in(objects, "objects", "create,patch"), providers, ""},
		{"a ProviderConfig", can(objects, "providerconfigs", "create,patch"), providers, ""},
		{"an Object without Crossplane itself", can(objects, "objects", "create"), all(kubernetes, clusterGrant(theProvider, readsSecrets)), viaObject},
		{"a Release for the other provider", can(releases, "releases", "create"), providers, ""},
		{"an Object for the other provider", can(objects, "objects", "create"), all(core, xpHelm(helm), clusterGrant(helm, readsSecrets)), ""},
		{"a Release", can(releases, "releases", "create"), all(core, xpHelm(helm), clusterGrant(helm, readsSecrets)), "crossplane-object ServiceAccount/xp/provider-helm-1 > read-secrets secrets"},
		{"a Release in a namespace", in("helm.m.crossplane.io", "releases", "patch"), all(core, xpHelm(helm), clusterGrant(helm, readsSecrets)), "crossplane-object ServiceAccount/xp/provider-helm-1 > read-secrets secrets"},

		{"a new Composition", can(ext, "compositions", "create"), composes, viaCompose},
		{"a changed Composition", can(ext, "compositions", "update"), composes, viaCompose},
		{"a Role for Compositions", in(ext, "compositions", "create,update"), composes, ""},
		{"a definition of composite resources", can(ext, "compositeresourcedefinitions", "create,patch"), composes, ""},
		{"an Operation where they are off", can(ops, "operations", "create"), composes, ""},
		{"an Operation", can(ops, "operations", "create"), all(operating, clusterGrant(theXP, readsSecrets)), viaCompose},
		{"a CronOperation", can(ops, "cronoperations", "patch"), all(operating, clusterGrant(theXP, readsSecrets)), viaCompose},
		{"a WatchOperation", can(ops, "watchoperations", "create"), all(operating, clusterGrant(theXP, readsSecrets)), viaCompose},

		{"a Provider, with the RBAC manager", can(pkg, "providers", "create"), all(core, rbacPart), "crossplane-package secrets"},
		{"a changed Provider, with the RBAC manager", can(pkg, "providers", "patch"), all(core, rbacPart), "crossplane-package secrets"},
		{"a Function, which can bring a Provider", can(pkg, "functions", "create"), all(core, rbacPart), "crossplane-package secrets"},
		{"a Provider where somebody else runs packages", can(pkg, "providers", "create"), all(external, rbacPart), ""},
		{"a Provider without the RBAC manager", can(pkg, "providers", "create"), core, ""},
		{"a Provider, which can bring a Composition", can(pkg, "providers", "create"), composes, viaPackage},
		{"a Configuration", can(pkg, "configurations", "create"), composes, viaPackage},
		{"a Configuration where somebody else runs packages", can(pkg, "configurations", "create"), all(external, clusterGrant(theXP, readsSecrets)), viaPackage},
		{"a Function with the runtime config of another", can(pkg, "functions", "create"), named, viaNamed},
		{"a Function, for an account that Crossplane made", can(pkg, "functions", "create,patch"), providers, ""},
		{"an image config", can(pkg, "imageconfigs", "create"), providers, viaOwn},
		{"a changed revision of a Provider", can(pkg, "providerrevisions", "patch"), providers, viaOwn},
		{"a changed revision of a Function, where only a Provider runs", can(pkg, "functionrevisions", "update"), providers, ""},
		{"a changed revision of a Function", can(pkg, "functionrevisions", "update"), named, viaNamed},
		{"a changed revision of a Function, as the account with its name", can(pkg, "functionrevisions", "patch"), all(core, runsPart(theFunction, packageLabels("function", theFunction.Name)), clusterGrant(theFunction, readsSecrets)), "crossplane-package ServiceAccount/xp/function-a-1 > read-secrets secrets"},
		{"a changed revision of a Provider, where only a Function runs", can(pkg, "providerrevisions", "patch"), all(core, runsPart(theFunction, packageLabels("function", theFunction.Name)), clusterGrant(theFunction, readsSecrets)), ""},
		{"a changed revision with its name, for a package that runs elsewhere", can(pkg, "functionrevisions", "patch", "function-a-1"), all(core, elsewhere, clusterGrant(account("web", "deployer"), readsSecrets)), ""},
		{"an image config, for a package that runs elsewhere", can(pkg, "imageconfigs", "create"), all(core, elsewhere, clusterGrant(account("web", "deployer"), readsSecrets)), ""},
		{"a changed revision with its name", can(pkg, "providerrevisions", "patch", theProvider.Name), providers, viaOwn},
		{"a changed revision with the name of another", can(pkg, "providerrevisions", "patch", "provider-helm-1"), providers, ""},
		{"a changed revision, for the account that a runtime config names", can(pkg, "providerrevisions", "patch", "other"), named, viaNamed},
		{"a changed revision and a new runtime config", all(can(pkg, "providerrevisions", "patch"), can(pkg, "deploymentruntimeconfigs", "create")), all(core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), viaNamed},
		{"a changed revision and a new runtime config where somebody else runs packages", all(can(pkg, "providerrevisions", "patch"), can(pkg, "deploymentruntimeconfigs", "create")), all(external, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), ""},
		{"a new revision, for any account there", can(pkg, "functionrevisions", "create"), all(core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), viaNamed},
		{"a changed revision, for an account without a package", can(pkg, "functionrevisions", "patch"), all(core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), ""},
		{"a new revision, for an account of another namespace", can(pkg, "functionrevisions", "create"), all(core, clusterGrant(account("web", "a"), readsSecrets), serviceAccount(account("web", "a"), nil)), ""},
		{"a changed runtime config", can(pkg, "deploymentruntimeconfigs", "patch"), all(core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), viaNamed},
		{"a new runtime config, which no package uses", can(pkg, "deploymentruntimeconfigs", "create"), all(core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), ""},
		{"a changed runtime config where somebody else runs packages", can(pkg, "deploymentruntimeconfigs", "patch"), all(external, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), ""},
		{"the lock, which names packages to install", can(pkg, "locks", "patch"), all(core, rbacPart), "crossplane-package secrets"},
		{"the lock, for a Composition", can(pkg, "locks", "update"), composes, viaPackage},
		{"reading the lock", can(pkg, "locks", "get,list,watch"), all(composes, rbacPart), ""},
		{"a new revision of a Configuration", can(pkg, "configurationrevisions", "create"), composes, viaPackage},
		{"a changed revision of a Configuration", can(pkg, "configurationrevisions", "patch"), composes, viaPackage},
		{"a new revision of a Composition", can(ext, "compositionrevisions", "create"), composes, viaCompose},
		{"a changed revision of a Composition", can(ext, "compositionrevisions", "patch,update"), composes, ""},
		{"an image config without a package that runs", can(pkg, "imageconfigs", "create"), composes, viaPackage},
		{"an image config where somebody else runs packages", can(pkg, "imageconfigs", "patch"), all(external, clusterGrant(theXP, readsSecrets)), viaPackage},
		{"an image config, with the RBAC manager", can(pkg, "imageconfigs", "create"), all(core, rbacPart), "crossplane-package secrets"},
		{"a new revision of a Provider, with the RBAC manager", can(pkg, "providerrevisions", "create"), all(core, rbacPart), "crossplane-package secrets"},
		{"a new revision of a Function, with the RBAC manager", can(pkg, "functionrevisions", "create"), all(core, rbacPart), ""},
		{"a changed controller config", can(pkg, "controllerconfigs", "update"), all(core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), viaNamed},
		{"a new controller config", can(pkg, "controllerconfigs", "create"), all(core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), ""},
		{"a Function and its runtime config", can(pkg, "functions,deploymentruntimeconfigs", "create"), all(core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), viaNamed},
		{"a changed Provider and a controller config", can(pkg, "providers,controllerconfigs", "patch"), all(core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), viaNamed},
		{"a Configuration and a runtime config", can(pkg, "configurations,deploymentruntimeconfigs", "create"), all(core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), ""},
		{"a Function and its runtime config where somebody else runs packages", can(pkg, "functions,deploymentruntimeconfigs", "create"), all(external, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), ""},
		{"apply of a revision with the name of an account", can(pkg, "functionrevisions", "create,patch", "deployer"), all(core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), viaNamed},
		{"apply of a revision with another name", can(pkg, "functionrevisions", "create,patch", "other"), all(core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)), ""},
		{"a Function, for a package that runs elsewhere", can(pkg, "functions", "create"), all(core, elsewhere, clusterGrant(account("web", "deployer"), readsSecrets)), ""},
		{"a changed revision, for a package that runs elsewhere", can(pkg, "functionrevisions", "patch"), all(core, elsewhere, clusterGrant(account("web", "deployer"), readsSecrets)), ""},
		{"every package", can(pkg, "*", "*"), all(core, rbacPart), "crossplane-package secrets"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := mustPaths(t, snapshot(serviceAccount(agent, nil), tt.grant, tt.runs), nil, PathOptions{From: &agent, Goal: GoalSecrets})
			if got := route(report, agent, GoalSecrets); got != tt.want {
				t.Errorf("route = %q, want %q", got, tt.want)
			}
		})
	}
}

// A role of its own for the packages of a team can run in another namespace than Crossplane.
func TestPaths_ARuntimeConfigLeadsToWhereThePackagesRun(t *testing.T) {
	there, here := account("runs", "deployer"), theNamed
	split := runsPart(theXP, nil, kube.CrossplanePart{Is: kube.CrossplaneCore, Packages: "runs"})
	for s, want := range map[Subject]string{there: "crossplane-package ServiceAccount/runs/deployer > read-secrets secrets", here: ""} {
		snap := snapshot(serviceAccount(agent, nil), serviceAccount(s, nil), clusterGrant(s, readsSecrets), split, clusterGrant(agent, rule("pkg.crossplane.io", "deploymentruntimeconfigs", "patch")))
		if got := route(mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalSecrets}), agent, GoalSecrets); got != want {
			t.Errorf("%s: route = %q, want %q", s, got, want)
		}
	}
}

func TestPaths_AStepThroughCrossplaneSaysWhatItTakes(t *testing.T) {
	const change, limited = "if there is one to change", "may not start pods in its own namespace"
	grant := func(group, resource, verb string) option { return clusterGrant(agent, rule(group, resource, verb)) }
	pods := func(s Subject) option { return clusterGrant(s, readsSecrets, rule("", "pods", "create")) }
	const pkg = "pkg.crossplane.io"
	for _, tt := range []struct {
		name     string
		opts     []option
		has, not []string
	}{
		{"an Object", []option{grant("kubernetes.crossplane.io", "objects", "create"), kubernetes, clusterGrant(theProvider, readsSecrets)},
			[]string{"what an Object describes", "ProviderConfig", limited}, []string{change}},
		{"a changed Object, for a provider that can start pods", []option{grant("kubernetes.crossplane.io", "objects", "patch"), kubernetes, pods(theProvider)},
			[]string{"what an Object describes", "ProviderConfig", change}, []string{limited}},
		{"a Composition", []option{grant("apiextensions.crossplane.io", "compositions", "create"), core, pods(theXP)},
			[]string{"what a Composition describes", "composite resource"}, []string{change, limited, "ProviderConfig"}},
		{"an Operation", []option{grant("ops.crossplane.io", "operations", "create"), operating, clusterGrant(theXP, readsSecrets)},
			[]string{"what an Operation describes", "function", limited}, []string{change, "composite resource"}},
		{"a Provider, for the Secrets", []option{grant(pkg, "providers", "create"), core, rbacPart}, []string{"RBAC manager", "every Provider"}, []string{change, limited, "composite resource"}},
		{"a Provider, for Crossplane", []option{grant(pkg, "providers", "create"), core, pods(theXP)}, []string{"bring a Composition", "composite resource"}, []string{change, limited}},
		{"a Function, for a named account", []option{grant(pkg, "functions", "create"), core, named, clusterGrant(theNamed, readsSecrets)}, []string{"runtime config"}, []string{change, limited}},
		{"an image config", []option{grant(pkg, "imageconfigs", "create"), core, kubernetes, clusterGrant(theProvider, readsSecrets)}, []string{"another image for a package that is installed", "up to version 1"}, []string{change}},
		{"the lock", []option{grant(pkg, "locks", "patch"), core, rbacPart}, []string{"Lock names as dependencies", "RBAC manager", change}, nil},
		{"a revision of a Composition", []option{grant("apiextensions.crossplane.io", "compositionrevisions", "create"), core, pods(theXP)}, []string{"newest revision", "composite resource"}, []string{change}},
		{"a Function and its runtime config", []option{clusterGrant(agent, rule(pkg, "functions,deploymentruntimeconfigs", "create")), core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)}, []string{"runtime config names", "can write both"}, []string{change}},
		{"a changed revision", []option{grant(pkg, "providerrevisions", "patch"), core, kubernetes, clusterGrant(theProvider, readsSecrets)}, []string{"from version 2", change}, nil},
		{"a new revision", []option{grant(pkg, "providerrevisions", "create"), core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)}, []string{"has its name"}, []string{change}},
		{"a runtime config", []option{grant(pkg, "deploymentruntimeconfigs", "patch"), core, serviceAccount(theNamed, nil), clusterGrant(theNamed, readsSecrets)}, []string{"a package uses it", change}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := mustPaths(t, snapshot(append(tt.opts, serviceAccount(agent, nil))...), nil, PathOptions{From: &agent, Goal: GoalSecrets})
			if len(report.Paths) != 1 {
				t.Fatalf("paths = %+v, want one", report.Paths)
			}
			note := report.Paths[0].Steps[0].Note
			for _, part := range tt.has {
				if !strings.Contains(note, part) {
					t.Errorf("note = %q, want it to have %q", note, part)
				}
			}
			for _, part := range tt.not {
				if strings.Contains(note, part) {
					t.Errorf("note = %q, want it not to have %q", note, part)
				}
			}
		})
	}
}

// Of several ways the one that needs less comes first: no object to change, and no composite resource.
func TestPaths_TakeTheCrossplaneStepThatNeedsLess(t *testing.T) {
	for _, tt := range []struct {
		name  string
		rules []string // group, resource, verbs
		want  string
	}{
		{"a new one before a changed one", []string{"apiextensions.crossplane.io compositions patch", "pkg.crossplane.io configurations create"}, "crossplane-package"},
		{"an Operation before a Composition", []string{"apiextensions.crossplane.io compositions create", "ops.crossplane.io operations create"}, "an Operation"},
		{"a Composition before a package", []string{"pkg.crossplane.io configurations create", "apiextensions.crossplane.io compositions create"}, "crossplane-compose"},
	} {
		snap := snapshot(serviceAccount(agent, nil), operating, clusterGrant(theXP, readsSecrets))
		for _, r := range tt.rules {
			parts := strings.Fields(r)
			clusterGrant(agent, rule(parts[0], parts[1], parts[2]))(snap)
		}
		report := mustPaths(t, snap, nil, PathOptions{From: &agent, Goal: GoalSecrets})
		if len(report.Paths) != 1 || !strings.Contains(report.Paths[0].Steps[0].Kind+" "+report.Paths[0].Steps[0].Note, tt.want) {
			t.Errorf("%s: paths = %+v, want the first step to have %q", tt.name, report.Paths, tt.want)
		}
	}
}

// The RBAC manager gives more than Secrets to the account of a Provider.
func TestWhoCan_FollowsWhatEveryProviderMayDo(t *testing.T) {
	for _, tt := range []struct {
		access Access
		want   bool
	}{
		{Access{Verb: "delete", Resource: "configmaps", Namespace: "shop"}, true},
		{Access{Verb: "delete", Resource: "secrets"}, true},
		{Access{Verb: "create", Group: "coordination.k8s.io", Resource: "leases", Namespace: "shop"}, true},
		{Access{Verb: "create", Resource: "pods", Namespace: "shop"}, false},
		{Access{Verb: "create", Resource: "configmaps", Group: "apps", Namespace: "shop"}, false},
	} {
		for _, hasManager := range []bool{true, false} {
			opts := []option{serviceAccount(agent, nil), clusterGrant(agent, packages), core}
			if hasManager {
				opts = append(opts, rbacPart)
			}
			report := mustPaths(t, snapshot(opts...), nil, PathOptions{Access: &tt.access})
			got := slices.ContainsFunc(report.Paths, func(p Path) bool { return p.From == agent })
			if got != (tt.want && hasManager) {
				t.Errorf("%s, RBAC manager %v: found = %v, want %v", tt.access.String(), hasManager, got, tt.want && hasManager)
			}
		}
	}
}

func TestPaths_WarnAboutObjectsOfCrossplaneThatNobodyTakes(t *testing.T) {
	const who, end = "ServiceAccount/agents/ai-agent", " of Crossplane where the input has no running controller that takes them: what they reach is not known"
	stopped := func(snap *kube.Snapshot) { snap.Workloads[len(snap.Workloads)-1].Finished = true }
	object := clusterGrant(agent, rule("kubernetes.crossplane.io", "objects", "create"))
	for _, tt := range []struct {
		name string
		opts []option
		want string
	}{
		{"no provider", []option{object, core}, who + " can write Objects" + end},
		{"one that has finished", []option{object, core, kubernetes, stopped}, who + " can write Objects" + end},
		{"a provider", []option{object, kubernetes}, ""},
		{"no Crossplane", []option{clusterGrant(agent, compositions, packages)}, who + " can write Compositions or Providers" + end},
		{"Crossplane", []option{clusterGrant(agent, compositions, packages), core}, ""},
		{"Operations where they are off", []option{clusterGrant(agent, rule("ops.crossplane.io", "operations", "create")), core}, ""},
		{"a package where somebody else runs them", []option{clusterGrant(agent, packages), external}, ""},
		{"a new runtime config", []option{clusterGrant(agent, rule("pkg.crossplane.io", "deploymentruntimeconfigs", "create")), core}, ""},
		{"every group", []option{clusterGrant(agent, rule("*", "*", "create"))}, ""},
		{"a group of subjects", []option{clusterGrant(group("team"), compositions)}, "Group/team can write Compositions" + end},
		{"Crossplane itself, for a provider that is not there", []option{core, clusterGrant(theXP, rule("kubernetes.crossplane.io", "objects", "create,patch"))}, ""},
		{"a provider itself, for the status", []option{kubernetes, clusterGrant(theProvider, rule("helm.crossplane.io", "releases", "patch"))}, ""},
		{"a provider itself, for what Crossplane takes", []option{kubernetes, clusterGrant(theProvider, compositions)}, theProvider.String() + " can write Compositions" + end},
		{"the RBAC manager itself", []option{rbacPart, clusterGrant(theRBAC, rule("kubernetes.crossplane.io", "objects", "create"))}, theRBAC.String() + " can write Objects" + end},
		{"the group of a namespace, once", []option{clusterGrant(group("system:serviceaccounts:agents"), compositions)}, "Group/system:serviceaccounts:agents can write Compositions" + end},
		{"composite resources", []option{clusterGrant(agent, rule("example.org", "databases", "create"))}, ""},
	} {
		report := mustPaths(t, snapshot(append([]option{serviceAccount(agent, func(*corev1.ServiceAccount) {})}, tt.opts...)...), nil, PathOptions{Goal: GoalSecrets})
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

// Without a namespace for packages there is no ServiceAccount to run them as, and no step to those of every namespace.
func TestPaths_ARuntimeConfigLeadsNowhereWithoutPackages(t *testing.T) {
	dev, everyAccount := user("dev"), group("system:serviceaccounts")
	snap := snapshot(external, clusterGrant(dev, rule("pkg.crossplane.io", "deploymentruntimeconfigs,providerrevisions,functions", "create,patch")), clusterGrant(everyAccount, readsSecrets))
	if report := mustPaths(t, snap, nil, PathOptions{From: &dev, Goal: "group:" + everyAccount.Name}); len(report.Paths) != 0 {
		t.Errorf("paths = %+v, want none", report.Paths)
	}
}

// Many subjects that can write packages and many packages that run must not make a step for each pair.
func TestCrossplane_KeepsTheGraphSmallWithManyPackages(t *testing.T) {
	const writers, packages = 60, 60
	opts := make([]option, 0, 1+2*packages+writers)
	opts = append(opts, core)
	for i := range packages {
		s := account("xp", fmt.Sprintf("named-%d", i))
		opts = append(opts, runsPart(s, packageLabels("function", "function-a-1")), clusterGrant(s, readsSecrets))
	}
	for i := range writers {
		opts = append(opts, clusterGrant(account("shop", fmt.Sprintf("writer-%d", i)), rule("pkg.crossplane.io", "functions,imageconfigs,functionrevisions", "create,patch")))
	}
	r, err := newResolver(snapshot(opts...), nil)
	if err != nil {
		t.Fatal(err)
	}
	g, steps := r.newReach(nil, nil), 0
	for _, into := range g.into {
		steps += len(into)
	}
	if most := 20 * (writers + packages); steps > most {
		t.Errorf("steps = %d, want at most %d", steps, most)
	}
	last := account("shop", fmt.Sprintf("writer-%d", writers-1))
	report := mustPaths(t, snapshot(opts...), nil, PathOptions{From: &last, Goal: GoalSecrets})
	if got := route(report, last, GoalSecrets); !strings.HasPrefix(got, "crossplane-package ServiceAccount/xp/named-") {
		t.Errorf("route = %q, want one through a package", got)
	}
}
