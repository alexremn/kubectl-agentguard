package audit

import (
	"slices"
	"strings"
)

// escalations are the ways to act beyond one's own permissions, in output order.
var escalations = []struct {
	kind            string
	find            func([]grant) []hit
	describe        func(where string, grants []grant, hits []hit) string
	reachesAccounts bool // the path leads to the ServiceAccounts in its scope
}{
	{"full-control", fullWildcards, func(where string, _ []grant, _ []hit) string { return "full control of " + where }, true},
	{"run-as", runPodHits, func(where string, _ []grant, _ []hit) string {
		return "can run pods as any ServiceAccount in " + where + " and mount any Secret there"
	}, true},
	{"exec-into", scanFor(podCommandProbes, servedInjectionProbes, podImageProbes), func(where string, _ []grant, _ []hit) string {
		return "can run commands in pods in " + where + " and use their ServiceAccount tokens"
	}, true},
	{"mint-token", scanFor(tokenProbes), func(where string, _ []grant, _ []hit) string {
		return "can mint tokens for ServiceAccounts in " + where
	}, true},
	{"impersonate", scanFor(impersonationProbes), describeImpersonation, false},
	{"rbac-escalate", scanFor(rbacBypassProbe), describeBypass, false},
	{"admission-control", scanFor(webhookProbes, admissionPolicyProbes), describeAdmission, false},
}

// runPodProbes are the ways to run a pod as a chosen ServiceAccount. A change of one named workload is enough. The API
// server refuses a change of the ServiceAccount of a pod, and of the pod template of a Job.
var runPodProbes = []probe{
	{resource: "pods", verbs: createVerb},
	{resource: "replicationcontrollers", verbs: writeVerbs},
	{group: "apps", resource: "deployments", verbs: writeVerbs},
	{group: "apps", resource: "statefulsets", verbs: writeVerbs},
	{group: "apps", resource: "daemonsets", verbs: writeVerbs},
	{group: "apps", resource: "replicasets", verbs: writeVerbs},
	{group: "batch", resource: "jobs", verbs: createVerb},
	{group: "batch", resource: "cronjobs", verbs: writeVerbs},
}

// runPodHits returns the grants that let their holder run a pod as a chosen ServiceAccount. Beyond runPodProbes that is
// server-side apply, which creates a missing object: it takes patch and create, also when both are limited to its name.
func runPodHits(grants []grant) []hit {
	hits := scan(grants, runPodProbes)
	for _, p := range runPodProbes {
		if slices.Equal(p.verbs, createVerb) { // for the others patch alone is enough
			hits = append(hits, applyHits(grants, p)...)
		}
	}
	return hits
}

// applyHits returns the grants that complete patch and create on the same name of p's resource: the one with the narrower
// scope of the two.
func applyHits(grants []grant, p probe) []hit {
	if !slices.ContainsFunc(grants, func(g grant) bool { return len(g.rule.ResourceNames) > 0 }) {
		return nil // scan found the rest
	}
	type object struct{ scope, name string } // name is "" for every object
	patched, created := map[object]bool{}, map[string]bool{}
	allows := func(g *grant, verbs ...string) (hit, bool) { // whatever the names
		unnamed := *g
		unnamed.rule.ResourceNames = nil
		return probe{group: p.group, resource: p.resource, verbs: verbs}.match(&unnamed)
	}
	objects := func(g *grant) []string {
		if len(g.rule.ResourceNames) == 0 {
			return []string{""}
		}
		return slices.DeleteFunc(slices.Clone(g.rule.ResourceNames), func(name string) bool { return name == "" })
	}
	for i := range grants {
		g := &grants[i]
		_, patches := allows(g, "patch")
		_, creates := allows(g, "create")
		for _, name := range objects(g) {
			if patches {
				patched[object{g.scope(), name}] = true
			}
			if creates && name != "" && g.scope() == clusterScope {
				created[name] = true
			}
		}
	}
	isPatched := func(scope, name string) bool { return patched[object{scope, name}] || patched[object{scope, ""}] }
	var hits []hit
	for i := range grants {
		g := &grants[i]
		_, creates := allows(g, "create")
		_, patches := allows(g, "patch")
		isCreate := creates && slices.ContainsFunc(objects(g), func(name string) bool {
			return name != "" && (isPatched(g.scope(), name) || isPatched(clusterScope, name))
		})
		isPatch := patches && g.scope() != clusterScope && slices.ContainsFunc(objects(g), func(name string) bool {
			return created[name] || name == "" && len(created) > 0
		})
		if !isCreate && !isPatch {
			continue
		}
		h, _ := allows(g, "create", "patch")
		h.grant = i
		hits = append(hits, h)
	}
	return hits
}

// podImageProbes put another image into a running pod, which keeps its ServiceAccount.
var podImageProbes = []probe{{resource: "pods", verbs: []string{"patch", "update"}, unnamed: true}}

// servedInjectionProbes are the AG001 probes without create, which the API server does not accept on these subresources.
var servedInjectionProbes = []probe{
	{resource: "pods/dynamic", verbs: []string{"patch", "update"}},
	{resource: "pods/ephemeralcontainers", verbs: []string{"patch", "update"}},
}

func scanFor(probes ...[]probe) func([]grant) []hit {
	all := slices.Concat(probes...)
	return func(grants []grant) []hit { return scan(grants, all) }
}

func fullWildcards(grants []grant) []hit {
	var hits []hit
	for i := range grants {
		if grants[i].isFullWildcard() {
			hits = append(hits, hit{grant: i})
		}
	}
	return hits
}

// escalationPaths returns one path per kind, scope, binding and role, without targets. grants must be sorted.
func escalationPaths(grants []grant) []EscalationPath {
	paths := []EscalationPath{}
	for _, e := range escalations {
		hits := e.find(grants)
		slices.SortStableFunc(hits, func(a, b hit) int { return a.grant - b.grant })
		for len(hits) > 0 {
			first := &grants[hits[0].grant]
			end := slices.IndexFunc(hits, func(h hit) bool { return !samePath(&grants[h.grant], first) })
			if end < 0 {
				end = len(hits)
			}
			where := "namespace " + first.namespace
			if first.namespace == "" {
				where = "the cluster"
			}
			paths = append(paths, EscalationPath{
				Kind: e.kind, Scope: first.scope(), Description: e.describe(where, grants, hits[:end]), Role: first.role, Binding: first.binding,
			})
			hits = hits[end:]
		}
	}
	return paths
}

func samePath(a, b *grant) bool {
	return a.namespace == b.namespace && a.binding == b.binding && a.role == b.role
}

func describeImpersonation(_ string, grants []grant, hits []hit) string {
	whom := make([]string, 0, len(hits))
	for i := range hits {
		whom = append(whom, describeTarget(grants, &hits[i]))
	}
	return "can impersonate " + strings.Join(sortedUnique(whom), ", ")
}

// describeTarget is the probed resource, with the names the grant is limited to.
func describeTarget(grants []grant, h *hit) string {
	if names := grants[h.grant].rule.ResourceNames; len(names) > 0 {
		return h.probe.resource + " named " + nameList(names)
	}
	return h.probe.resource
}

func describeBypass(_ string, grants []grant, hits []hit) string {
	how := make([]string, 0, len(hits))
	for i := range hits {
		how = append(how, hits[i].probe.verbs[0]+" on "+describeTarget(grants, &hits[i])) // these probes ask about one verb each
	}
	return "can grant itself more RBAC permissions (" + strings.Join(sortedUnique(how), ", ") + ")"
}

func describeAdmission(_ string, _ []grant, hits []hit) string {
	isPolicy := func(h hit) bool { return strings.Contains(h.probe.resource, "admissionpolic") }
	policies := slices.ContainsFunc(hits, isPolicy)
	webhooks := slices.ContainsFunc(hits, func(h hit) bool { return !isPolicy(h) })
	switch {
	case !webhooks:
		return "can change admission policies and so alter API requests or lift restrictions on them"
	case policies:
		return "can change admission webhooks and policies and so intercept or alter API requests"
	}
	return "can change admission webhooks and so intercept or alter API requests"
}

func reachesAccounts(kind string) bool {
	for _, e := range escalations {
		if e.kind == kind {
			return e.reachesAccounts
		}
	}
	return false
}

// addTargets fills in the privileged ServiceAccounts that subject reaches through each path.
func (r *resolver) addTargets(subject Subject, paths []EscalationPath) {
	for i := range paths {
		if !reachesAccounts(paths[i].Kind) {
			continue
		}
		for _, s := range r.byScope[paths[i].Scope] {
			if severity := r.severityOf(s); s != subject && severity.AtLeast(SeverityHigh) {
				paths[i].Targets = append(paths[i].Targets, Target{Subject: s, BlastRadius: severity})
			}
		}
	}
}

// highestIn is the highest severity among the privileged ServiceAccounts of a scope, or LOW without any. It may be that
// of the subject that reaches them, whose blast radius counts its own findings anyway.
func (r *resolver) highestIn(scope string) Severity {
	highest, known := r.highest[scope]
	if !known {
		highest = SeverityLow
		for _, s := range r.byScope[scope] {
			if severity := r.severityOf(s); severity.AtLeast(SeverityHigh) {
				highest = maxSeverity(highest, severity)
			}
		}
		r.highest[scope] = highest
	}
	return highest
}

// severityOf is the highest severity of subject's findings of rbacRules, AG007, AG009 and the custom rules, inherited ones included.
func (r *resolver) severityOf(subject Subject) Severity {
	var severity Severity
	p := r.powersOf(subject)
	for _, findings := range [][]Finding{p.rbac, p.iam} {
		for i := range findings {
			severity = maxSeverity(severity, findings[i].Severity)
		}
	}
	return severity
}
