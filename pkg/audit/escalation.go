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
	{"run-as", scanFor(runPodProbes), func(where string, _ []grant, _ []hit) string {
		return "can run pods as any ServiceAccount in " + where + " and mount any Secret there"
	}, true},
	{"exec-into", scanFor(podCommandProbes, servedInjectionProbes), func(where string, _ []grant, _ []hit) string {
		return "can run commands in pods in " + where + " and use their ServiceAccount tokens"
	}, true},
	{"mint-token", scanFor(tokenProbes), func(where string, _ []grant, _ []hit) string {
		return "can mint tokens for ServiceAccounts in " + where
	}, true},
	{"impersonate", scanFor(impersonationProbes), describeImpersonation, false},
	{"rbac-escalate", scanFor(rbacBypassProbe), describeBypass, false},
	{"admission-control", scanFor(webhookProbes), func(string, []grant, []hit) string {
		return "can change admission webhooks and so intercept or alter API requests"
	}, false},
}

var runPodProbes = []probe{
	{resource: "pods", verbs: writeVerbs, unnamed: true},
	{resource: "replicationcontrollers", verbs: writeVerbs, unnamed: true},
	{group: "apps", resource: "deployments", verbs: writeVerbs, unnamed: true},
	{group: "apps", resource: "statefulsets", verbs: writeVerbs, unnamed: true},
	{group: "apps", resource: "daemonsets", verbs: writeVerbs, unnamed: true},
	{group: "apps", resource: "replicasets", verbs: writeVerbs, unnamed: true},
	{group: "batch", resource: "jobs", verbs: writeVerbs, unnamed: true},
	{group: "batch", resource: "cronjobs", verbs: writeVerbs, unnamed: true},
}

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

// severityOf is the highest severity of subject's AG001 to AG007 and AG009 findings, inherited ones included.
func (r *resolver) severityOf(subject Subject) Severity {
	severity, known := r.severities[subject]
	if !known {
		findings := evaluateRBAC(subject, r.grants(subject))
		for i := range findings {
			severity = maxSeverity(severity, findings[i].Severity)
		}
		if violations := r.iam[subject]; len(violations) > 0 {
			severity = maxSeverity(severity, iamFinding(subject, violations).Severity)
		}
		if violations := r.admin[subject]; len(violations) > 0 {
			severity = maxSeverity(severity, adminFinding(subject, violations).Severity)
		}
		r.severities[subject] = severity
	}
	return severity
}
