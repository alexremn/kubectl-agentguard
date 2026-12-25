package eks

import (
	"cmp"
	"slices"
)

const tagSession = "sts:TagSession"

// sessionTags says whether the session of a pod has the tags of EKS Pod Identity. They are transitive, so every session
// on the way from there has them too, and AWS refuses sts:AssumeRole from such a session when the trust policy of the
// next role does not allow sts:TagSession.
type sessionTags int

const (
	// mayLackTags: a pod may get the role without the tags, so a missing sts:TagSession stops nothing.
	mayLackTags sessionTags = iota
	// hasTagsByDefault: it has them unless an association turns them off, and the files do not tell.
	hasTagsByDefault
	hasTags
)

// sessionTagsOf returns what is known about the sessions that pods get of the role directly.
func (inv *Inventory) sessionTagsOf(role *Role) sessionTags {
	if role.Trust == nil || role.Trust.Incomplete {
		return mayLackTags
	}
	isTagged := false
	for i := range role.Trust.Statements {
		s := &role.Trust.Statements[i]
		kind, _ := classifyTrustStatement(s)
		if s.Effect != "Allow" || kind == trustOther && !mayTrustEKS(s) {
			continue
		}
		if kind != trustPodIdentity || !trustsOnlyPodIdentity(s) {
			return mayLackTags
		}
		isTagged = isTagged || covers(s, tagSession)
	}
	if !isTagged { // EKS can get the role only without tags
		return mayLackTags
	}
	if _, accepted := classifyTrust(role.Trust); accepted { // it requires them
		return hasTags
	}
	if tags, isKnown := inv.tags[role.Trust]; isKnown {
		return tags
	}
	return hasTagsByDefault
}

// tagsUnless returns the session tags of an association with this value of disable_session_tags.
func tagsUnless(disabled any) sessionTags {
	if disabled == nil || disabled == false {
		return hasTags
	}
	return mayLackTags
}

// noteTags records an association of the roles. The one that says least about the tags counts. The parts of a role that
// mergeRoles made have the same trust policy.
func (inv *Inventory) noteTags(tags sessionTags, roles []*Role) {
	for _, role := range roles {
		if noted, isNoted := inv.tags[role.Trust]; !isNoted || tags < noted {
			inv.tags[role.Trust] = tags
		}
	}
}

// AlwaysTagged says of which sessions of the role the files tell that they have the tags of EKS Pod Identity: of those that
// pods get directly, and of all. A role that somebody else gets as well has sessions without them.
func (inv *Inventory) AlwaysTagged(role *Role) (ofPods, all bool) {
	if inv.sessionTagsOf(role) != hasTags {
		return false, false
	}
	return true, !slices.ContainsFunc(role.Trust.Statements, func(s Statement) bool { return s.Effect == "Allow" && !trustsOnlyPodIdentity(&s) })
}

// AdmitsSessionTags reports whether the trust policy of the role may allow sts:TagSession to the session of a role. Which role a
// statement names is not compared.
func (r *Role) AdmitsSessionTags() bool {
	return r.Trust == nil || r.Trust.Incomplete || slices.ContainsFunc(r.Trust.Statements, func(s Statement) bool {
		return s.Effect == "Allow" && !trustsOnlyServices(&s) && (covers(&s, tagSession) || countUnknown(s.Actions) > 0)
	})
}

// trustsOnlyServices reports whether no role can be meant by the principals of the statement, as far as they are known.
func trustsOnlyServices(s *Statement) bool {
	for principalType := range s.Principals {
		if principalType != "Service" && principalType != "Federated" && principalType != "CanonicalUser" {
			return false
		}
	}
	return len(s.Principals) > 0 // else NotPrincipal
}

// warnUntagged names the roles with power that a pod gets only if an association turns the session tags off, when the
// files do not tell.
func (inv *Inventory) warnUntagged(graph *roleGraph, reached map[*Role]bool, consequence string, isPowerful func(*Role) bool) {
	origins := slices.DeleteFunc(graph.origins(), func(role *Role) bool { return graph.tags[role] != hasTagsByDefault })
	graph.walk(origins, false, func(role *Role, via func() []*Role) {
		if reached[role] || !isPowerful(role) {
			return
		}
		origin := via()[0]
		inv.warnf("%s:%d: role %q can be reached from role %q if a Pod Identity association of that role turns the session tags off, which the files do not tell; %s",
			role.Source.File, role.Source.Line, cmp.Or(role.Name, role.Address), cmp.Or(origin.Name, origin.Address), consequence)
	})
}

// warnRequestTags does the same for the roles that only AG007 leaves out, because their trust policy pins the tags of the
// request. A session without tags can choose those. followed has the roles that are reached when nothing is pinned.
func (inv *Inventory) warnRequestTags(followed map[*Role]bool) {
	graph := newRoleGraph(inv, unpinned)
	isDone := map[*Role]bool{}
	for _, role := range inv.Roles {
		isDone[role] = !followed[role] // warnUntagged has seen it
	}
	for _, isTagged := range []bool{false, true} {
		origins := slices.DeleteFunc(graph.origins(), func(role *Role) bool { return (graph.tags[role] != mayLackTags) != isTagged })
		graph.walk(origins, isTagged, func(role *Role, _ func() []*Role) { isDone[role] = true })
	}
	inv.warnUntagged(graph, isDone, "AG007 does not follow it", func(role *Role) bool {
		return len(checkPolicies(slices.Concat(role.Policies, role.Attached), role, trustOther)) > 0
	})
}
