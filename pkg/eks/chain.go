package eks

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"
)

const assumeRole = "sts:AssumeRole"

// reachedRole is a role whose credentials a pod may get: directly, or with sts:AssumeRole from the role before it.
type reachedRole struct {
	role     *Role
	previous *reachedRole
}

// via returns the roles on the way to r, the one that the pod has first.
func (r *reachedRole) via() []*Role {
	var roles []*Role
	for p := r.previous; p != nil; p = p.previous {
		roles = append(roles, p.role)
	}
	slices.Reverse(roles)
	return roles
}

// sessions says from which sessions of a role to go on.
type sessions int

const (
	// unpinned: only what a pod gets whatever its cluster and namespace are. Where a policy names them, the way ends.
	unpinned sessions = iota
	// everySession: also what only the pods get that a policy names.
	everySession
)

// reachedRoles returns, for every role that pods can get, the role itself and the ones it leads to, each by a shortest
// way.
func reachedRoles(roles []*Role, which sessions) []*reachedRole {
	graph := newRoleGraph(roles, which)
	next := map[*Role][]*Role{}
	var reached []*reachedRole
	for _, origin := range roles {
		if _, accepted := classifyTrust(origin.Trust); !origin.AdmitsPods() || accepted && which == unpinned {
			continue
		}
		seen := map[*Role]bool{origin: true}
		queue := []*reachedRole{{role: origin}}
		for i := 0; i < len(queue); i++ {
			current := queue[i]
			if _, ok := next[current.role]; !ok {
				next[current.role] = graph.assumableBy(current.role)
			}
			for _, role := range next[current.role] {
				if !seen[role] {
					seen[role] = true
					queue = append(queue, &reachedRole{role: role, previous: current})
				}
			}
		}
		reached = append(reached, queue...)
	}
	return reached
}

// roleGraph answers which roles a role can assume without looking at every pair of them.
type roleGraph struct {
	which     sessions
	roles     []*Role
	byName    map[string][]*Role
	byAddress map[string][]*Role // by directory and Terraform address

	// By what the trust policy of a role says. For unpinned, statements that pin the session tags do not count.
	trustsAnyone  []*Role
	trustsAccount map[*Role]bool    // or something that is not statically known: a policy of the caller must allow it too
	trustsCaller  map[*Role][]*Role // by the caller that it names, which is enough
	trustsUnknown map[*Role]Source  // where it names something that is not statically known; it is in trustsAccount too
}

func newRoleGraph(roles []*Role, which sessions) *roleGraph {
	g := &roleGraph{
		which: which, roles: roles, byName: map[string][]*Role{}, byAddress: map[string][]*Role{},
		trustsAccount: map[*Role]bool{}, trustsCaller: map[*Role][]*Role{}, trustsUnknown: map[*Role]Source{},
	}
	for _, role := range roles {
		g.byName[role.Name] = append(g.byName[role.Name], role)
		key := addressKey(role.Source, role.Address)
		g.byAddress[key] = append(g.byAddress[key], role)
	}
	for _, role := range roles {
		if role.Trust == nil {
			continue
		}
		for i := range role.Trust.Statements {
			if s := &role.Trust.Statements[i]; s.Effect == "Allow" && covers(s, assumeRole) && (which == everySession || !pinsPrincipalTags(s)) {
				g.addTrust(role, s)
			}
		}
	}
	return g
}

// addressKey tells the Terraform addresses of different directories apart.
func addressKey(source Source, address string) string {
	return path.Dir(source.File) + "\x00" + address
}

// addTrust records whom a statement of the trust policy of role lets in.
func (g *roleGraph) addTrust(role *Role, s *Statement) {
	if len(s.Principals["*"]) > 0 {
		g.trustsAnyone = append(g.trustsAnyone, role)
	}
	for i, principal := range s.Principals["AWS"] {
		target := roleTarget{text: principal, address: at(s.principalRoles, i), source: s.Source}
		_, session, isSession := strings.Cut(principal, ":assumed-role/")
		var callers []*Role
		switch {
		case principal == "*":
			g.trustsAnyone = append(g.trustsAnyone, role)
		case target.address != "":
			callers = g.named(target)
		case !isKnown(resourceOf(principal)):
			g.trustsAccount[role], g.trustsUnknown[role] = true, s.Source
		case isAccount(principal):
			g.trustsAccount[role] = true
		case isSession: // has the name of the role without its path
			name, _, _ := strings.Cut(session, "/")
			callers = g.byName[name]
		case strings.HasPrefix(resourceOf(principal), "role/"):
			callers = g.named(target)
		}
		for _, caller := range callers {
			g.trustsCaller[caller] = append(g.trustsCaller[caller], role)
		}
	}
}

// assumableBy returns the roles that a session of caller may assume.
func (g *roleGraph) assumableBy(caller *Role) []*Role {
	assumable := slices.Concat(g.trustsCaller[caller], g.trustsAnyone)
	for _, target := range g.targets(caller) {
		for _, role := range g.named(target) {
			if g.trustsAccount[role] {
				assumable = append(assumable, role)
			}
		}
	}
	return assumable
}

// named returns the roles that the target names. A reference means a role of the same directory. So does an ARN when
// the directory has such a role: the same names are often used in several accounts.
func (g *roleGraph) named(t roleTarget) []*Role {
	if t.address != "" {
		return g.byAddress[addressKey(t.source, t.address)]
	}
	pattern := t.pattern()
	isOther := func(role *Role) bool { return !role.isNamed(pattern) }
	if strings.ContainsAny(pattern, "*?") {
		return slices.DeleteFunc(slices.Clone(g.roles), isOther)
	}
	if pattern == "" {
		return nil
	}
	found := slices.DeleteFunc(slices.Clone(g.byName[lastSegment(pattern)]), isOther)
	near := slices.DeleteFunc(slices.Clone(found), func(role *Role) bool { return path.Dir(role.Source.File) != path.Dir(t.source.File) })
	if len(near) > 0 {
		return near
	}
	return found
}

// isNamed reports whether the pattern matches "role/path/name". When the path is not known, the name decides.
func (r *Role) isNamed(pattern string) bool {
	if r.Path == "" {
		return matchWildcard(lastSegment(pattern), cmp.Or(r.Name, Unknown))
	}
	return matchWildcard(pattern, "role"+r.Path+cmp.Or(r.Name, Unknown))
}

func lastSegment(name string) string { return name[strings.LastIndex(name, "/")+1:] }

// pinsPrincipalTags reports whether a trust statement names the cluster and the namespace of the calling session. The
// session tags of EKS Pod Identity are transitive: a session of the next role still has them. As for pinsTag, nothing does
// next to a condition of which nothing is known.
func pinsPrincipalTags(s *Statement) bool {
	return !hasUnknownCondition(s) && requiresKey(s, principalTagPrefix+namespaceTag) &&
		(requiresKey(s, principalTagPrefix+clusterTag) || requiresKey(s, principalTagPrefix+clusterARNTag))
}

// isAccount reports whether an AWS principal is a whole account: its number, or the ARN of its root.
func isAccount(principal string) bool {
	return resourceOf(principal) == "root" || strings.Trim(principal, "0123456789") == ""
}

const arnFields = 6 // arn:partition:service:region:account:resource

// resourceOf returns the last part of an ARN, "role/team/agent", or the whole text when it is not an ARN.
func resourceOf(arn string) string {
	parts := strings.SplitN(arn, ":", arnFields)
	return parts[len(parts)-1]
}

// roleTarget is an entry of Resource or Principal that may name roles.
type roleTarget struct {
	text    string
	address string // of the Terraform role that it refers to, or ""
	source  Source // of the statement
}

// targets returns what the policies of the role allow sts:AssumeRole on.
func (g *roleGraph) targets(role *Role) []roleTarget {
	var targets []roleTarget
	for _, document := range slices.Concat(role.Policies, role.Attached) {
		if denies(document, assumeRole) {
			continue
		}
		for i := range document.Statements {
			s := &document.Statements[i]
			if s.Effect != "Allow" || !covers(s, assumeRole) || g.which == unpinned && len(missingTags(s)) == 0 {
				continue
			}
			if len(s.Resources) == 0 { // NotResource
				targets = append(targets, roleTarget{text: "*", source: s.Source})
			}
			for j, resource := range s.Resources {
				if target := (roleTarget{text: resource, address: at(s.resourceRoles, j), source: s.Source}); target.mayBeRole() {
					targets = append(targets, target)
				}
			}
		}
	}
	return targets
}

// mayBeRole reports whether the target can be a role at all, and not a bucket or a user.
func (t roleTarget) mayBeRole() bool {
	const service = 2 // its field of an ARN
	if parts := strings.SplitN(t.text, ":", arnFields); len(parts) == arnFields && isKnown(parts[service]) && !matchWildcard(parts[service], "iam") {
		return false
	}
	const role = "role/"
	resource := resourceOf(t.text)
	if i := strings.IndexAny(resource, "*?$\x00"); i >= 0 { // where a wildcard, a variable or Unknown starts
		literal := resource[:min(i, len(role))]
		return literal == role[:len(literal)]
	}
	return strings.HasPrefix(resource, role)
}

var policyVariable = regexp.MustCompile(`\$\{[^}]*\}`)

// pattern returns which roles the target names, as a pattern for "role/path/name"; "" when that is not statically known.
func (t roleTarget) pattern() string {
	resource := resourceOf(policyVariable.ReplaceAllString(t.text, "*"))
	switch {
	case !isKnown(resource):
		return ""
	case strings.HasSuffix(resource, "*") && !strings.Contains(resource, "/"): // "*", "arn:aws:iam::*"
		return "*"
	default:
		return resource
	}
}

// warnUnfollowed names the roles that a pod may go on to and that are not in the files, and the roles with power of which
// it is not known who goes on to them.
func (inv *Inventory) warnUnfollowed() {
	graph := newRoleGraph(inv.Roles, everySession)
	check := newAdminCheck(inv.Managed)
	warned := map[*Role]bool{}
	for _, r := range reachedRoles(inv.Roles, everySession) {
		if warned[r.role] {
			continue
		}
		warned[r.role] = true
		for _, target := range graph.targets(r.role) {
			pattern := target.pattern()
			if pattern == "*" || pattern == "role/*" || len(graph.named(target)) > 0 {
				continue
			}
			what := "a role that is only known at plan time"
			if pattern != "" {
				what = strings.ReplaceAll(target.text, Unknown, "(unknown)") + ", which --iam-dir does not contain"
			}
			inv.warnf("%s:%d: role %q may assume %s; not followed", target.source.File, target.source.Line, cmp.Or(r.role.Name, r.role.Address), what)
		}
	}
	for role, source := range graph.trustsUnknown {
		if isReached := warned[role]; !isReached && isWorthReaching(graph, check, role) {
			inv.warnf("%s:%d: role %q trusts an AWS principal that is only known at plan time; which roles lead to it is not known",
				source.File, source.Line, cmp.Or(role.Name, role.Address))
		}
	}
}

// isWorthReaching reports whether AG007 or AG009 would report the role if a pod got it, or a role after it might be.
func isWorthReaching(graph *roleGraph, check *adminCheck, role *Role) bool {
	policies := slices.Concat(role.Policies, role.Attached)
	return len(graph.targets(role)) > 0 || len(checkPolicies(policies, role, trustOther)) > 0 ||
		slices.ContainsFunc(policies, func(d *Document) bool { return len(check.statements(d, role, trustOther)) > 0 })
}

// at returns list[i], or "" when the list is shorter.
func at(list []string, i int) string {
	if i < len(list) {
		return list[i]
	}
	return ""
}
