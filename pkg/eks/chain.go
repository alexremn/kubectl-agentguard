package eks

import (
	"cmp"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

const assumeRole = "sts:AssumeRole"

// sessions says from which sessions of a role to go on.
type sessions int

const (
	// unpinned: only what a pod gets whatever its cluster and namespace are. Where a policy names them, the way ends.
	unpinned sessions = iota
	// everySession: also what only the pods get that a policy names.
	everySession
)

// roleGraph answers which roles a role can assume without looking at every pair of them.
type roleGraph struct {
	which     sessions
	tags      map[*Role]sessionTags // of the roles that pods can get
	roles     []*Role
	byName    map[string][]*Role
	byAddress map[string][]*Role // by directory and Terraform address
	byID      map[string][]*Role

	// By what the trust policy of a role says. For unpinned, statements that pin the session tags do not count.
	trusts        [2]trusts        // for sessions without and with session tags
	trustsUnknown map[*Role]Source // where it names something that is not statically known; it is in trusts.account too
	doubts        []doubt

	// For walk: the place of every role in roles, what assumableBy returned for it without and with session tags, and the
	// last walk that came by.
	index map[*Role]int
	next  [2][][]*Role
	seen  []int
	walks int
}

// trusts has the roles by whom their trust policies let in.
type trusts struct {
	anyone  []*Role
	account map[*Role]bool    // or something that is not statically known: a policy of the caller must allow it too
	caller  map[*Role][]*Role // by the caller that it names, which is enough
}

// doubt is a name in the trust policy of role that may mean other callers than the ones it was taken for.
type doubt struct {
	role            *Role
	target          roleTarget
	taken, possible []*Role
}

func newRoleGraph(inv *Inventory, which sessions) *roleGraph {
	roles := inv.Roles
	g := &roleGraph{
		which: which, roles: roles, tags: map[*Role]sessionTags{}, byName: map[string][]*Role{}, byAddress: map[string][]*Role{}, byID: map[string][]*Role{},
		trustsUnknown: map[*Role]Source{},
		index:         map[*Role]int{}, next: [2][][]*Role{make([][]*Role, len(roles)), make([][]*Role, len(roles))}, seen: make([]int, len(roles)),
	}
	for i := range g.trusts {
		g.trusts[i] = trusts{account: map[*Role]bool{}, caller: map[*Role][]*Role{}}
	}
	for i, role := range roles {
		g.index[role] = i
		g.byName[role.Name] = append(g.byName[role.Name], role)
		if role.ID != "" {
			g.byID[role.ID] = append(g.byID[role.ID], role)
		}
		key := addressKey(role.Source, role.Address)
		g.byAddress[key] = append(g.byAddress[key], role)
	}
	for _, role := range roles {
		g.tags[role] = inv.sessionTagsOf(role)
		if role.Trust == nil {
			continue
		}
		for i := range role.Trust.Statements {
			s := &role.Trust.Statements[i]
			if s.Effect != "Allow" || !covers(s, assumeRole) || which == unpinned && pinsSession(s, false) {
				continue
			}
			if which == unpinned && pinsSession(s, true) {
				g.addTrust(role, s, g.trusts[:1])
			} else {
				g.addTrust(role, s, g.trusts[:])
			}
		}
	}
	for caller, targets := range inv.assumed {
		for _, role := range targets {
			for _, t := range g.trusts {
				if role.Trust == nil || role.Trust.Incomplete || t.account[role] { // else AWS refuses it, or it is pinned
					t.caller[caller] = append(t.caller[caller], role)
				}
			}
		}
	}
	return g
}

// addressKey tells the Terraform addresses of different directories apart.
func addressKey(source Source, address string) string {
	return path.Dir(source.File) + "\x00" + address
}

// addTrust records in every one of into whom a statement of the trust policy of role lets in.
func (g *roleGraph) addTrust(role *Role, s *Statement, into []trusts) {
	trustAnyone := func() {
		for i := range into {
			into[i].anyone = append(into[i].anyone, role)
		}
	}
	trustAccount := func() {
		for _, t := range into {
			t.account[role] = true
		}
	}
	if len(s.Principals["*"]) > 0 {
		trustAnyone()
	}
	for i, principal := range s.Principals["AWS"] {
		target := roleTarget{text: principal, address: at(s.principalRoles, i), source: s.Source}
		_, session, isSession := strings.Cut(principal, ":assumed-role/")
		var callers, possible []*Role
		switch {
		case principal == "*":
			trustAnyone()
		case target.address != "":
			callers, _ = g.named(target)
		case !isKnown(resourceOf(principal)):
			trustAccount()
			g.trustsUnknown[role] = s.Source
		case isAccount(principal):
			trustAccount()
		case len(g.byID[principal]) > 0: // AWS shows the ID of a role that is new, or that was deleted
			callers = g.byID[principal]
		case isSession: // has the name of the role without its path
			name, _, _ := strings.Cut(session, "/")
			target.role, target.isAnyPath = "role/"+name, true
			callers, possible = g.named(target)
		case strings.HasPrefix(resourceOf(principal), "role/"):
			callers, possible = g.named(target)
		}
		if len(possible) > 0 {
			g.doubts = append(g.doubts, doubt{role: role, target: target, taken: callers, possible: possible})
		}
		for _, caller := range callers {
			for _, t := range into {
				t.caller[caller] = append(t.caller[caller], role)
			}
		}
	}
}

// assumableBy returns the roles that a session of caller, with the tags of EKS Pod Identity or not, may assume.
func (g *roleGraph) assumableBy(caller *Role, isTagged bool) []*Role {
	i := g.index[caller]
	next, t := g.next[0], g.trusts[0]
	if isTagged {
		next, t = g.next[1], g.trusts[1]
	}
	if next[i] != nil {
		return next[i]
	}
	assumable := slices.Concat(t.caller[caller], t.anyone)
	for _, target := range g.targets(caller) {
		named, _ := g.named(target)
		for _, role := range named {
			if t.account[role] {
				assumable = append(assumable, role)
			}
		}
	}
	next[i] = make([]*Role, 0, len(assumable)) // never nil
	for _, role := range assumable {
		if !isTagged || role.AdmitsSessionTags() {
			next[i] = append(next[i], role)
		}
	}
	return next[i]
}

// origins returns the roles that pods can get.
func (g *roleGraph) origins() []*Role {
	return slices.DeleteFunc(slices.Clone(g.roles), func(role *Role) bool {
		_, accepted := classifyTrust(role.Trust)
		return !role.AdmitsPods() || accepted && g.which == unpinned
	})
}

// walk visits the origins and every role that they lead to, each once and by a shortest way. via returns the roles on
// the way to the visited one, the origin first. With isTagged, the sessions have the tags of EKS Pod Identity.
func (g *roleGraph) walk(origins []*Role, isTagged bool, visit func(role *Role, via func() []*Role)) {
	type step struct {
		role     *Role
		previous int // in queue
	}
	g.walks++
	var queue []step
	add := func(role *Role, previous int) {
		if i := g.index[role]; g.seen[i] != g.walks {
			g.seen[i] = g.walks
			queue = append(queue, step{role, previous})
		}
	}
	for _, origin := range origins {
		add(origin, -1)
	}
	for i := 0; i < len(queue); i++ {
		visit(queue[i].role, func() []*Role {
			var roles []*Role
			for p := queue[i].previous; p >= 0; p = queue[p].previous {
				roles = append(roles, queue[p].role)
			}
			slices.Reverse(roles)
			return roles
		})
		for _, role := range g.assumableBy(queue[i].role, isTagged) {
			add(role, i)
		}
	}
}

// furtherViolations returns what judge finds in the roles that pods get after the first one, once for every origin.
func (g *roleGraph) furtherViolations(judge func(*Role) []Violation) []Violation {
	judged := map[*Role][]Violation{}
	var violations []Violation
	for _, origin := range g.origins() {
		g.walk([]*Role{origin}, g.tags[origin] != mayLackTags, func(role *Role, via func() []*Role) {
			if role == origin {
				return
			}
			found, isJudged := judged[role]
			if !isJudged {
				found = judge(role)
				judged[role] = found
			}
			if len(found) == 0 {
				return
			}
			way := via()
			for i := range found {
				violation := found[i]
				violation.Via = way
				violations = append(violations, violation)
			}
		})
	}
	return violations
}

// named returns the roles that the target names, and others that it could mean as well. A reference means a role of the
// same directory. So does an ARN when the directory has such a role, because the same names are often used in several
// accounts, unless it is known which account a role is in.
func (g *roleGraph) named(t roleTarget) (found, possible []*Role) {
	if t.address != "" {
		return g.byAddress[addressKey(t.source, t.address)], nil
	}
	pattern := t.pattern()
	if pattern == "" {
		return nil, nil
	}
	account := accountOf(t.text)
	isElsewhere := func(role *Role) bool { return account != "" && role.Account != "" && role.Account != account }
	isPattern := strings.ContainsAny(pattern, "*?")
	candidates := g.roles
	if !isPattern {
		candidates = g.byName[lastSegment(pattern)]
	}
	for _, role := range candidates {
		if role.isNamed(pattern, t.isAnyPath) && !isElsewhere(role) {
			found = append(found, role)
		}
	}
	if isPattern || len(found) == 0 {
		for _, role := range g.byName[""] {
			if !role.isNamed(pattern, t.isAnyPath) && role.mayBeNamed(pattern, t.isAnyPath) && !isElsewhere(role) {
				possible = append(possible, role)
			}
		}
		return found, possible
	}
	isOther := func(role *Role) bool { return role.Account != account }
	if certain := slices.DeleteFunc(slices.Clone(found), isOther); account != "" && len(certain) > 0 {
		return certain, nil
	}
	isFar := func(role *Role) bool { return path.Dir(role.Source.File) != path.Dir(t.source.File) }
	near := slices.DeleteFunc(slices.Clone(found), isFar)
	if len(near) == 0 {
		return found, nil
	}
	if account != "" { // else it is most likely the own account
		possible = slices.DeleteFunc(found, func(role *Role) bool { return !isFar(role) })
	}
	return near, possible
}

// isNamed reports whether the pattern matches "role/path/name". When the path is not known, the name decides.
func (r *Role) isNamed(pattern string, isAnyPath bool) bool {
	if r.Path == "" || isAnyPath {
		return matchWildcard(lastSegment(pattern), cmp.Or(r.Name, Unknown))
	}
	return matchWildcard(pattern, "role"+r.Path+cmp.Or(r.Name, Unknown))
}

// mayBeNamed reports whether a role of which the name is not completely known could be one that the pattern matches.
func (r *Role) mayBeNamed(pattern string, isAnyPath bool) bool {
	if strings.ContainsAny(pattern, "*?") {
		return true
	}
	name := lastSegment(pattern)
	isPath := r.Path == "" || isAnyPath || strings.TrimSuffix(pattern, name) == "role"+r.Path
	return isPath && matchWildcard(cmp.Or(r.namePattern, "*"), name)
}

func lastSegment(name string) string { return name[strings.LastIndex(name, "/")+1:] }

// pinsSession reports whether a trust statement names the cluster and the namespace of the calling session. The session
// tags of EKS Pod Identity are transitive: a session of the next role still has them. A session that has them cannot
// choose the tags of its request either, because AWS refuses a tag that the session already has; any other session can.
// As for pinsTag, nothing does next to a condition of which nothing is known.
func pinsSession(s *Statement, isTagged bool) bool {
	pins := func(tag string) bool {
		return requiresKey(s, principalTagPrefix+tag) || isTagged && requiresKey(s, requestTagPrefix+tag)
	}
	return !hasUnknownCondition(s) && pins(namespaceTag) && (pins(clusterTag) || pins(clusterARNTag))
}

// isAccount reports whether an AWS principal is a whole account: its number, or the ARN of its root.
func isAccount(principal string) bool {
	return resourceOf(principal) == "root" || strings.Trim(principal, "0123456789") == ""
}

const arnFields = 6 // arn:partition:service:region:account:resource

// accountOf returns the account number in an ARN, or "" when it has none that is statically known.
func accountOf(arn string) string {
	const account = 4
	if parts := strings.SplitN(arn, ":", arnFields); len(parts) == arnFields && strings.Trim(parts[account], "0123456789") == "" {
		return parts[account]
	}
	return ""
}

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

	// For the ARN of a session, which has the name of the role without its path:
	role      string // "role/name"
	isAnyPath bool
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
	resource := cmp.Or(t.role, resourceOf(policyVariable.ReplaceAllString(t.text, "*")))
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
	graph := newRoleGraph(inv, everySession)
	check := newAdminCheck(inv.Managed)
	isPowerful := func(role *Role) bool { return isWorthReaching(graph, check, role) }
	reached := map[*Role]bool{}
	for _, isTagged := range []bool{false, true} {
		origins := slices.DeleteFunc(graph.origins(), func(role *Role) bool { return (graph.tags[role] != mayLackTags) != isTagged })
		graph.walk(origins, isTagged, func(role *Role, _ func() []*Role) {
			if !reached[role] {
				reached[role] = true
				inv.warnTargets(graph, role, isPowerful)
			}
		})
	}
	inv.warnUntagged(graph, reached, "AG007 and AG009 do not follow it", isPowerful)
	inv.warnRequestTags(reached)
	isReached := func(role *Role) bool { return reached[role] }
	for role, source := range graph.trustsUnknown {
		if !reached[role] && isPowerful(role) {
			inv.warnf("%s:%d: role %q trusts an AWS principal that is only known at plan time; which roles lead to it is not known",
				source.File, source.Line, cmp.Or(role.Name, role.Address))
		}
	}
	for n := range graph.doubts {
		d := &graph.doubts[n]
		i := slices.IndexFunc(d.possible, isReached)
		if i >= 0 && !slices.ContainsFunc(d.taken, isReached) && isPowerful(d.role) {
			inv.warnf("%s:%d: role %q trusts %s; not followed", d.target.source.File, d.target.source.Line,
				cmp.Or(d.role.Name, d.role.Address), couldBe(d.target, d.possible[i]))
		}
	}
}

// warnTargets names what a role that a pod can get may assume and that is not followed.
func (inv *Inventory) warnTargets(graph *roleGraph, role *Role, isPowerful func(*Role) bool) {
	for _, target := range graph.targets(role) {
		pattern := target.pattern()
		if pattern == "*" || pattern == "role/*" {
			continue
		}
		warn := func(what string) {
			inv.warnf("%s:%d: role %q may assume %s; not followed", target.source.File, target.source.Line, cmp.Or(role.Name, role.Address), what)
		}
		found, possible := graph.named(target)
		i := slices.IndexFunc(possible, func(other *Role) bool {
			return graph.trusts[0].account[other] && isPowerful(other) && !slices.Contains(graph.assumableBy(role, false), other)
		})
		switch {
		case i >= 0 && !slices.ContainsFunc(found, isPowerful):
			warn(couldBe(target, possible[i]))
		case len(found) > 0:
		case pattern == "":
			warn("a role that is only known at plan time")
		default:
			warn(strings.ReplaceAll(target.text, Unknown, "(unknown)") + ", which --iam-dir does not contain by that name")
		}
	}
}

// couldBe says which other role a name could mean, and why that is not known.
func couldBe(target roleTarget, role *Role) string {
	text := strings.ReplaceAll(target.text, Unknown, "(unknown)")
	if role.Name == "" {
		return fmt.Sprintf("%s, which could be role %q, whose name is only known at plan time", text, role.Address)
	}
	return fmt.Sprintf("%s, which could be role %q of another directory (%s)", text, role.Name, role.Source.File)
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
