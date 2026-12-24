package audit

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// EKS lets IAM roles and users into a cluster, by access entries and by the ConfigMap aws-auth. For paths they are subjects
// like the others: they are in groups, access policies give them grants, pods get to them, and a role can assume another one.

const (
	eksAccessStep  = "eks-access"
	assumeRoleStep = "assume-role"

	kindAccessEntry  = "AccessEntry"
	kindAccessPolicy = "AccessPolicy"
)

// clusterAccess is what paths knows about the IAM principals that get into the cluster.
type clusterAccess struct {
	grants   map[Subject][]grant           // by access policies
	steps    map[Subject][]namedStep       // to users, groups and other roles
	sets     map[Subject][]string          // the keys of the sets of roles that a role is in, see addRoleChains
	podRoles map[Subject]map[Subject]*step // the IAM roles of a ServiceAccount
	spelling map[Subject]Subject           // of the principals, by their name in small letters: AWS does not tell them apart
	size     int                           // how many grants
	warnings []string
}

type namedStep struct {
	step *step
	keys []string
}

// maxAccessGrants bounds what access policies give, in rules by principal and namespace: some lines of Terraform can ask for
// gigabytes.
const maxAccessGrants = 500_000

var errTooMuchAccess = fmt.Errorf("the access policies have more than %d rules for all principals and namespaces together", maxAccessGrants)

// principal returns the subject for an IAM role or user, spelled as at first.
func (c *clusterAccess) principal(kind, name string) Subject {
	s, key := Subject{Kind: kind, Name: name}, Subject{Kind: kind, Name: strings.ToLower(name)}
	if first, ok := c.spelling[key]; ok {
		return first
	}
	c.spelling[key] = s
	return s
}

func (c *clusterAccess) role(role *eks.Role) Subject {
	return c.principal(KindIAMRole, iamRoleName(role))
}

// addClusterAccess adds the IAM principals that get into the cluster to the subjects, and the roles that can assume them.
func (r *resolver) addClusterAccess(snap *kube.Snapshot, iam *eks.Inventory) error {
	c := &r.access
	c.grants, c.steps, c.podRoles = map[Subject][]grant{}, map[Subject][]namedStep{}, map[Subject]map[Subject]*step{}
	c.sets, c.spelling = map[Subject][]string{}, map[Subject]Subject{}
	var all []eks.ClusterAccess
	if iam != nil {
		all, c.warnings = slices.Clone(iam.Access), slices.Clone(iam.AccessWarnings)
	}
	for i := range snap.AWSAuth {
		o := &snap.AWSAuth[i]
		source := snap.Sources[kube.ObjectRef{Kind: "ConfigMap", Namespace: o.Namespace, Name: o.Name}]
		access, warnings := eks.AWSAuth(o.Data, eks.Source(source))
		all, c.warnings = append(all, access...), append(c.warnings, warnings...)
	}
	if len(all) == 0 {
		return nil
	}
	if iam != nil {
		for _, role := range iam.Roles {
			c.role(role)
		}
	}
	principals := map[Subject]bool{}
	for i := range all {
		a := &all[i]
		kind := KindIAMRole
		if a.Principal.Kind == "user" {
			kind = KindIAMUser
		}
		s := c.principal(kind, a.Principal.Name)
		if !principals[s] { // whoever signs in is in this group
			everybody := Subject{Kind: KindGroup, Name: groupAuthenticated}
			c.grants[s] = r.grantsNaming(everybody, everybody.String())
		}
		principals[s] = true
		r.addMemberships(s, a)
		if err := r.addPolicyGrants(s, a); err != nil {
			return err
		}
	}
	c.warnUnnamed(iam, principals)
	r.addRoleChains(iam, principals)
	r.addPodRoles(iam, principals)
	r.subjects = append(r.subjects, slices.Collect(maps.Keys(principals))...)
	slices.SortFunc(r.subjects, compareSubjects)
	return nil
}

// warnUnnamed names the roles of which it is not known whether they are one that gets in.
func (c *clusterAccess) warnUnnamed(iam *eks.Inventory, principals map[Subject]bool) {
	if iam == nil {
		return
	}
	for _, s := range slices.SortedFunc(maps.Keys(principals), compareSubjects) {
		if s.Kind != KindIAMRole {
			continue
		}
		if like := iam.UnnamedLike(s.Name); len(like) > 0 && !slices.ContainsFunc(like, func(role *eks.Role) bool { return role.Address == s.Name }) {
			c.warnings = append(c.warnings, fmt.Sprintf("%s:%d: the name of role %q is only known at plan time and could be %s, which gets into the cluster; not followed",
				like[0].Source.File, like[0].Source.Line, like[0].Address, s.Name))
		}
	}
}

// addMemberships adds the steps to the groups and the user that a principal is in the cluster.
func (r *resolver) addMemberships(s Subject, a *eks.ClusterAccess) {
	through := "an access entry"
	if a.IsAWSAuth {
		through = "aws-auth"
	}
	source := kube.Source(a.Source)
	note := ""
	add := func(what string, isAccount bool, keys ...string) {
		e := &step{kind: eksAccessStep, from: s, actsOnly: isAccount, note: note, shown: &Evidence{Summary: what + ", through " + through, Source: &source}}
		r.access.steps[s] = append(r.access.steps[s], namedStep{e, keys})
	}
	for _, group := range a.Groups {
		if group == groupMasters {
			add("group "+group, false, append(fullControl(clusterScope), anyAccount)...)
		} else {
			add("group "+group, false, Subject{Kind: KindGroup, Name: group}.String())
		}
	}
	if strings.Contains(a.Username, "{{") {
		note = "if the session has that name"
		for _, user := range r.usersLike(a.Username) {
			add("username "+a.Username, user.Kind == KindServiceAccount, user.String())
		}
	} else if account, ok := serviceAccountFromUsername(a.Username); ok { // it has no token of the ServiceAccount
		add("username "+a.Username, true, account.String())
	} else if a.Username != "" {
		add("username "+a.Username, false, Subject{Kind: KindUser, Name: a.Username}.String())
	}
}

var sessionName = regexp.MustCompile(`\\{\\{SessionName(Raw)?\\}\\}`) // in a text that QuoteMeta made

// usersLike returns the known users whose name a caller can get by the choice of the name of its session.
func (r *resolver) usersLike(username string) []Subject {
	pattern := sessionName.ReplaceAllLiteralString(regexp.QuoteMeta(username), `[\w+=,.@-]+`)
	if strings.Contains(pattern, "{") { // another variable, which the caller does not choose
		return nil
	}
	isLike := regexp.MustCompile("^" + pattern + "$").MatchString
	var users []Subject
	for _, s := range r.subjects {
		if s.Kind == KindUser && isLike(s.Name) || s.Kind == KindServiceAccount && isLike("system:serviceaccount:"+s.Namespace+":"+s.Name) {
			users = append(users, s)
		}
	}
	return users
}

func (r *resolver) addPolicyGrants(s Subject, a *eks.ClusterAccess) error {
	if a.Policy == "" {
		return nil
	}
	scopes := []string{""}
	if a.Namespaces != nil {
		scopes = r.namespacesLike(a.Namespaces)
	}
	source := kube.Source(a.Source)
	if r.access.size += len(a.Rules()) * len(scopes); r.access.size > maxAccessGrants {
		return errTooMuchAccess
	}
	for _, rule := range a.Rules() {
		for _, scope := range scopes {
			r.access.grants[s] = append(r.access.grants[s], grant{
				binding: kube.ObjectRef{Kind: kindAccessEntry, Name: s.Name}, role: kube.ObjectRef{Kind: kindAccessPolicy, Name: a.Policy},
				namespace: scope, bindingSource: &source,
				rule: rbacv1.PolicyRule{Verbs: rule.Verbs, APIGroups: rule.APIGroups, Resources: rule.Resources, NonResourceURLs: rule.NonResourceURLs},
			})
		}
	}
	return nil
}

// namespacesLike returns the known namespaces that match one of the patterns, and those that patterns name in full.
func (r *resolver) namespacesLike(patterns []string) []string {
	known := map[string]bool{systemNamespace: true, "default": true}
	for scope := range r.byScope {
		known[scope] = scope != clusterScope
	}
	for namespace := range r.forbidsHostAccess {
		known[namespace] = true
	}
	found := map[string]bool{}
	for _, pattern := range patterns {
		if !strings.Contains(pattern, "*") {
			found[pattern] = true
			continue
		}
		for namespace, isNamespace := range known {
			if isMatch, err := path.Match(pattern, namespace); isNamespace && (err != nil || isMatch) {
				found[namespace] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(found))
}

// addRoleChains adds the steps from a role to those that it can assume, and to principals the roles that lead to one of them.
func (r *resolver) addRoleChains(iam *eks.Inventory, principals map[Subject]bool) {
	if iam == nil {
		return
	}
	assumptions := iam.Assumptions()
	of := map[Subject][]int{} // the assumptions about a role
	for i := range assumptions {
		for _, role := range assumptions[i].Roles {
			of[r.access.role(role)] = append(of[r.access.role(role)], i)
		}
	}
	isAdded := make([]bool, len(assumptions))
	queue := slices.SortedFunc(maps.Keys(principals), compareSubjects)
	for len(queue) > 0 {
		to := queue[0]
		queue = queue[1:]
		for _, i := range of[to] {
			key := fmt.Sprintf("roles of assumption %d", i)
			r.access.sets[to] = append(r.access.sets[to], key)
			if isAdded[i] {
				continue
			}
			isAdded[i] = true
			for _, caller := range assumptions[i].Callers {
				from, source := r.access.role(caller), kube.Source(caller.Source)
				e := &step{kind: assumeRoleStep, from: from, shown: &Evidence{Source: &source}} // followFrom adds the role
				r.access.steps[from] = append(r.access.steps[from], namedStep{e, []string{key}})
				if !principals[from] {
					principals[from] = true
					queue = append(queue, from)
				}
			}
		}
	}
}

// addPodRoles adds the steps from ServiceAccounts to their IAM roles, if those are among principals.
func (r *resolver) addPodRoles(iam *eks.Inventory, principals map[Subject]bool) {
	add := func(s, role Subject, how, trust string, source *kube.Source) {
		if !principals[role] || r.access.podRoles[s][role] != nil {
			return
		}
		if r.access.podRoles[s] == nil {
			r.access.podRoles[s] = map[Subject]*step{}
		}
		r.access.podRoles[s][role] = &step{kind: iamRoleStep, from: s, trust: trust, shown: &Evidence{Summary: how + " IAM role " + role.Name, Source: source}}
	}
	trusts := map[Subject]string{}
	if iam != nil {
		for _, role := range iam.Roles {
			trusts[r.access.role(role)] = role.TrustKind()
		}
		for i := range iam.Associations {
			a := &iam.Associations[i]
			if s, ok := associatedAccount(a); ok && a.Role != nil {
				source := kube.Source(a.Source)
				add(s, r.access.role(a.Role), "Pod Identity association with", trusts[r.access.role(a.Role)], &source)
			}
		}
	}
	for _, s := range r.byScope[clusterScope] {
		for _, arn := range r.roleARNs(s) {
			role := r.access.principal(KindIAMRole, eks.RoleNameFromARN(arn))
			add(s, role, "annotation "+eks.RoleARNAnnotation+" with", trusts[role], r.source(kube.ObjectRef(s)))
		}
	}
}

// addAccessSteps adds the steps of s that have to do with IAM principals.
func (g *reach) addAccessSteps(c *clusterAccess, s Subject) {
	for _, named := range c.steps[s] {
		for _, key := range named.keys {
			g.into[key] = append(g.into[key], named.step)
		}
	}
	for _, role := range slices.SortedFunc(maps.Keys(c.podRoles[s]), compareSubjects) {
		g.into[role.String()] = append(g.into[role.String()], c.podRoles[s][role])
	}
}

// throughPodRole returns the shortest way to the goal that begins with an IAM role of s, or nil.
func (r *resolver) throughPodRole(w *ways, s Subject, goal string) []PathStep {
	var best *place
	for _, role := range slices.SortedFunc(maps.Keys(r.access.podRoles[s]), compareSubjects) {
		at := place{subject: role}
		if length := w.next[at].length; length > 0 && (best == nil || length < w.next[*best].length) {
			best = &at
		}
	}
	if best == nil {
		return nil
	}
	e := r.access.podRoles[s][best.subject]
	first := PathStep{Kind: e.kind, To: best.subject.String(), Evidence: *e.shown, Note: roleNote(&IAMEvidence{Trust: e.trust}, false)}
	return r.followFrom(w, *best, []PathStep{first}, goal)
}
