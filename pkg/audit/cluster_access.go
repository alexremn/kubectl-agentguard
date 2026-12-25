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
	sets     map[Subject][]string          // the keys of the sets of roles that a role is in, see roleChains
	podRoles map[Subject]map[Subject]*step // the IAM roles of a ServiceAccount
	tags     map[Subject]roleTags          // of the IAM roles in the files
	spelling map[Subject]string            // the name of a principal, by its subject in small letters
	setting  setting
	size     int // how many grants
	warnings []string
}

// roleTags is what matters about the session tags of EKS Pod Identity. A session keeps them on its whole way, and AWS
// refuses it the next role if that does not allow sts:TagSession.
type roleTags struct {
	ofPods, all bool // these sessions of the role have the tags, see eks.Inventory.AlwaysTagged
	isAdmitted  bool // the role allows them
}

// start is where a way from s begins.
func (c *clusterAccess) start(s Subject) place { return place{subject: s, isTagged: c.tags[s].all} }

type namedStep struct {
	step *step
	keys []string
}

// maxAccessGrants bounds what access policies give, in rules by principal and namespace: some lines of Terraform can ask for
// gigabytes.
const maxAccessGrants = 500_000

var errTooMuchAccess = fmt.Errorf("the access policies have more than %d rules for all principals and namespaces together", maxAccessGrants)

// setting is what a comparison must see the same way before and after a change.
type setting struct {
	homes
	hasAWSAuth bool // the cluster may read aws-auth, so whoever changes that gets in; see isEKS
}

// homes says which account the IAM principals are of whose subjects have only a name. One of another account with the same
// name has the number of its account in front, so that it does not hide behind the first.
type homes struct {
	account map[Subject]string // the first known one, by the subject in small letters: AWS does not tell them apart
	isOpen  map[Subject]bool   // the account of a principal with that name is not known, so it can be any
}

func lower(kind, name string) Subject { return Subject{Kind: kind, Name: strings.ToLower(name)} }

func kindOf(p *eks.Principal) string {
	if p.Kind == "user" {
		return KindIAMUser
	}
	return KindIAMRole
}

// homesOf reads them from iam and from the aws-auth of snap. For a comparison, that is the one before the change.
func homesOf(snap *kube.Snapshot, iam *eks.Inventory) homes {
	h := homes{account: map[Subject]string{}, isOpen: map[Subject]bool{}}
	add := func(kind, account, name string) {
		key := lower(kind, name)
		if account == "" {
			h.isOpen[key] = true
		} else if h.account[key] == "" {
			h.account[key] = account
		}
	}
	access, _ := accessOf(snap, iam)
	for i := range access {
		p := &access[i].Principal
		add(kindOf(p), p.Account, p.Name)
	}
	if iam != nil {
		for _, role := range iam.Roles {
			add(KindIAMRole, role.Account, iamRoleName(role))
		}
	}
	return h
}

// accessOf returns the access in iam and in the aws-auth of snap, with the warnings about it.
func accessOf(snap *kube.Snapshot, iam *eks.Inventory) (all []eks.ClusterAccess, warnings []string) {
	if iam != nil {
		all, warnings = slices.Clone(iam.Access), slices.Clone(iam.AccessWarnings)
	}
	for i := range snap.AWSAuth {
		o := &snap.AWSAuth[i]
		source := snap.Sources[kube.ObjectRef{Kind: "ConfigMap", Namespace: o.Namespace, Name: o.Name}]
		access, more := eks.AWSAuth(o.Data, eks.Source(source))
		all, warnings = append(all, access...), append(warnings, more...)
	}
	return all, warnings
}

// subjects returns those that an IAM role or user is, spelled as at first: two when it may be the one of an unknown account.
func (c *clusterAccess) subjects(kind, account, name string) []Subject {
	key := lower(kind, name)
	if _, ok := c.spelling[key]; !ok {
		c.spelling[key] = name
	}
	named, home, isOpen := Subject{Kind: kind, Name: c.spelling[key]}, c.setting.account[key], c.setting.isOpen[key]
	if account == "" || account == home || home == "" && !isOpen {
		return []Subject{named}
	}
	other := Subject{Kind: kind, Name: account + ":" + named.Name}
	if isOpen {
		return []Subject{named, other}
	}
	return []Subject{other}
}

func (c *clusterAccess) roles(role *eks.Role) []Subject {
	return c.subjects(KindIAMRole, role.Account, iamRoleName(role))
}

// addClusterAccess adds the IAM principals that get into the cluster to the subjects, and the roles that can assume them.
func (r *resolver) addClusterAccess(snap *kube.Snapshot, iam *eks.Inventory, in setting) error {
	c := &r.access
	c.grants, c.steps, c.podRoles = map[Subject][]grant{}, map[Subject][]namedStep{}, map[Subject]map[Subject]*step{}
	c.sets, c.spelling, c.setting = map[Subject][]string{}, map[Subject]string{}, in
	var all []eks.ClusterAccess
	all, c.warnings = accessOf(snap, iam)
	if iam != nil {
		c.addTags(iam)
	}
	principals := map[Subject]bool{}
	for i := range all {
		a := &all[i]
		for _, s := range c.subjects(kindOf(&a.Principal), a.Principal.Account, a.Principal.Name) {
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
	}
	c.warnUnnamed(iam, all)
	chains := r.newRoleChains(iam)
	chains.leadTo(principals, slices.SortedFunc(maps.Keys(principals), compareSubjects))
	listed := slices.Collect(maps.Keys(principals))
	chains.leadTo(principals, r.addAdminRoles(iam, principals))
	r.addPodRoles(iam, principals)
	c.dropUnreached(principals, listed)
	r.subjects = append(r.subjects, slices.Collect(maps.Keys(principals))...)
	slices.SortFunc(r.subjects, compareSubjects)
	return nil
}

// addTags notes what is known about the session tags of the roles. Of several that are one subject, what stops least counts.
// One without a trust policy says nothing if another has one: it is the record of a policy alone.
func (c *clusterAccess) addTags(iam *eks.Inventory) {
	c.tags = map[Subject]roleTags{}
	hasTrust := map[Subject]bool{}
	for _, role := range iam.Roles {
		for _, s := range c.roles(role) {
			hasTrust[s] = hasTrust[s] || role.Trust != nil
		}
	}
	for _, role := range iam.Roles {
		ofPods, all := iam.AlwaysTagged(role)
		for _, s := range c.roles(role) {
			if role.Trust == nil && hasTrust[s] {
				continue
			}
			t, isKnown := c.tags[s]
			c.tags[s] = roleTags{ofPods && (t.ofPods || !isKnown), all && (t.all || !isKnown), role.AdmitsSessionTags() || t.isAdmitted}
		}
	}
}

// warnUnnamed names the roles of which it is not known whether they are one that gets in.
func (c *clusterAccess) warnUnnamed(iam *eks.Inventory, all []eks.ClusterAccess) {
	if iam == nil {
		return
	}
	isSeen := map[string]bool{}
	for i := range all {
		p := &all[i].Principal
		if p.Kind != "role" || isSeen[p.Name] {
			continue
		}
		isSeen[p.Name] = true
		if like := iam.UnnamedLike(p.Name); len(like) > 0 && !slices.ContainsFunc(like, func(role *eks.Role) bool { return role.Address == p.Name }) {
			c.warnings = append(c.warnings, fmt.Sprintf("%s:%d: the name of role %q is only known at plan time and could be %s, which gets into the cluster; not followed",
				like[0].Source.File, like[0].Source.Line, like[0].Address, p.Name))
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
	addGroup := func(shown, group string) {
		if group == groupMasters {
			add("group "+shown, false, append(fullControl(clusterScope), anyAccount)...)
		} else {
			add("group "+shown, false, Subject{Kind: KindGroup, Name: group}.String())
		}
	}
	for _, group := range a.Groups {
		text, isLike := fill(group, a.Principal.Account)
		if isLike == nil {
			addGroup(group, text)
			continue
		}
		note = noteOn(group)
		if isLike(groupMasters) {
			addGroup(group, groupMasters)
		}
		for _, s := range r.subjects {
			if s.Kind == KindGroup && s.Name != groupMasters && isLike(s.Name) {
				addGroup(group, s.Name)
			}
		}
		note = ""
	}
	username, isLike := fill(a.Username, a.Principal.Account)
	if isLike != nil {
		note = noteOn(a.Username)
		for _, s := range r.subjects {
			if s.Kind == KindUser && isLike(s.Name) || s.Kind == KindServiceAccount && isLike("system:serviceaccount:"+s.Namespace+":"+s.Name) {
				add("username "+a.Username, s.Kind == KindServiceAccount, s.String())
			}
		}
	} else if account, ok := serviceAccountFromUsername(username); ok { // it has no token of the ServiceAccount
		add("username "+a.Username, true, account.String())
	} else if username != "" {
		add("username "+a.Username, false, Subject{Kind: KindUser, Name: username}.String())
	}
}

var variable = regexp.MustCompile(`\{\{\w+\}\}`)

// fill returns a username or group of aws-auth or an access entry with its variables filled in. If it has others than that of
// the account, isLike tells whether they can make it a name.
func fill(text, account string) (_ string, isLike func(name string) bool) {
	if account != "" {
		text = strings.ReplaceAll(text, "{{AccountID}}", account)
	}
	fixed := variable.Split(text, -1)
	if len(fixed) == 1 {
		return text, nil
	}
	for i := range fixed {
		fixed[i] = regexp.QuoteMeta(fixed[i])
	}
	const value = `[\w+=,.@-]+` // what a session name can be, and so can all others
	return text, regexp.MustCompile("^" + strings.Join(fixed, value) + "$").MatchString
}

func noteOn(text string) string {
	if strings.Contains(text, "{{SessionName") { // or SessionNameRaw
		return "if the session has that name"
	}
	return "if AWS gives it that name"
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

// roleChains adds the steps from a role to those that it can assume.
type roleChains struct {
	access      *clusterAccess
	assumptions []eks.Assumption
	of          map[Subject][]int // the assumptions about a role
	isAdded     []bool            // by assumption: its callers have the step
}

func (r *resolver) newRoleChains(iam *eks.Inventory) *roleChains {
	c := &roleChains{access: &r.access, of: map[Subject][]int{}}
	if iam == nil {
		return c
	}
	c.assumptions = iam.Assumptions()
	c.isAdded = make([]bool, len(c.assumptions))
	for i := range c.assumptions {
		for _, role := range c.assumptions[i].Roles {
			for _, s := range r.access.roles(role) {
				c.of[s] = append(c.of[s], i)
			}
		}
	}
	return c
}

// leadTo adds the steps that lead to one of the queue, and to principals the roles that they start at.
func (c *roleChains) leadTo(principals map[Subject]bool, queue []Subject) {
	for len(queue) > 0 {
		to := queue[0]
		queue = queue[1:]
		for _, i := range c.of[to] {
			key := fmt.Sprintf("roles of assumption %d", i)
			c.access.sets[to] = append(c.access.sets[to], key)
			if c.isAdded[i] {
				continue
			}
			c.isAdded[i] = true
			for _, caller := range c.assumptions[i].Callers {
				source := kube.Source(caller.Source)
				for _, from := range c.access.roles(caller) {
					e := &step{kind: assumeRoleStep, from: from, shown: &Evidence{Source: &source}} // followFrom adds the role
					c.access.steps[from] = append(c.access.steps[from], namedStep{e, []string{key}})
					if !principals[from] {
						principals[from] = true
						queue = append(queue, from)
					}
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
		r.access.podRoles[s][role] = &step{kind: iamRoleStep, from: s, trust: trust, isTagged: r.access.tags[role].ofPods, shown: &Evidence{Summary: how + " IAM role " + role.Name, Source: source}}
	}
	trusts := map[Subject]string{}
	if iam != nil {
		for _, role := range iam.Roles {
			for _, s := range r.access.roles(role) {
				trusts[s] = role.TrustKind()
			}
		}
		for i := range iam.Associations {
			a := &iam.Associations[i]
			if s, ok := associatedAccount(a); ok && a.Role != nil {
				source := kube.Source(a.Source)
				for _, role := range r.access.roles(a.Role) {
					add(s, role, "Pod Identity association with", trusts[role], &source)
				}
			}
		}
	}
	for _, s := range r.byScope[clusterScope] {
		for _, arn := range r.roleARNs(s) {
			name := eks.RoleNameFromARN(arn)
			if name == "" {
				continue
			}
			for _, role := range r.access.subjects(KindIAMRole, strings.Split(arn, ":")[4], name) {
				add(s, role, "annotation "+eks.RoleARNAnnotation+" with", trusts[role], r.source(kube.ObjectRef(s)))
			}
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
		at := place{subject: role, isTagged: r.access.podRoles[s][role].isTagged}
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
