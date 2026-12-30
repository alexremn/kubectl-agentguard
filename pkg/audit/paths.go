package audit

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// The goals of a path, besides a subject.
const (
	GoalClusterAdmin = "cluster-admin" // full control of the cluster
	GoalAWSAdmin     = "aws-admin"     // an IAM role that AG009 reports
	GoalSecrets      = "secrets"       // reading every Secret, or those of kube-system
)

const systemNamespace = "kube-system"

// maxSize bounds the output, in steps and the resource names in them: the paths of a chain of n subjects have n*n/2 steps.
const maxSize = 100_000

// PathOptions select the paths to look for. Without From they start at every subject, without Goal they end at every goal.
type PathOptions struct {
	From *Subject
	Goal string // one of the goals above, or a subject as ParseSubject reads it

	Access *Access // the goal is a permission; instead of Goal
}

// PathStep is one step of a Path: what its holder can do, and which identity or goal that leads to.
type PathStep struct {
	Kind     string   `json:"kind"` // a kind of EscalationPath, or one of the steps that only paths have, such as iam-role
	To       string   `json:"to"`
	Evidence Evidence `json:"evidence"`
	Note     string   `json:"note,omitempty"`
}

// Path is a shortest way from a subject to a goal.
type Path struct {
	From  Subject    `json:"from"`
	Goal  string     `json:"goal"`
	Steps []PathStep `json:"steps"`
}

// PathReport is the result of Paths. No path to a goal means that none of the steps this package knows leads there.
type PathReport struct {
	Goals    []string `json:"goals"` // what was looked for
	Paths    []Path   `json:"paths"` // by goal, the shortest first
	Subjects int      `json:"subjects"`
	Skipped  int      `json:"skipped"` // the identities of Kubernetes and EKS themselves
	Warnings []string `json:"warnings"`

	waysTo map[string]*ways // by goal
}

// Paths returns how subjects get to more power over any number of steps. iam may be nil. The error wraps
// ErrSubjectNotFound when snap does not contain a subject that opts names.
func Paths(snap *kube.Snapshot, iam *eks.Inventory, opts PathOptions) (*PathReport, error) {
	r, err := newResolver(snap, iam)
	if err != nil {
		return nil, err
	}
	if opts.Access == nil {
		if err := r.addClusterAccess(snap, iam, setting{homesOf(snap, iam), isEKS(snap, iam)}); err != nil {
			return nil, err
		}
	}
	return r.paths(snap, iam, opts, r.isBuiltIn)
}

// paths is Paths without the subjects that isLeftOut picks, unless opts.From names one.
func (r *resolver) paths(snap *kube.Snapshot, iam *eks.Inventory, opts PathOptions, isLeftOut func(Subject) bool) (*PathReport, error) {
	report := &PathReport{Goals: []string{GoalClusterAdmin, GoalSecrets}, Paths: []Path{}, waysTo: map[string]*ways{}}
	if iam != nil {
		report.Goals = append(report.Goals, GoalAWSAdmin)
	}
	var target *Subject
	claims, isAboutData, err := r.claimsAsked(opts.Goal)
	if err != nil {
		return nil, err
	}
	if isAboutData {
		report.Goals = []string{}
		for _, c := range claims {
			report.Goals = append(report.Goals, claimGoal(c))
		}
	} else if opts.Goal != "" {
		if target, err = r.goalSubject(opts.Goal, iam != nil); err != nil {
			return nil, err
		}
		report.Goals = []string{opts.Goal}
		if target != nil {
			report.Goals[0] = target.String()
		}
	}
	if opts.Access != nil {
		report.Goals = []string{opts.Access.String()}
	}
	candidates := slices.DeleteFunc(slices.Clone(r.subjects), func(s Subject) bool { return target != nil && s == *target })
	sources := slices.DeleteFunc(slices.Clone(candidates), isLeftOut)
	report.Skipped = len(candidates) - len(sources)
	if opts.From != nil {
		if !r.has(*opts.From) {
			return nil, fmt.Errorf("%w: %s", ErrSubjectNotFound, *opts.From)
		}
		sources, report.Skipped = []Subject{*opts.From}, 0
	}
	report.Subjects = len(sources)
	var uses *claimUses
	if isAboutData {
		uses = r.claimUses()
	}
	g := r.newReach(opts.Access, uses)
	losses := &lossWays{g, uses, map[string]*ways{}}
	size := 0
	for i, goal := range report.Goals {
		var next *ways
		if isAboutData {
			next = losses.to(claims[i])
		} else {
			next = g.backwardsFrom(goalKeys(goal, opts.Access), target)
		}
		report.waysTo[goal] = next
		paths := make([]Path, 0, len(sources))
		for _, s := range sources {
			if steps := r.follow(next, s, goal); len(steps) > 0 && r.destroysBackups(next.loss, s) {
				steps = r.explainLoss(next.loss, s, steps)
				paths = append(paths, Path{From: s, Goal: goal, Steps: steps})
				size += sizeOf(steps)
			}
			if size > maxSize {
				return nil, errTooManySteps
			}
		}
		slices.SortStableFunc(paths, func(a, b Path) int { return cmp.Compare(len(a.Steps), len(b.Steps)) })
		report.Paths = append(report.Paths, paths...)
	}
	var iamWarnings []string
	if opts.Access == nil && (opts.Goal == "" || opts.Goal == GoalAWSAdmin) { // no other goal has to do with IAM
		iamWarnings = r.iamWarnings(iam, r.byScope[clusterScope])
	}
	var volumeWarnings []string
	if isAboutData {
		volumeWarnings = r.volumeWarnings()
	}
	report.Warnings = r.collectWarnings(snap, iam, g.warnings, iamWarnings, r.access.warnings, volumeWarnings)
	return report, nil
}

var errTooManySteps = fmt.Errorf("the paths have more than %d steps and resource names: name a subject, a goal or both", maxSize)

func sizeOf(steps []PathStep) int {
	size := len(steps)
	for i := range steps {
		size += len(steps[i].Evidence.ResourceNames)
	}
	return size
}

// goalSubject returns the subject that goal names, or nil for one of the constant goals.
func (r *resolver) goalSubject(goal string, hasIAM bool) (*Subject, error) {
	switch goal {
	case GoalClusterAdmin, GoalSecrets:
		return nil, nil
	case GoalAWSAdmin:
		if !hasIAM {
			return nil, errors.New("the goal " + GoalAWSAdmin + " needs --iam-dir")
		}
		return nil, nil
	}
	subject, err := ParseSubject(goal)
	if err != nil {
		return nil, fmt.Errorf("unknown goal %q: want %s, %s, %s, %s, %s<namespace>/<name>, %s<name> or a subject: %w", goal, GoalClusterAdmin, GoalSecrets, GoalAWSAdmin, GoalDataLoss, claimPrefix, volumePrefix, err)
	}
	if !r.has(subject) {
		return nil, fmt.Errorf("%w: %s", ErrSubjectNotFound, subject)
	}
	return &subject, nil
}

// step is an edge of the graph: what one subject can do. The evidence is made only for the steps of a result.
type step struct {
	kind  string
	from  Subject
	grant grant
	hit   hit
	// It gives no credentials of the subject it leads to: impersonation of anybody but system:masters, who can run pods.
	actsOnly bool

	over         *kube.Workload // the pod whose node the step leads over, if it is one that runs already
	changesLabel bool           // the subject can change what Pod Security forbids in the namespace

	note  string // when the step holds, for what has to do with access to EKS
	trust string // of the IAM role that the step leads to, as eks.Role.TrustKind says it

	isTagged bool // the session of the IAM role that the step leads to has the tags of EKS Pod Identity

	shown *Evidence // set for an IAM role from the start, for a grant once a path needs it
}

// reach is the graph of all steps, by where they lead: a goal, a subject, or a set of subjects such as the ServiceAccounts
// of a namespace. The sets keep it linear in the grants of all subjects, also when everybody reaches everybody.
type reach struct {
	into     map[string][]*step
	onNodes  map[Subject]bool // see isOnNode, with the groups of their namespaces
	warnings []string
	access   *clusterAccess
	sets     map[Subject][]string // more keys of some subjects: see crossplane

	isImpersonationAsked bool // the goal is a permission to impersonate
}

// The keys of the sets of subjects.
const (
	anyUser    = "every user" // not the ServiceAccounts: the API server wants "impersonate" on serviceaccounts for their usernames
	anyGroup   = "every group"
	anyAccount = "some account" // of any namespace: what leads to a set of ServiceAccounts leads to the groups they are all in
	anyDefault = "some default" // the ServiceAccount "default" of any namespace
	theAccess  = "the access"   // that PathOptions ask for
)

func accountsOf(scope string) string { return "accounts of " + scope }
func accountsNamed(n string) string  { return "accounts named " + n }
func controlOf(scope string) string  { return "control of " + scope }

// throughStore is a key of its own, so that the search takes the other ways to the same account first: they need no server.
func throughStore(s Subject) string { return "through a store to " + s.String() }

const anyDefaultThroughStore = "through a store to some default" // as anyDefault

// setsOf returns the keys under which the steps to s are.
func setsOf(s Subject) []string {
	switch s.Kind {
	case KindIAMRole, KindIAMUser:
		return []string{s.String()}
	case KindServiceAccount:
		return []string{s.String(), accountsOf(s.Namespace), accountsOf(clusterScope), accountsNamed(s.Name), throughStore(s)}
	case KindUser:
		return []string{s.String(), anyUser}
	}
	keys := []string{s.String(), anyGroup}
	// Every namespace has the ServiceAccount "default", which the input may not name. It is a member of these.
	switch namespace, isOfNamespace := strings.CutPrefix(s.Name, groupServiceAccounts+":"); {
	case isOfNamespace:
		keys = append(keys, accountsOf(namespace), accountsOf(clusterScope), accountsNamed(defaultAccount),
			Subject{Kind: KindServiceAccount, Namespace: namespace, Name: defaultAccount}.String(),
			throughStore(Subject{Kind: KindServiceAccount, Namespace: namespace, Name: defaultAccount}))
	case s.Name == groupServiceAccounts || s.Name == groupAuthenticated:
		keys = append(keys, anyAccount, anyDefault, anyDefaultThroughStore)
	}
	return keys
}

// fullControl are the keys of what full control of a scope leads to.
func fullControl(scope string) []string {
	switch scope {
	case clusterScope:
		return []string{GoalClusterAdmin, GoalSecrets, accountsOf(clusterScope), anyUser, anyGroup}
	case systemNamespace:
		return []string{GoalSecrets, accountsOf(scope), controlOf(scope), controlOf(someNamespace), onNodes}
	default: // it can change the labels of the namespace, and so what Pod Security forbids there
		return []string{accountsOf(scope), controlOf(scope), controlOf(someNamespace), onNodes}
	}
}

const someNamespace = "some namespace"

// goalKeys returns the keys that the last step to a goal is under. Whoever controls the scope of a permission can give it to
// itself.
func goalKeys(goal string, access *Access) []string {
	switch {
	case access == nil:
		return []string{goal}
	case access.clusterScoped:
		return []string{theAccess, GoalClusterAdmin}
	case access.Namespace != "":
		return []string{theAccess, GoalClusterAdmin, controlOf(access.Namespace), controlOf(clusterScope)}
	default:
		return []string{theAccess, GoalClusterAdmin, controlOf(someNamespace)}
	}
}

// newReach makes the graph of all steps. Those that lead to the loss of data are in it only if uses is not nil.
func (r *resolver) newReach(access *Access, uses *claimUses) *reach {
	g := &reach{into: map[string][]*step{}, onNodes: map[Subject]bool{}, access: &r.access}
	pods := &podIndex{in: map[string][]*kube.Workload{}, named: map[kube.ObjectRef][]*kube.Workload{}}
	for _, s := range r.byScope[clusterScope] {
		pods.add(s.Namespace, r.running[s])
		if r.isOnNode(s) {
			g.onNodes[s] = true
			g.onNodes[Subject{Kind: KindGroup, Name: groupServiceAccounts + ":" + s.Namespace}] = true
		}
	}
	servers, hookWriters := r.veleroServers(), map[string][]Subject{}
	argoCDs, projectWarnings := r.argoCDs(access, uses)
	g.warnings = append(g.warnings, projectWarnings...)
	appWriters := applicationWriters{}
	flux, ofFlux := r.fluxControllers(), unknownWriters{}
	workflowScopes, ofWorkflows := r.workflowScopes(), unknownWriters{}
	issuing, ofIssuers := r.certManagers(access), unknownWriters{}
	syncing, ofStores := r.externalSecrets(), unknownWriters{}
	composing, ofCrossplane := r.crossplane(), unknownWriters{}
	g.sets = composing.sets
	for _, s := range r.subjects {
		grants := r.grants(s)
		addStep := func(proto step, keys ...string) {
			kind := proto.kind
			actsOnly := proto.actsOnly || kind == impersonateStep && keys[0] != GoalClusterAdmin
			var e *step
			put := func(key string) {
				// The search takes the first step that it can use. Those that lead to the same place in the same way are never used.
				for i := len(g.into[key]) - 1; i >= 0 && g.into[key][i].from == s; i-- {
					if other := g.into[key][i]; other.actsOnly == actsOnly && (other.kind == impersonateStep) == (kind == impersonateStep) {
						return
					}
				}
				if e == nil {
					proto.from, proto.grant, proto.actsOnly = s, grants[proto.hit.grant], actsOnly
					e = &proto
				}
				g.into[key] = append(g.into[key], e)
			}
			for _, key := range keys {
				put(key)
			}
			if slices.ContainsFunc(keys, func(key string) bool { return strings.HasPrefix(key, accountsOf("")) }) {
				put(anyAccount)
			}
		}
		var overAWSAuth []step
		var control *step // the first one is enough: they all lead to the same controllers
		addControl := func(proto step, keys ...string) {
			addStep(proto, keys...)
			// Whoever controls the namespace of aws-auth, or all of them one at a time, can change it.
			if slices.Contains(keys, controlOf(systemNamespace)) || slices.Contains(keys, controlOf(clusterScope)) {
				overAWSAuth = append(overAWSAuth, step{kind: proto.kind, hit: proto.hit, note: joinNotes(proto.note, awsAuthNote)})
			}
			if control == nil && controlsNamespace(keys) {
				control = &proto
			}
		}
		add := func(kind string, h *hit, keys ...string) { addControl(step{kind: kind, hit: *h}, keys...) }
		each := func(hits []hit, visit func(h *hit, scope string)) {
			for i := range hits {
				visit(&hits[i], grants[hits[i].grant].scope())
			}
		}
		if access != nil {
			each(access.hits(grants), func(h *hit, _ string) { add("holds", h, theAccess) })
			g.isImpersonationAsked = access.isImpersonation()
		}
		each(fullWildcards(grants), func(h *hit, scope string) {
			rule := grants[h.grant].rule
			h.apiGroups, h.resources, h.verbs = rule.APIGroups, rule.Resources, rule.Verbs
			add("full-control", h, fullControl(scope)...)
		})
		each(scan(grants, unscopedSecretProbes), func(h *hit, scope string) {
			if scope == clusterScope || scope == systemNamespace {
				add("read-secrets", h, GoalSecrets)
			}
		})
		each(runPodHits(grants), func(h *hit, scope string) {
			add("run-as", h, newPodKeys(scope, access)...)
		})
		// The search takes the first of several steps. A new workflow needs nothing else, but one to change has to be there.
		madePods, changedPods, unknownWorkflows := workflowSteps(workflowScopes, grants)
		ofWorkflows.add(s, r.withoutArgoCDs(s, unknownWorkflows))
		for i := range madePods {
			addStep(madePods[i].step, madePods[i].keys(access)...)
		}
		each(scan(grants, intoPodProbes), func(h *hit, scope string) { add("exec-into", h, accountsOf(scope)) })
		each(scan(grants, tokenProbes), func(h *hit, scope string) {
			add("mint-token", h, accountKeys(scope, grants[h.grant].rule.ResourceNames)...)
		})
		newIssuers, changedIssuers, unknownIssuers := issuerSteps(issuing, grants, access)
		if !slices.ContainsFunc(issuing, func(c certManager) bool { return c.account == s }) { // the installer lets it change all of them, for their status
			ofIssuers.add(s, unknownIssuers)
		}
		certain, others := r.nodeSteps(grants, pods)
		for i := range certain {
			addStep(certain[i], onNodes)
		}
		addImpersonation(grants, add)
		addBypass(grants, add)
		for i := range others {
			addStep(others[i], maybeOnNodes)
		}
		if uses != nil {
			r.addDataSteps(grants, uses, certain, slices.Concat(others, r.clusterPodSteps(grants, uses)), addStep)
		}
		for _, scope := range addHookSteps(servers, grants, addStep) {
			hookWriters[scope] = append(hookWriters[scope], s)
		}
		appWriters.add(s, addApplicationSteps(argoCDs, grants, addControl))
		ofFlux.add(s, addFluxSteps(flux, grants, addStep))
		if control != nil {
			addFluxControlSteps(flux, *control, addStep)
		}
		for i := range newIssuers { // they need cert-manager and a server, so they come after the ways that need neither
			addStep(newIssuers[i].step, newIssuers[i].keys...)
		}
		unknownStores := addStoreSteps(syncing, grants, addStep)
		if !slices.ContainsFunc(syncing, func(c externalSecrets) bool { return c.account == s }) { // it may change all of them, for their status
			ofStores.add(s, unknownStores)
		}
		unknownObjects := composing.addSteps(grants, access, addStep)
		ofCrossplane.add(s, composing.withoutOwn(s, unknownObjects))
		for i := range changedPods {
			addStep(changedPods[i].step, changedPods[i].keys(access)...)
		}
		if uses != nil {
			for _, pods := range [][]workflowPods{madePods, changedPods} {
				for i := range pods {
					addStep(pods[i].step, pods[i].claimKeys()...)
				}
			}
		}
		each(scan(grants, mutatingWebhookProbes), func(h *hit, _ string) { add("admission-control", h, fullControl(clusterScope)...) })
		for i := range changedIssuers {
			addStep(changedIssuers[i].step, changedIssuers[i].keys...)
		}
		if violations := sortViolations(r.admin[s]); s.Kind == KindServiceAccount && len(violations) > 0 {
			evidence := adminEvidence(&violations[0])
			g.into[GoalAWSAdmin] = append(g.into[GoalAWSAdmin], &step{kind: iamRoleStep, from: s, shown: &evidence})
		}
		g.addAccessSteps(&r.access, s)
		if r.access.setting.hasAWSAuth { // last, because the search takes the first of several steps
			if h := awsAuthWrite(grants); h != nil {
				overAWSAuth = append(overAWSAuth, step{kind: editAWSAuthStep, hit: *h, note: awsAuthNote})
			}
			for i := range overAWSAuth {
				addStep(overAWSAuth[i], fullControl(clusterScope)...)
			}
		}
		direct := slices.DeleteFunc(slices.Clone(grants), func(g grant) bool { return g.via != "" }) // a group has its own warning
		if hits := scan(direct, constrainedImpersonationProbes); len(hits) > 0 {
			g.warnings = append(g.warnings, fmt.Sprintf("%s holds a constrained impersonation permission (%s): paths do not follow it",
				s, strings.Join(hits[0].verbs, ", ")))
		}
	}
	g.warnings = append(g.warnings, unknownServerWarnings(hookWriters)...)
	g.warnings = append(g.warnings, appWriters.warnings(len(argoCDs) > 0)...)
	g.warnings = append(g.warnings, ofFlux.warnings(" of Flux, but the input has no running controller of Flux for them: what they deploy is not known")...)
	g.warnings = append(g.warnings, ofWorkflows.warnings(" where the input has no running controller for them: which pods they start is not known")...)
	g.warnings = append(g.warnings, ofIssuers.warnings(" of cert-manager where the input has no running controller for them that may read Secrets: which ones these get is not known")...)
	g.warnings = append(g.warnings, ofStores.warnings(" of External Secrets where the input has no running controller that takes them: what they reach is not known")...)
	g.warnings = append(g.warnings, ofCrossplane.warnings(" of Crossplane where the input has no running controller that takes them: what they reach is not known")...)
	return g
}

var (
	intoPodProbes         = slices.Concat(podCommandProbes, servedInjectionProbes, podImageProbes)
	mutatingWebhookProbes = []probe{{group: admissionGroup, resource: "mutatingwebhookconfigurations", verbs: writeVerbs, clusterScoped: true}}

	impersonateAccountProbes = []probe{{resource: "serviceaccounts", verbs: []string{"impersonate"}}}
	impersonateUserProbes    = []probe{{resource: "users", verbs: []string{"impersonate"}, clusterScoped: true}}
	impersonateGroupProbes   = []probe{{resource: "groups", verbs: []string{"impersonate"}, clusterScoped: true}}

	constrainedImpersonationProbes = slices.DeleteFunc(slices.Clone(impersonationProbes), func(p probe) bool { return p.group == "" })
)

// defaultAccount is the ServiceAccount that Kubernetes creates in every namespace.
const defaultAccount = "default"

// accountKeys are the keys of the ServiceAccounts in a scope, or of the named ones.
func accountKeys(scope string, names []string) []string {
	if len(names) == 0 {
		return []string{accountsOf(scope)}
	}
	keys := make([]string, 0, len(names))
	for _, name := range names {
		if name == defaultAccount {
			keys = append(keys, anyDefault)
		}
		if scope == clusterScope {
			keys = append(keys, accountsNamed(name))
		} else {
			keys = append(keys, Subject{Kind: KindServiceAccount, Namespace: scope, Name: name}.String())
		}
	}
	return keys
}

type addStep func(kind string, h *hit, keys ...string)

// addImpersonation adds whom grants can impersonate. A request that impersonates a group must impersonate a user too.
func addImpersonation(grants []grant, add addStep) {
	accounts, users := scan(grants, impersonateAccountProbes), scan(grants, impersonateUserProbes)
	for i := range accounts {
		g := &grants[accounts[i].grant]
		add(impersonateStep, &accounts[i], accountKeys(g.scope(), g.rule.ResourceNames)...)
	}
	for i := range users {
		names := grants[users[i].grant].rule.ResourceNames
		if len(names) == 0 {
			add(impersonateStep, &users[i], anyUser)
		}
		for _, name := range names {
			add(impersonateStep, &users[i], Subject{Kind: KindUser, Name: name}.String()) // for that of a ServiceAccount there is no such subject
		}
	}
	// Full control of a namespace is not in scan, and is one of its ServiceAccounts too.
	if len(accounts)+len(users) == 0 && !slices.ContainsFunc(grants, func(g grant) bool { return g.isFullWildcard() }) {
		return
	}
	groups := scan(grants, impersonateGroupProbes)
	for i := range groups {
		names := grants[groups[i].grant].rule.ResourceNames
		if len(names) == 0 || slices.Contains(names, groupMasters) {
			add(impersonateStep, &groups[i], fullControl(clusterScope)...)
		}
		for _, name := range names {
			if name != groupMasters {
				add(impersonateStep, &groups[i], Subject{Kind: KindGroup, Name: name}.String())
			}
		}
	}
}

// addBypass adds where grants can give their holder more permissions: with bind and a binding to write, or with escalate and
// a role to change. Creating a role is not enough for the second: nobody is bound to it. Which names the written objects may have is not looked at.
func addBypass(grants []grant, add addStep) {
	rbacProbe := func(resource string, isClusterScoped bool, verbs ...string) []probe {
		return []probe{{group: rbacv1.GroupName, resource: resource, verbs: verbs, clusterScoped: isClusterScoped}}
	}
	for _, way := range []struct {
		bypass, write []probe
		isCluster     bool // the way leads to the whole cluster
	}{
		{rbacProbe("clusterroles", false, "bind"), rbacProbe("clusterrolebindings", true, writeVerbs...), true},
		{rbacProbe("clusterroles", true, "escalate"), rbacProbe("clusterroles", true, "patch", "update"), true},
		{rbacProbe("clusterroles", false, "bind"), rbacProbe("rolebindings", false, writeVerbs...), false},
		{rbacProbe("roles", false, "escalate"), rbacProbe("roles", false, "patch", "update"), false},
	} {
		writes := map[string]bool{} // by scope
		for _, i := range grantsOf(scan(grants, way.write)) {
			writes[grants[i].scope()] = true
		}
		if len(writes) == 0 {
			continue
		}
		hits, isEverywhereDone := scan(grants, way.bypass), false
		for i := range hits {
			g := &grants[hits[i].grant]
			names := g.rule.ResourceNames
			if way.bypass[0].verbs[0] == "bind" && len(names) > 0 && !slices.Contains(names, clusterAdmin) {
				continue // the power of other roles is not looked at; explain shows the grant
			}
			switch {
			case way.isCluster && g.scope() == clusterScope:
				add("rbac-escalate", &hits[i], fullControl(clusterScope)...)
			case way.isCluster:
			case g.scope() != clusterScope:
				if writes[g.scope()] || writes[clusterScope] {
					add("rbac-escalate", &hits[i], fullControl(g.scope())...)
				}
			case isEverywhereDone: // all grants for the whole cluster lead to the same places
			case writes[clusterScope]: // every namespace, one at a time
				add("rbac-escalate", &hits[i], accountsOf(clusterScope), GoalSecrets, controlOf(clusterScope), controlOf(someNamespace))
				isEverywhereDone = true
			default:
				isEverywhereDone = true
				for _, scope := range slices.Sorted(maps.Keys(writes)) {
					add("rbac-escalate", &hits[i], fullControl(scope)...)
				}
			}
		}
	}
}

func grantsOf(hits []hit) []int {
	indexes := make([]int, 0, len(hits))
	for i := range hits {
		indexes = append(indexes, hits[i].grant)
	}
	return indexes
}

// The kinds of step that matter to the search.
const (
	impersonateStep = "impersonate"
	iamRoleStep     = "iam-role"
)

// place is where a way can be: a subject whose credentials it has, or one that it only acts as. Impersonation gives no token,
// so it does not lead on to an IAM role. Nor to another impersonation, because the API server asks for the permission of the
// one who sends the request. The session of an IAM role has the tags of EKS Pod Identity or not, see roleTags.
type place struct {
	subject  Subject
	actsOnly bool
	isTagged bool
}

// statesOf returns the places where a way can be at s.
func statesOf(s Subject) [2]place {
	if s.Kind == KindIAMRole {
		return [2]place{{subject: s}, {subject: s, isTagged: true}}
	}
	return [2]place{{subject: s}, {subject: s, actsOnly: true}}
}

// onward is the next step on a shortest way, and the place it leads to; none when it leads to the goal.
type onward struct {
	step   *step
	to     *place
	key    string // that the step was found under
	length int    // of the whole way, in steps
}

// ways are the shortest ways to a goal.
type ways struct {
	next     map[place]onward // by where they start
	fromNode *place           // the first place on the one from a node, or nil
	loss     *loss            // set if the goal is the loss of a claim
}

func (g *reach) needsCredentials(e *step) bool {
	return e.kind == iamRoleStep || e.kind == impersonateStep || e.kind == "holds" && g.isImpersonationAsked
}

// backwardsFrom returns the first step of a shortest way to the goal for every place that has one. target is the goal when
// it is a subject.
func (g *reach) backwardsFrom(goals []string, target *Subject) *ways {
	next := map[place]onward{}
	var fromNode *place
	type visit struct {
		key                string
		actsOnly, isTagged bool
	}
	seen := map[visit]bool{}
	var queue []place
	arrive := func(key string, to *place) {
		v := visit{key: key}
		if to != nil {
			v.actsOnly, v.isTagged = to.actsOnly, to.isTagged
		}
		if seen[v] {
			return
		}
		seen[v] = true
		length := 1
		if to != nil {
			length += next[*to].length
		}
		for _, e := range g.into[key] {
			if to != nil && to.actsOnly != e.actsOnly || target != nil && e.from == *target {
				continue
			}
			if to != nil && e.kind == iamRoleStep && to.isTagged != e.isTagged {
				continue
			}
			for _, from := range statesOf(e.from) {
				if _, known := next[from]; known || from.actsOnly && g.needsCredentials(e) || e.kind == assumeRoleStep && from.isTagged != to.isTagged {
					continue
				}
				next[from] = onward{e, to, key, length}
				queue = append(queue, from)
			}
		}
	}
	if target == nil {
		for _, key := range goals {
			arrive(key, nil)
		}
	} else {
		states := statesOf(*target)
		queue = append(queue, states[:]...)
	}
	for len(queue) > 0 { // all places of one length at a time
		level := queue
		queue = nil
		for _, to := range level {
			for _, key := range setsOf(to.subject) {
				arrive(key, &to)
			}
			for _, key := range g.sets[to.subject] {
				arrive(key, &to)
			}
			if !to.isTagged || g.access.tags[to.subject].isAdmitted {
				for _, key := range g.access.sets[to.subject] {
					arrive(key, &to)
				}
			}
			if g.onNodes[to.subject] {
				arrive(onNodes, &to)
				if fromNode == nil && !to.actsOnly {
					fromNode = &to
				}
			}
		}
		for _, to := range level {
			if g.onNodes[to.subject] {
				arrive(maybeOnNodes, &to)
			}
		}
	}
	return &ways{next: next, fromNode: fromNode}
}

// follow writes down the way from s to the goal, or nothing when there is none.
func (r *resolver) follow(w *ways, s Subject, goal string) []PathStep {
	at := r.access.start(s)
	own := r.hostPodOf(s)
	if own != nil && w.loss.isOnNode() && w.next[at].length != 1 {
		return r.followOverNode(w, own, goal)
	}
	if own != nil && w.fromNode != nil && w.fromNode.subject != s {
		if direct := w.next[at].length; direct == 0 || direct > 1+w.next[*w.fromNode].length {
			return r.followOverNode(w, own, goal)
		}
	}
	return r.followFrom(w, at, nil, goal)
}

// followOverNode writes down the way from the node of a privileged pod to the goal. The goal must be on nodes itself, or
// w.fromNode must be there.
func (r *resolver) followOverNode(w *ways, pod *kube.Workload, goal string) []PathStep {
	if w.loss.isOnNode() {
		return []PathStep{r.overOwnPod(pod, goal, sameNodeAsVolume)}
	}
	first := r.throughOwnPod(pod, w.fromNode.subject, w.next[*w.fromNode].step)
	return r.followFrom(w, *w.fromNode, []PathStep{first}, goal)
}

// followFrom adds the way from at to the goal to steps.
func (r *resolver) followFrom(w *ways, at place, steps []PathStep, goal string) []PathStep {
	for {
		n, known := w.next[at]
		if !known {
			return steps
		}
		out := PathStep{Kind: n.step.kind, To: goal, Evidence: n.step.evidence()}
		if n.to != nil {
			out.To = n.to.subject.String()
			then, isOverNode := w.next[*n.to].step, n.key == onNodes || n.key == maybeOnNodes
			switch {
			case isOverNode && n.to.subject.Kind == KindServiceAccount:
				out.Note = joinNotes(r.nodeNote(n.step), r.execNote(n.to.subject, then))
			case isOverNode: // the group of a ServiceAccount that is there
				out.Note = r.nodeNote(n.step)
			case n.step.kind == iamRoleStep:
				out.Note = roleNote(&IAMEvidence{Trust: n.step.trust}, isMinted(steps))
			case n.step.kind == assumeRoleStep:
				out.Evidence.Summary = "sts:AssumeRole on IAM role " + n.to.subject.Name
			case n.step.kind == "exec-into":
				out.Note = r.execNote(n.to.subject, then)
			}
		}
		switch {
		case n.step.note == "":
		case n.key == onNodes || n.key == maybeOnNodes: // that of an Application
			out.Note = joinNotes(n.step.note, out.Note)
		default:
			out.Note = n.step.note
		}
		if n.step.kind == iamRoleStep && out.Evidence.IAM != nil {
			out.Note = roleNote(out.Evidence.IAM, isMinted(steps))
		}
		steps = append(steps, out)
		if n.to == nil {
			return steps
		}
		at = *n.to
	}
}

// execNote says what getting into a pod of the subject depends on. then is the step after that, or nil. For an IAM role the pod
// has another token, which EKS mounts whatever the pod says about that of the ServiceAccount.
func (r *resolver) execNote(s Subject, then *step) string {
	switch {
	case s.Kind == KindGroup:
		return "if a pod runs as a member"
	case len(r.workloads[s]) == 0:
		return "if a pod runs as it: the input has none"
	case len(r.running[s]) == 0:
		return "if a pod runs as it: those of the cluster have finished"
	case !r.isMounted(s) && (then == nil || then.kind != iamRoleStep):
		return "if a pod has its token: none in the input mounts it"
	default:
		return ""
	}
}

// isMinted reports whether the last step gives a token that is not bound to a pod.
func isMinted(steps []PathStep) bool {
	return len(steps) > 0 && slices.Contains([]string{"mint-token", issuerStep}, steps[len(steps)-1].Kind)
}

// roleNote says what getting an IAM role depends on. AG009 reports a role whatever its trust policy says.
func roleNote(iam *IAMEvidence, isMinted bool) string {
	switch {
	case len(iam.Via) > 0 && isMinted:
		return "unless the first role comes from EKS Pod Identity, which takes only a token that is bound to a pod"
	case len(iam.Via) > 0:
		return ""
	case iam.Trust == "other" || iam.Trust == "none":
		return "if its trust policy lets the ServiceAccount: it does not name EKS"
	case iam.Trust == "pod-identity" && isMinted:
		return "EKS Pod Identity takes only a token that is bound to a pod"
	default:
		return ""
	}
}

func (e *step) evidence() Evidence {
	if e.shown == nil {
		h := e.hit
		h.grant = 0
		e.shown = &itemsOf([]grant{e.grant}, []hit{h})[0].Evidence
	}
	return *e.shown
}
