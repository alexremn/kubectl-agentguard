package audit

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// GoalDataLoss stands for every PersistentVolumeClaim of the input, and for every volume that is left without its claim. The
// goal of one is claimGoal.
const GoalDataLoss = "data-loss"

const (
	claimPrefix  = "pvc:"
	volumePrefix = "pv:"
)

// isLeft reports whether c is no claim but a volume whose claim is gone, as in kube.Volumes.Released.
func isLeft(c *kube.Claim) bool { return c.Namespace == "" }

func claimGoal(c *kube.Claim) string {
	if isLeft(c) {
		return volumePrefix + c.Name
	}
	return claimPrefix + c.Namespace + "/" + c.Name
}

// The kinds of the last step to the loss of a claim, besides those that also lead elsewhere.
const (
	deleteVolumeStep = "delete-volume"
	changeVolumeStep = "change-volume"
	mountVolumeStep  = "mount-volume"
	execStep         = "exec-into"
)

const (
	elsewhereWarning = "data-loss looks at the snapshots and the Velero backups of the cluster only: other backups are not known and do not count"
	storageWarning   = "a Velero backup counts as its objects in the cluster describe it: whether it is still in its storage, who can delete it there from outside the cluster, and whether the storage locks it, is not looked at"
)

// IsAboutData reports whether a goal needs kube.Snapshot.Volumes.
func IsAboutData(goal string) bool {
	return goal == GoalDataLoss || strings.HasPrefix(goal, claimPrefix) || strings.HasPrefix(goal, volumePrefix)
}

// claimsAsked returns the claims that goal is about, or nil and false for any other goal.
func (r *resolver) claimsAsked(goal string) (claims []*kube.Claim, isAsked bool, err error) {
	if !IsAboutData(goal) {
		return nil, false, nil
	}
	name, isClaim := strings.CutPrefix(goal, claimPrefix)
	if namespace, claim, ok := strings.Cut(name, "/"); isClaim && (!ok || namespace == "" || claim == "") {
		return nil, true, fmt.Errorf("invalid goal %q: want %s<namespace>/<name>", goal, claimPrefix)
	}
	volume, isVolume := strings.CutPrefix(goal, volumePrefix)
	if isVolume && volume == "" {
		return nil, true, fmt.Errorf("invalid goal %q: want %s<name>", goal, volumePrefix)
	}
	if r.volumes != nil {
		for _, list := range [][]kube.Claim{r.volumes.Claims, r.volumes.Released} {
			for i := range list {
				if c := &list[i]; goal == GoalDataLoss || claimGoal(c) == goal {
					claims = append(claims, c)
				}
			}
		}
	}
	switch {
	case isClaim && len(claims) == 0:
		return nil, true, fmt.Errorf("the input has no PersistentVolumeClaim %s with a volume", name)
	case isVolume && len(claims) == 0:
		return nil, true, fmt.Errorf("the cluster has no released PersistentVolume %s with the reclaim policy Retain whose disk no claim has", volume)
	}
	return claims, true, nil
}

func (r *resolver) volumeWarnings() []string {
	warnings := []string{elsewhereWarning}
	if r.volumes == nil || len(r.volumes.Claims)+len(r.volumes.Released) == 0 {
		warnings = append(warnings, "the input has no PersistentVolumeClaim with a volume")
	}
	if r.volumes != nil {
		if slices.ContainsFunc(slices.Concat(r.volumes.Claims, r.volumes.Released), func(c kube.Claim) bool { return len(c.Copies) > 0 }) {
			warnings = append(warnings, storageWarning)
		}
		warnings = append(warnings, r.volumes.Warnings...)
	}
	return warnings
}

// What the steps to a loss are about. The key of such a step has the place of the object, and its name if the grant has one.
const (
	theClaims       = "claims"
	theForgedClaims = "claims with another owner"
	theNamespaces   = "namespaces"
	theSets         = "StatefulSets"
	theReplicas     = "replicas"
	theVolumes      = "volumes"
	thePods         = "new pods"
	theCommands     = "commands"       // in a container that writes to the claim
	theContainers   = "new containers" // in a pod that can write to the claim
	theSnapshots    = "snapshots"
	theContents     = "snapshot contents"
	theContentRules = "changes of snapshot contents"
	theTypes        = "types"
	theNodes        = "nodes"
	theNodesMaybe   = "nodes, maybe"
)

// What the steps against a Velero backup are about, see velero.go. Each is in the namespace of Velero.
const (
	theRequests     = "requests to delete a backup"
	thePasswords    = "the password of the copies"
	theNamedPods    = "pods, by their names"
	theOrders       = "new Backups and Restores"
	theRecords      = "records of what a backup has"
	theDeletions    = "ConfigMaps"
	theStores       = "Secrets"
	theNamedStores  = "Secrets, by a name"
	theLocations    = "locations"
	theNewLocations = "new locations"
)

func dataKey(what, scope, name string) string { return "data: " + what + " " + scope + "/" + name }

// dataKeys are the keys of the steps to an object with that name.
func dataKeys(what, namespace, name string) []string {
	if namespace == clusterScope {
		return []string{dataKey(what, clusterScope, ""), dataKey(what, clusterScope, name)}
	}
	return append(dataKeys(what, clusterScope, name), dataKey(what, namespace, ""), dataKey(what, namespace, name))
}

const snapshotGroup = "snapshot.storage.k8s.io"

var (
	changeVerbs = []string{"patch", "update"}

	claimProbes = []probe{{resource: "persistentvolumeclaims", verbs: deleteVerbs}}
	// The garbage collector deletes an object whose owner is gone, and whoever can change an object can name an owner that does
	// not exist. So a claim also goes when it is changed, when its owner is deleted, and when that one is changed.
	// A status takes all of the metadata of a claim, and so its owner references.
	claimEdits      = []probe{{resource: "persistentvolumeclaims", verbs: changeVerbs}, {resource: "persistentvolumeclaims/status", verbs: changeVerbs}}
	forgedNote      = "the claim can be given an owner that does not exist, and the garbage collector then deletes it"
	ownerNote       = "the garbage collector deletes the claims that this object owns"
	changedNote     = "the owner of the claim can be given an owner that does not exist, and the garbage collector then deletes both"
	namespaceProbes = []probe{{resource: "namespaces", verbs: []string{"delete"}}} // a RoleBinding grants it for the namespace of the binding
	// The controllers do the rest once the policy says Delete and the volume, or the snapshot, is no longer in use.
	volumeProbes = []probe{{resource: "persistentvolumes", verbs: changeVerbs, clusterScoped: true}}

	// A new object can name the disk, or the stored snapshot, of another one. Once it is released or deleted, that goes too.
	volumeMaker  = probe{resource: "persistentvolumes", verbs: createVerb, clusterScoped: true}
	contentMaker = probe{group: snapshotGroup, resource: "volumesnapshotcontents", verbs: createVerb, clusterScoped: true}

	setNote      = "its StatefulSet deletes its claims"
	releasedNote = "its claim is gone, and only the reclaim policy Retain keeps its disk"
	setProbes    = []probe{{group: "apps", resource: "statefulsets", verbs: deleteVerbs}}
	scaleProbes  = []probe{{group: "apps", resource: "statefulsets/scale", verbs: changeVerbs}}
	typeProbes   = []probe{{group: "apiextensions.k8s.io", resource: "customresourcedefinitions", verbs: deleteVerbs, clusterScoped: true}}
	snapProbes   = []probe{{group: snapshotGroup, resource: "volumesnapshots", verbs: deleteVerbs}}
	contentDrops = []probe{{group: snapshotGroup, resource: "volumesnapshotcontents", verbs: deleteVerbs, clusterScoped: true}}
	contentEdits = []probe{{group: snapshotGroup, resource: "volumesnapshotcontents", verbs: changeVerbs, clusterScoped: true}}

	// Unlike podImageProbes also for a pod with a name: another image gets at the volumes of just that one.
	commandProbes = append([]probe{{resource: "pods", verbs: changeVerbs}}, podCommandProbes...)
)

// addDataSteps adds what grants can do to volumes and snapshots. certain and others are the steps that lead over a node.
func (r *resolver) addDataSteps(grants []grant, uses *claimUses, certain, others []step, addStep func(proto step, keys ...string)) {
	add := func(kind, what, note string, probes []probe) {
		hits := scan(grants, probes)
		for i := range hits {
			g := &grants[hits[i].grant]
			var keys []string
			for _, name := range namesOf(g, &hits[i]) {
				if what == theNamespaces && g.scope() != clusterScope {
					if name == "" || name == g.scope() {
						keys = append(keys, dataKey(what, clusterScope, g.scope()))
					}
					continue
				}
				keys = append(keys, dataKey(what, g.scope(), name))
			}
			if len(keys) > 0 {
				addStep(step{kind: kind, hit: hits[i], note: note}, keys...)
			}
		}
	}
	add(deleteVolumeStep, theClaims, "", claimProbes)
	add(deleteVolumeStep, theNamespaces, "", namespaceProbes)
	add(deleteVolumeStep, theSets, setNote, setProbes)
	add(deleteVolumeStep, theReplicas, setNote, scaleProbes)
	add(changeVolumeStep, theVolumes, "", volumeProbes)
	add(deleteVolumeStep, theSnapshots, "", snapProbes)
	add(deleteVolumeStep, theContents, "", contentDrops)
	add(changeVolumeStep, theContentRules, "", contentEdits)
	add(deleteVolumeStep, theTypes, "", typeProbes)
	add(deleteVolumeStep, theForgedClaims, forgedNote, claimEdits)
	for i := range uses.owners {
		o := &uses.owners[i]
		add(deleteVolumeStep, theOwners(o), ownerNote, []probe{{group: o.Group, resource: o.Resource, verbs: deleteVerbs, clusterScoped: o.IsClusterScoped}})
		changes := []probe{{group: o.Group, resource: o.Resource, verbs: changeVerbs, clusterScoped: o.IsClusterScoped}}
		if !o.IsCustom && o.Resource != "pods" {
			// The status of a built-in kind takes owner references as well. That of a custom kind and of a pod keeps them.
			// ponytail: a few more built-in kinds keep them, none of which owns claims; a list of them, if one ever does
			changes = append(changes, probe{group: o.Group, resource: o.Resource + "/status", verbs: changeVerbs, clusterScoped: o.IsClusterScoped})
		}
		add(deleteVolumeStep, theOwners(o), changedNote, changes)
	}

	for what, maker := range map[string]probe{theVolumes: volumeMaker, theContentRules: contentMaker} {
		hits := append(scan(grants, []probe{maker}), applyHits(grants, maker)...)
		for i := range hits { // for every object, whatever the name of the new one
			addStep(step{kind: changeVolumeStep, hit: hits[i]}, dataKey(what, clusterScope, ""))
		}
	}

	runs := runPodHits(grants)
	for i := range runs { // a pod can mount every claim of its namespace, whatever the name of the object that makes it
		addStep(step{kind: mountVolumeStep, hit: runs[i]}, dataKey(thePods, grants[runs[i].grant].scope(), ""))
	}
	for what, probes := range map[string][]probe{theCommands: commandProbes, theContainers: servedInjectionProbes} {
		hits := scan(grants, probes)
		for i := range hits {
			g := &grants[hits[i].grant]
			keys := []string{dataKey(what, g.scope(), "")}
			if len(g.rule.ResourceNames) > 0 {
				keys = uses.podKeys(what, g.scope(), g.rule.ResourceNames)
			}
			if len(keys) > 0 {
				addStep(step{kind: execStep, hit: hits[i]}, keys...)
			}
		}
	}
	addVeleroSteps(grants, addStep)
	for what, steps := range map[string][]step{theNodes: certain, theNodesMaybe: others} {
		for i := range steps {
			e := steps[i]
			e.grant = grants[e.hit.grant] // the note is about its namespace
			e.note = strings.ReplaceAll(r.nodeNote(&e), sameNode, sameNodeAsVolume)
			addStep(e, dataKey(what, clusterScope, ""))
		}
	}
}

const sameNodeAsVolume = "if a pod that mounts it is on the same node"

// namesOf returns the names that a grant is limited to, or "" for every object. A name "" in the grant stands for the
// requests without a name, of which only deletecollection matters here.
func namesOf(g *grant, h *hit) []string {
	if len(g.rule.ResourceNames) == 0 {
		return []string{""}
	}
	isForAll := slices.Contains(h.verbs, "deletecollection") || slices.Contains(h.verbs, "*")
	return slices.DeleteFunc(slices.Clone(g.rule.ResourceNames), func(name string) bool { return name == "" && !isForAll })
}

// claimUse is that the pods of a running workload use a claim.
type claimUse struct {
	workload *kube.Workload
	mount    kube.Mount
	pod      string // the only one, as a name in podKeys, or "" for all of them
}

// claimUses finds what uses a claim, and what of that a pod can belong to by its name.
type claimUses struct {
	of      map[[2]string][]claimUse // by the namespace and the name of the claim
	users   map[string]bool          // as podKeys names them
	claims  map[[2]string]*kube.Claim
	running []*kube.Workload
	named   map[string][]*kube.Workload // those of all namespaces, by ownerName
	owners  []kube.Owner                // one of each resource that owns a claim, without a name
}

// theOwners is what a step is about that deletes the objects of the resource of o, or that changes them.
func theOwners(o *kube.Owner) string { return "owners: " + o.Resource + "." + o.Group }

func (r *resolver) claimUses() *claimUses {
	u := &claimUses{of: map[[2]string][]claimUse{}, users: map[string]bool{}, claims: map[[2]string]*kube.Claim{}, named: map[string][]*kube.Workload{}}
	sets := map[kube.ObjectRef][]*kube.Workload{}
	add := func(w *kube.Workload, claim, pod string) {
		mount, ok := w.MountOf(claim)
		if !ok {
			return
		}
		use := claimUse{workload: w, mount: mount}
		name := ownerName(w.Ref.Kind, w.Ref.Name)
		if pod != "" {
			name = podName(pod)
			use.pod = name
		}
		u.users[name] = true
		key := [2]string{w.Ref.Namespace, claim}
		u.of[key] = append(u.of[key], use)
	}
	for _, s := range r.byScope[clusterScope] {
		for _, w := range r.running[s] {
			u.running = append(u.running, w)
			name := ownerName(w.Ref.Kind, w.Ref.Name)
			u.named[name] = append(u.named[name], w)
			for claim := range w.Claims {
				add(w, claim, w.PodOf(claim))
			}
			if len(w.ClaimTemplates) > 0 {
				sets[w.Ref] = append(sets[w.Ref], w)
			}
		}
	}
	if r.volumes == nil {
		return u
	}
	for _, claims := range [][]kube.Claim{r.volumes.Claims, r.volumes.Others} {
		for i := range claims {
			u.claims[[2]string{claims[i].Namespace, claims[i].Name}] = &claims[i]
			for _, o := range claims[i].Owners {
				if o.Name = ""; !slices.Contains(u.owners, o) {
					u.owners = append(u.owners, o)
				}
			}
		}
	}
	if len(sets) == 0 {
		return u
	}
	for _, c := range u.claims {
		cut := strings.LastIndex(c.Name, "-")
		if cut < 0 || len(c.Name) > kube.MaxNameLength {
			continue
		}
		// "<template>-<StatefulSet>-<number>", and both names can have a "-" of their own
		for at := range cut {
			if c.Name[at] != '-' {
				continue
			}
			for _, w := range sets[kube.ObjectRef{Kind: "StatefulSet", Namespace: c.Namespace, Name: c.Name[at+1 : cut]}] {
				if _, isKnown := w.Claims[c.Name]; !isKnown {
					add(w, c.Name, w.PodOf(c.Name))
				}
			}
		}
	}
	return u
}

func ownerName(kind, name string) string { return kind + "/" + name }
func podName(name string) string         { return "the pod " + name }

// withPods returns the running workloads that a pod with one of these names can belong to, in any namespace.
func (u *claimUses) withPods(names []string) []*kube.Workload {
	var out []*kube.Workload
	isKnown := map[string]bool{}
	for _, name := range names {
		for _, owner := range ownersOf(name) {
			if !isKnown[owner] {
				isKnown[owner] = true
				out = append(out, u.named[owner]...)
			}
		}
	}
	return out
}

// podKeys returns the keys of what the pods with these names belong to, as far as that uses a claim.
func (u *claimUses) podKeys(what, scope string, names []string) []string {
	var keys []string
	for _, name := range names {
		for _, user := range append(ownersOf(name), podName(name)) {
			if u.users[user] {
				keys = append(keys, dataKey(what, scope, user))
			}
		}
	}
	return keys
}

// ownersOf returns the workloads that a pod with that name can belong to, as podIndex.ownerOf has it.
func ownersOf(name string) []string {
	var owners []string
	for _, kinds := range ownersByParts {
		for _, kind := range kinds {
			owners = append(owners, ownerName(kind, name))
		}
		cut := strings.LastIndex(name, "-")
		if cut < 0 {
			break
		}
		name = name[:cut]
	}
	return owners
}

// loss is what the ways to a goal need to know if that is the loss of a claim.
type loss struct {
	claim   *kube.Claim
	claims  []*kube.Claim // with the others on the same disk
	uses    []claimUse    // whoever is root on the node of one of these pods gets at the data
	backups []backupWays
}

// backupWays are the ways to destroy a snapshot or a copy in a Velero backup.
type backupWays struct {
	name   string // "the snapshot shop/nightly"
	ways   *ways
	isCopy bool
	// Velero deletes nothing in a location that is read-only. Then it takes a way to each of these two instead.
	unlock, request *ways
}

// lossWays returns the ways to the loss of claims. Many of them have the same ones, so each is looked for only once.
type lossWays struct {
	g     *reach
	uses  *claimUses
	found map[string]*ways // by keys
}

func (l *lossWays) search(keys []string) *ways {
	isKnownKey := map[string]bool{}
	keys = slices.DeleteFunc(keys, func(key string) bool { // the order stays: it decides between ways of the same length
		isDropped := isKnownKey[key] || len(l.g.into[key]) == 0
		isKnownKey[key] = true
		return isDropped
	})
	id := strings.Join(keys, "\x00")
	w, known := l.found[id]
	if !known {
		w = l.g.backwardsFrom(keys, nil)
		l.found[id] = w
	}
	return w
}

func (l *lossWays) to(c *kube.Claim) *ways {
	out := &loss{claim: c, claims: []*kube.Claim{c}}
	for _, other := range c.SameDisk {
		if o := l.uses.claims[other]; o != nil {
			out.claims = append(out.claims, o)
		}
	}
	var keys []string
	for _, claim := range out.claims {
		if isLeft(claim) { // nobody can bind or mount it without changing the volume first
			continue
		}
		uses := l.uses.of[[2]string{claim.Namespace, claim.Name}]
		out.uses = append(out.uses, uses...)
		keys = append(keys, claimKeys(claim, uses)...)
	}
	keys = append(keys, dataKeys(theVolumes, clusterScope, "")...)
	for _, volume := range c.Volumes {
		keys = append(keys, dataKeys(theVolumes, clusterScope, volume)...)
	}
	keys = append(keys, GoalClusterAdmin, controlOf(clusterScope))
	if len(out.uses) > 0 {
		keys = append(keys, dataKey(theNodes, clusterScope, ""), dataKey(theNodesMaybe, clusterScope, ""))
	}
	for i := range c.Backups {
		b := &c.Backups[i]
		out.backups = append(out.backups, backupWays{name: "the snapshot " + b.Namespace + "/" + b.Name, ways: l.search(backupKeys(b))})
	}
	for i := range c.Copies {
		out.backups = append(out.backups, l.toCopy(&c.Copies[i]))
	}
	found := *l.search(keys)
	found.loss = out
	return &found
}

// claimKeys returns the keys of the steps that destroy the data through this claim.
func claimKeys(c *kube.Claim, uses []claimUse) []string {
	var keys []string
	if c.Reclaim != "Retain" {
		keys = append(dataKeys(theClaims, c.Namespace, c.Name), dataKeys(theNamespaces, clusterScope, c.Namespace)...)
		for i := range uses {
			set := uses[i].workload
			if !set.IsOwnerOf(c.Name) {
				continue
			}
			if set.DeletesClaims {
				keys = append(keys, dataKeys(theSets, c.Namespace, set.Ref.Name)...)
			}
			if set.DeletesClaimsWhenScaled {
				keys = append(keys, dataKeys(theReplicas, c.Namespace, set.Ref.Name)...)
			}
		}
		keys = append(keys, dataKeys(theForgedClaims, c.Namespace, c.Name)...)
		for i := range c.Owners { // a grant for an owner without a namespace is for all namespaces, which these keys have too
			o := &c.Owners[i]
			keys = append(keys, dataKeys(theOwners(o), c.Namespace, o.Name)...)
			if o.IsCustom {
				keys = append(keys, dataKeys(theTypes, clusterScope, o.Resource+"."+o.Group)...)
			}
		}
	}
	keys = append(keys, dataKeys(thePods, c.Namespace, "")...)
	for i := range uses {
		use := &uses[i]
		name := cmp.Or(use.pod, ownerName(use.workload.Ref.Kind, use.workload.Ref.Name))
		if use.mount.IsWritten {
			keys = append(keys, dataKeys(theCommands, c.Namespace, name)...)
		}
		if !use.mount.IsReadOnly {
			keys = append(keys, dataKeys(theContainers, c.Namespace, name)...)
		}
	}
	return append(keys, controlOf(c.Namespace))
}

// backupKeys returns the keys of the steps that destroy a snapshot. One that is kept is lost only to those who can change
// that. To change the content of the others counts, although it may take more than that.
func backupKeys(b *kube.Backup) []string {
	keys := append(dataKeys(theContentRules, clusterScope, b.Content), GoalClusterAdmin)
	if !b.IsKept {
		keys = append(keys, dataKeys(theSnapshots, b.Namespace, b.Name)...)
		keys = append(keys, dataKeys(theNamespaces, clusterScope, b.Namespace)...)
		keys = append(keys, dataKeys(theTypes, clusterScope, "volumesnapshots."+snapshotGroup)...)
		if b.GoesWithContent {
			keys = append(keys, dataKeys(theContents, clusterScope, b.Content)...)
			keys = append(keys, dataKeys(theTypes, clusterScope, "volumesnapshotcontents."+snapshotGroup)...)
		}
		keys = append(keys, controlOf(b.Namespace), controlOf(clusterScope))
	}
	for i := range b.Aliases {
		keys = append(keys, backupKeys(&b.Aliases[i])...)
	}
	return keys
}

// isOnNode reports whether whoever is root on a node reaches the goal from there, without another identity.
func (l *loss) isOnNode() bool { return l != nil && len(l.uses) > 0 }

// destroysBackups reports whether s can destroy every snapshot and every Velero backup that would bring the claim back.
func (r *resolver) destroysBackups(l *loss, s Subject) bool {
	return l == nil || !slices.ContainsFunc(l.backups, func(b backupWays) bool { return r.endOf(&b, s) == "" })
}

// endOf says how s destroys a backup, or "" if it cannot.
func (r *resolver) endOf(b *backupWays, s Subject) string {
	text := func(w *ways) string {
		way := r.follow(w, s, "")
		if len(way) == 0 {
			return ""
		}
		last := &way[len(way)-1]
		end := last.Evidence.Summary
		if len(way) > 1 {
			end = fmt.Sprintf("in %d steps, as %s: %s", len(way), way[len(way)-2].To, end)
		}
		if note := copyNote(last); b.isCopy && note != "" {
			end += " (" + note + ")"
		}
		return end
	}
	if end := text(b.ways); end != "" || b.unlock == nil {
		return end
	}
	unlock, request := text(b.unlock), text(b.request)
	if unlock == "" || request == "" {
		return ""
	}
	return unlock + ", and then " + request
}

// explainLoss completes the last step of a way of s to the loss of a claim.
func (r *resolver) explainLoss(l *loss, s Subject, steps []PathStep) []PathStep {
	if l == nil || len(steps) == 0 {
		return steps
	}
	last := &steps[len(steps)-1]
	switch {
	case last.Kind == deleteVolumeStep && l.claim.Reclaim == "":
		last.Note = joinNotes(last.Note, "if the volume goes with the claim: its reclaim policy is not known")
	case last.Kind == changeVolumeStep && isLeft(l.claim):
		last.Note = joinNotes(last.Note, releasedNote)
	case last.Kind == execStep && last.Note == "":
		last.Note = l.entry(last.Evidence.ResourceNames).Ref.String() + " mounts it"
	}
	if len(l.claims) > 1 {
		note := "on the same disk as " + l.claims[1].Namespace + "/" + l.claims[1].Name
		if more := len(l.claims) - 2; more > 0 {
			note += fmt.Sprintf(" and %d more", more)
		}
		last.Note = joinNotes(last.Note, note)
	}
	const named = 3 // a backup each night is thirty of them
	for i := range l.backups {
		if i == named {
			last.Note = joinNotes(last.Note, fmt.Sprintf("and %d more backups in the same way or another", len(l.backups)-named))
			break
		}
		last.Note = joinNotes(last.Note, fmt.Sprintf("it can destroy %s too: %s", l.backups[i].name, r.endOf(&l.backups[i], s)))
	}
	return steps
}

// entry returns the workload through whose pods somebody gets at the claim: one that writes to it if there is one.
func (l *loss) entry(podNames []string) *kube.Workload {
	var owners []string
	for _, name := range podNames {
		owners = append(append(owners, ownersOf(name)...), podName(name))
	}
	fits := func(use *claimUse) bool {
		return len(podNames) == 0 || slices.Contains(owners, cmp.Or(use.pod, ownerName(use.workload.Ref.Kind, use.workload.Ref.Name)))
	}
	best := l.uses[0].workload
	for i := range l.uses {
		if use := &l.uses[i]; !use.mount.IsReadOnly && fits(use) {
			if best = use.workload; use.mount.IsWritten {
				break
			}
		}
	}
	return best
}

// writer returns the step of a pod that writes to the claim itself, or nil. No permission is behind it, just its manifest.
func (r *resolver) writer(l *loss, pod *kube.Workload) []PathStep {
	if l == nil {
		return nil
	}
	if !slices.ContainsFunc(l.claims, func(c *kube.Claim) bool {
		mount, _ := pod.MountOf(c.Name)
		return (mount.IsWritten || mount.IsWrittenByInit) && pod.Ref.Namespace == c.Namespace
	}) {
		return nil
	}
	return []PathStep{{
		Kind: mountVolumeStep, To: claimGoal(l.claim),
		Evidence: Evidence{Summary: pod.Ref.String() + " mounts it and can write to it", Workload: &pod.Ref, Source: r.source(pod.Ref)},
	}}
}
