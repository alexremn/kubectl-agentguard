package audit

import (
	"slices"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// A copy of a volume in a Velero backup is lost to whoever can make Velero delete it, get at its storage, or write what the
// cluster says about it. Each of these was tried against Velero 1.19 with a location that is not read-only. Deleting the
// Backup alone destroys nothing: Velero reads it from the storage again.

const veleroGroup = "velero.io"

var (
	// Velero deletes the backup that such a request names, and one that has failed can be used again.
	requestMakers = []probe{{group: veleroGroup, resource: "deletebackuprequests", verbs: createVerb}}
	requestEdits  = []probe{{group: veleroGroup, resource: "deletebackuprequests", verbs: changeVerbs}}
	// The hooks of a Backup run commands in pods, also in that of Velero. A Backup has its status in the object, so whoever may
	// change one can set the day that Velero deletes it, or make one that the storage does not have new, which runs it again.
	backupProbes = []probe{{group: veleroGroup, resource: "backups", verbs: writeVerbs}}
	// A Restore puts pods where it says, and runs again when it is changed to be new. A Schedule makes Backups.
	restoreProbes  = []probe{{group: veleroGroup, resource: "restores", verbs: writeVerbs}}
	backupMaker    = probe{group: veleroGroup, resource: "backups", verbs: createVerb}
	backupEdits    = []probe{{group: veleroGroup, resource: "backups", verbs: changeVerbs}}
	restoreMaker   = probe{group: veleroGroup, resource: "restores", verbs: createVerb}
	restoreEdits   = []probe{{group: veleroGroup, resource: "restores", verbs: changeVerbs}}
	scheduleMaker  = probe{group: veleroGroup, resource: "schedules", verbs: createVerb}
	scheduleEdits  = []probe{{group: veleroGroup, resource: "schedules", verbs: changeVerbs}}
	scheduleProbes = []probe{{group: veleroGroup, resource: "schedules", verbs: writeVerbs}}
	// With another label, the copy belongs to another backup and goes with that one. A new one is no proof of a copy. A restore
	// takes the PodVolumeBackups from the cluster, so it leaves out a volume whose one is deleted.
	recordProbes = []probe{{group: veleroGroup, resource: "podvolumebackups", verbs: writeVerbs}, {group: veleroGroup, resource: "datauploads", verbs: writeVerbs}}
	recordDrops  = []probe{{group: veleroGroup, resource: "podvolumebackups", verbs: deleteVerbs}}
	// Velero deletes the copies that a ConfigMap with its labels names when it deletes a backup of its data mover.
	deletionProbes = []probe{{resource: "configmaps", verbs: writeVerbs}}
	locationEdits  = []probe{{group: veleroGroup, resource: "backupstoragelocations", verbs: changeVerbs}}
	locationMaker  = probe{group: veleroGroup, resource: "backupstoragelocations", verbs: createVerb}
	// The answer to a patch is the Secret, also if the patch changes nothing.
	someSecretRead = []probe{{resource: "secrets", verbs: []string{"get", "list", "watch", "patch"}}}
	passwordEdits  = []probe{{resource: "secrets", verbs: []string{"patch", "update", "delete", "deletecollection"}}}
)

// The Secret of this name has the password that Velero encrypts the copies with.
const veleroRepoKey = "velero-repo-credentials"

const (
	requestNote  = "Velero deletes the backup that a DeleteBackupRequest names"
	oldNote      = "if a DeleteBackupRequest is there to change"
	backupNote   = "Velero runs the commands that a new Backup names, also in its own pod, and unless the location is read-only it deletes a Backup that says it has expired"
	orderNote    = "Velero runs the commands and pods that a Restore names, and a Schedule makes Backups with commands"
	passwordNote = "without the password in it the copies cannot be read, unless it is the one that Velero starts with or somebody has it"
	podNote      = "if a pod of Velero has that name: it has the credentials for its storage"
	recordNote   = "it can change what says which volumes a backup has"
	deletionNote = "a ConfigMap can name it for Velero to delete, with the next backup of the data mover that goes"
	storageNote  = "the credentials for the storage of Velero"
	unlockNote   = "the location is read-only until then"
)

// addVeleroSteps adds what grants can do to the backups of a Velero in the namespace of the grant.
func addVeleroSteps(grants []grant, addStep func(proto step, keys ...string)) {
	// Whatever the name in the grant: a new object can have any name, and which of the old ones matter is not known.
	add := func(kind, what, note string, hits []hit) {
		for i := range hits {
			addStep(step{kind: kind, hit: hits[i], note: note}, dataKey(what, grants[hits[i].grant].scope(), ""))
		}
	}
	add(deleteVolumeStep, theRequests, requestNote, scan(grants, requestMakers))
	add(deleteVolumeStep, theRequests, oldNote, scan(grants, requestEdits)) // also what server-side apply needs to make one
	add(changeVolumeStep, theOrders, backupNote, scan(grants, backupProbes))
	add(changeVolumeStep, theOrders, orderNote, scan(grants, slices.Concat(restoreProbes, scheduleProbes)))
	add(changeVolumeStep, theRecords, recordNote, scan(grants, slices.Concat(recordProbes, recordDrops)))
	add(deleteVolumeStep, theDeletions, deletionNote, scan(grants, deletionProbes))
	// A pod of Velero mounts no claim, so a grant for pods by their names is not among the steps into the pods that have one.
	byTheirNames := slices.DeleteFunc(scan(grants, slices.Concat(commandProbes, servedInjectionProbes)), func(h hit) bool { return len(grants[h.grant].rule.ResourceNames) == 0 })
	add(execStep, theNamedPods, podNote, byTheirNames)
	// Also by server-side apply, under a name of its own.
	add(changeVolumeStep, theNewLocations, unlockNote, append(scan(grants, []probe{locationMaker}), applyHits(grants, locationMaker)...))

	byName := func(kind, what, note string, probes []probe) {
		hits := scan(grants, probes)
		for i := range hits {
			g := &grants[hits[i].grant]
			for _, name := range g.rule.ResourceNames {
				addStep(step{kind: kind, hit: hits[i], note: note}, dataKey(what, g.scope(), name))
			}
			if len(g.rule.ResourceNames) == 0 {
				addStep(step{kind: kind, hit: hits[i], note: note}, dataKey(what, g.scope(), ""))
			} else if what == theStores {
				addStep(step{kind: kind, hit: hits[i], note: note}, dataKey(theNamedStores, g.scope(), ""))
			}
		}
	}
	byName(changeVolumeStep, thePasswords, "the Secret "+veleroRepoKey+": "+passwordNote, passwordEdits)
	byName(changeVolumeStep, theLocations, unlockNote, locationEdits)
	byName("read-secrets", theStores, storageNote, someSecretRead)
}

// copyNote says what the last step against a Velero backup has to do with it, if the step does not say so itself.
func copyNote(last *PathStep) string {
	const canMount = "a pod in the namespace of Velero can mount the Secret for its storage"
	switch {
	case last.Kind == workflowStep:
		return joinNotes(canMount, last.Note)
	case last.Kind == issuerStep:
		return joinNotes(storageNote, last.Note)
	case last.Note != "":
		return last.Note
	case last.Kind == deleteVolumeStep && slices.Contains(last.Evidence.APIGroups, "apiextensions.k8s.io"):
		return "the PodVolumeBackups go with their type, and a restore leaves out a volume without one"
	case last.Kind == deleteVolumeStep: // of the namespace: the other steps of this kind have a note
		return "the Secret " + veleroRepoKey + " goes with the namespace: " + passwordNote
	case last.Kind == mountVolumeStep:
		return canMount
	case last.Kind == execStep:
		return "a pod of Velero has the credentials for its storage"
	default:
		return ""
	}
}

// toCopy returns the ways to destroy a copy in a Velero backup.
func (l *lossWays) toCopy(c *kube.Copy) backupWays {
	name := "the Velero backup " + c.Namespace + "/" + c.Name
	if c.Taken != "" {
		name += " of " + c.Taken
	}
	in := func(what, name string) []string { return dataKeys(what, c.Namespace, name) }

	// Its pods have the Secret for the storage, unless they get to it without one, such as with an IAM role.
	secrets, isKnown := slices.Clone(c.Secrets), false
	for _, w := range l.uses.running {
		if w.Ref.Namespace == c.Namespace {
			secrets, isKnown = append(secrets, w.SecretNames...), true
		}
	}
	direct := in(theStores, "")
	for _, secret := range secrets {
		direct = append(direct, in(theStores, secret)...)
	}
	if !isKnown { // then any Secret there can be the one
		direct = append(direct, in(theNamedStores, "")...)
	}
	direct = slices.Concat(direct, in(theOrders, ""), in(theRecords, ""), in(thePasswords, veleroRepoKey), in(thePods, ""), in(theCommands, ""), in(theContainers, ""),
		in(theNamedPods, ""), dataKeys(theNamespaces, clusterScope, c.Namespace),
		dataKeys(theTypes, clusterScope, "podvolumebackups."+veleroGroup), []string{controlOf(c.Namespace), controlOf(clusterScope), GoalClusterAdmin})
	request := slices.Concat(in(theRequests, ""), in(theDeletions, ""))
	if !c.IsReadOnly {
		return backupWays{name: name, isCopy: true, ways: l.search(slices.Concat(request, direct))}
	}
	unlock := slices.Concat(in(theLocations, c.Location), in(theNewLocations, ""))
	return backupWays{name: name, isCopy: true, ways: l.search(direct), unlock: l.search(unlock), request: l.search(request)}
}
