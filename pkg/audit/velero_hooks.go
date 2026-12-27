package audit

import (
	"fmt"
	"maps"
	"slices"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// The hooks of a Backup are commands that Velero runs in running pods, also in its own, and a Restore starts pods with the
// containers that it names. Velero does both with its own permissions, whoever wrote the Backup or the Restore.

const veleroHookStep = "velero-hook"

const (
	backupHookNote   = "Velero runs the commands that a Backup names, with its own permissions"
	scheduleHookNote = "a Schedule makes Backups, and Velero runs the commands that they name, with its own permissions"
	restoreHookNote  = "Velero starts the pods of a Restore with the containers that it names, with its own permissions"
	changeNote       = "if there is one to change"
	againNote        = "if one that is there runs again when it is changed to be new"
	limitedNote      = "Velero may not do so in its own namespace, so only its steps into pods follow from this"
)

var hookExecProbes = []probe{{resource: "pods/exec", verbs: createVerb}}

// hookReach says where Velero may do what a hook or a Restore asks for.
type hookReach int

const (
	nowhere      hookReach = iota
	onlyInOthers           // in some namespaces, and its own is not one of them
	inItsOwn               // then a command or a new pod there can use the ServiceAccount of Velero
)

// veleroServer is a ServiceAccount that a running Velero server has.
type veleroServer struct {
	account           Subject
	commands, newPods hookReach
}

func (v *veleroServer) reach(isRestore bool) hookReach {
	if isRestore {
		return v.newPods
	}
	return v.commands
}

func (r *resolver) veleroServers() []veleroServer {
	var servers []veleroServer
	for _, s := range r.byScope[clusterScope] {
		if !slices.ContainsFunc(r.running[s], func(w *kube.Workload) bool { return w.IsVelero }) {
			continue
		}
		grants := r.grants(s)
		servers = append(servers, veleroServer{
			account:  s,
			commands: reachOf(grants, scan(grants, hookExecProbes), s.Namespace),
			newPods:  reachOf(grants, runPodHits(grants), s.Namespace),
		})
	}
	return servers
}

// reachOf says where hits allow something, seen from the namespace of the account that has the grants.
func reachOf(grants []grant, hits []hit, namespace string) hookReach {
	reach := nowhere
	hits = append(hits, fullWildcards(grants)...) // scan leaves them out
	for i := range hits {
		reach = onlyInOthers
		if scope := grants[hits[i].grant].scope(); scope == clusterScope || scope == namespace {
			return inItsOwn
		}
	}
	return reach
}

// addHookSteps adds where grants lead through a Backup, a Schedule or a Restore. That is to the ServiceAccount of Velero, also
// if a hook gets only a part of its permissions: the note says so. It returns the scopes in which grants can write such an
// object and no server is known: Velero looks only at those in its own namespace.
func addHookSteps(servers []veleroServer, grants []grant, addStep func(proto step, keys ...string)) (unknown []string) {
	// The search takes the first of several steps. So those that get all that Velero may do come first, and of these the ones
	// that need no object to change.
	ways := []struct {
		hits      []hit
		note      string
		isRestore bool
	}{
		{makeHits(grants, backupMaker), backupHookNote, false},
		{makeHits(grants, scheduleMaker), scheduleHookNote, false},
		{makeHits(grants, restoreMaker), restoreHookNote, true},
		{scan(grants, scheduleEdits), joinNotes(scheduleHookNote, changeNote), false},
		{scan(grants, backupEdits), joinNotes(backupHookNote, againNote), false},
		{scan(grants, restoreEdits), joinNotes(restoreHookNote, againNote), true},
	}
	for _, reach := range []hookReach{inItsOwn, onlyInOthers} {
		for _, way := range ways {
			note := way.note
			if reach == onlyInOthers {
				note = joinNotes(note, limitedNote)
			}
			for i := range way.hits {
				h := &way.hits[i]
				scope := grants[h.grant].scope()
				for j := range servers {
					v := &servers[j]
					if (scope == clusterScope || scope == v.account.Namespace) && v.reach(way.isRestore) == reach {
						addStep(step{kind: veleroHookStep, hit: *h, note: note}, v.account.String())
					}
				}
			}
		}
	}
	for _, way := range ways {
		for i := range way.hits {
			h := &way.hits[i]
			scope := grants[h.grant].scope()
			isKnown := slices.ContainsFunc(servers, func(v veleroServer) bool { return scope == clusterScope || scope == v.account.Namespace })
			// A group has its own warning.
			if !isKnown && namesGroup(h, veleroGroup) && grants[h.grant].via == "" && !slices.Contains(unknown, scope) {
				unknown = append(unknown, scope)
			}
		}
	}
	return unknown
}

// makeHits are for making an object, also with server-side apply.
func makeHits(grants []grant, p probe) []hit {
	return append(scan(grants, []probe{p}), applyHits(grants, p)...)
}

// namesGroup reports whether the rule is about the API group or a type in it. Whoever may write everything is no sign that
// the cluster has it.
func namesGroup(h *hit, apiGroup string) bool {
	return slices.Contains(h.apiGroups, apiGroup) || slices.ContainsFunc(h.resources, func(name string) bool { return name != "*" })
}

func moreThanOne(n int) string {
	if n <= 0 {
		return ""
	}
	return fmt.Sprintf(" and %d more", n)
}

// unknownServerWarnings are for those who can write a Backup, a Schedule or a Restore where no server is known, by scope.
func unknownServerWarnings(writers map[string][]Subject) []string {
	warnings := make([]string, 0, len(writers))
	for _, scope := range slices.Sorted(maps.Keys(writers)) {
		who, where, there := writers[scope][0].String()+moreThanOne(len(writers[scope])-1), "namespace "+scope, " there"
		if scope == clusterScope {
			where, there = "every namespace", ""
		}
		warnings = append(warnings, fmt.Sprintf("%s can write Backups, Restores or Schedules of Velero in %s, but the input has no running Velero server%s: what their hooks reach is not known", who, where, there))
	}
	return warnings
}
