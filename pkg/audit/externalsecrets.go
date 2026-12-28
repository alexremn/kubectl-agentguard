package audit

import (
	"slices"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// A store of External Secrets names a server and how to log in to it. For a Vault server that can be the token of External Secrets
// itself, which it sends when it checks the store, whoever wrote that. A generator for Vault does the same when something uses it.

const (
	storeStep      = "secret-store"
	storeGroup     = "external-secrets.io"
	generatorGroup = "generators.external-secrets.io"
)

const (
	generatorUse = "if an ExternalSecret or a PushSecret uses it"
	uncheckedUse = "if a PushSecret uses it, or an ExternalSecret with --enable-flood-gate=false"
)

// storeType is a type whose objects do so.
type storeType struct {
	group, resource, kind string
	isCluster             bool
}

var (
	secretStores        = storeType{storeGroup, "secretstores", "SecretStore", false}
	clusterSecretStores = storeType{storeGroup, "clustersecretstores", "ClusterSecretStore", true}

	// The search takes the first of several steps, so those that always work come first.
	storeTypes = []storeType{
		clusterSecretStores,
		secretStores,
		{generatorGroup, "vaultdynamicsecrets", "VaultDynamicSecret", false},
		{generatorGroup, "clustergenerators", "ClusterGenerator", true},
	}
)

// made returns the hits in grants for a new object of the type.
func (t *storeType) made(grants []grant) []hit {
	return t.valid(grants, makeHits(grants, probe{group: t.group, resource: t.resource, verbs: createVerb, clusterScoped: t.isCluster}))
}

// changed returns those for a change of one that is there.
func (t *storeType) changed(grants []grant) []hit {
	return t.valid(grants, scan(grants, []probe{{group: t.group, resource: t.resource, verbs: changeVerbs, clusterScoped: t.isCluster}}))
}

// valid leaves out a Role for a type without a namespace: it gives nothing.
func (t *storeType) valid(grants []grant, hits []hit) []hit {
	return slices.DeleteFunc(hits, func(h hit) bool { return t.isCluster && grants[h.grant].scope() != clusterScope })
}

// externalSecrets is a controller that runs, with its ServiceAccount.
type externalSecrets struct {
	kube.ExternalSecrets
	account Subject

	// The token that a store gets is for the API server, and AWS takes another one. So with an IAM role the step only acts as the
	// account, and the role follows if that may make itself a token or start a pod.
	// ponytail: then its own impersonation is not followed either. That needs a third kind of place in the search.
	hasIAMRole bool
}

func (r *resolver) externalSecrets() []externalSecrets {
	var found []externalSecrets
	for _, s := range r.byScope[clusterScope] {
		first, hasIAMRole := len(found), len(r.admin[s])+len(r.access.podRoles[s]) > 0
		for _, w := range r.running[s] {
			for _, settings := range w.ExternalSecrets {
				if c := (externalSecrets{settings, s, hasIAMRole}); !slices.Contains(found[first:], c) {
					found = append(found, c)
				}
			}
		}
		// The search takes the first of several steps, so a controller that checks the stores comes first.
		slices.SortStableFunc(found[first:], func(a, b externalSecrets) int {
			switch {
			case a.SkipsStoreChecks == b.SkipsStoreChecks:
				return 0
			case b.SkipsStoreChecks:
				return -1
			}
			return 1
		})
	}
	return found
}

// takes reports whether the controller takes objects of the type that somebody writes in scope.
func (c *externalSecrets) takes(t *storeType, scope string) bool {
	if t.isCluster {
		return *t != clusterSecretStores || !c.IgnoresClusterStores
	}
	return c.Namespace == "" || scope == clusterScope || scope == c.Namespace
}

func (c *externalSecrets) note(t *storeType) string {
	note := "External Secrets logs in to the server that a " + t.kind + " names, with the token of its own ServiceAccount if that says so"
	switch {
	case t.group == generatorGroup:
		return joinNotes(note, generatorUse)
	case *t == secretStores && c.SkipsStoreChecks:
		return joinNotes(note, uncheckedUse)
	}
	return note
}

// addStoreSteps adds where grants lead through a store or a generator: to the ServiceAccount of External Secrets. It returns the
// types of the objects that they can write where no known controller takes them.
func addStoreSteps(controllers []externalSecrets, grants []grant, addStep func(proto step, keys ...string)) (unknown []string) {
	isReached := map[Subject]bool{} // the search takes the first of several steps to an account, so the others are not made
	for _, isChange := range []bool{false, true} {
		for i := range storeTypes {
			t := &storeTypes[i]
			hits, change := t.made(grants), ""
			if isChange {
				hits, change = t.changed(grants), changeNote
			}
			for j := range hits {
				h := &hits[j]
				g, isTaken := &grants[h.grant], false
				for k := range controllers {
					c := &controllers[k]
					if !c.takes(t, g.scope()) {
						continue
					}
					isTaken = true
					if isReached[c.account] {
						continue
					}
					isReached[c.account] = true
					keys := []string{throughStore(c.account)}
					if c.account.Name == defaultAccount {
						keys = append(keys, anyDefaultThroughStore)
					}
					addStep(step{kind: storeStep, hit: *h, actsOnly: c.hasIAMRole, note: joinNotes(c.note(t), change)}, keys...)
				}
				isMeant := slices.Contains(h.resources, t.resource) || slices.Contains(h.apiGroups, t.group)
				if !isTaken && isMeant && g.via == "" && !slices.Contains(unknown, t.kind+"s") { // a group has its own warning
					unknown = append(unknown, t.kind+"s")
				}
			}
		}
	}
	return unknown
}
