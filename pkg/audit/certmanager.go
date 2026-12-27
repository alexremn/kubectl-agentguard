package audit

import (
	"cmp"
	"slices"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// An Issuer of cert-manager names a server and a Secret of its namespace, or a ServiceAccount there, and cert-manager sends the
// Secret or a token to the server. It takes them with its own permissions, whoever wrote the Issuer. For a ClusterIssuer they are in one
// namespace that cert-manager is set to.

const (
	issuerStep       = "cert-issuer"
	certManagerGroup = "cert-manager.io"
)

// issuerTypes are the types whose objects do so.
var issuerTypes = []struct {
	resource, plural, one string
	isCluster             bool
}{
	{"issuers", "Issuers", "an Issuer", false},
	{"clusterissuers", "ClusterIssuers", "a ClusterIssuer", true},
}

var getSecretProbes = []probe{{resource: "secrets", verbs: []string{"get"}}}

// certManager is a controller that runs, with its ServiceAccount and what that may do.
type certManager struct {
	kube.CertManager
	account Subject
	grants  []grant

	secrets, tokens []hit // among grants, for reading Secrets and for making tokens
	asked           []hit // for the access that PathOptions ask for, if that is to read Secrets
}

// certManagers leaves out a controller that may do neither: cert-manager does not work without, so its roles are missing in the input.
func (r *resolver) certManagers(access *Access) []certManager {
	var found []certManager
	for _, s := range r.byScope[clusterScope] {
		var ofAccount []kube.CertManager
		for _, w := range r.running[s] {
			for _, c := range w.CertManagers {
				if !slices.Contains(ofAccount, c) {
					ofAccount = append(ofAccount, c)
				}
			}
		}
		if len(ofAccount) == 0 {
			continue
		}
		base := certManager{account: s, grants: r.grants(s)}
		all := fullWildcards(base.grants)
		base.secrets = slices.Concat(scan(base.grants, getSecretProbes), all)
		base.tokens = slices.Concat(scan(base.grants, tokenProbes), all)
		if len(base.secrets)+len(base.tokens) == 0 {
			continue
		}
		if access != nil && access.Resource == "secrets" {
			base.asked = access.hits(base.grants)
		}
		for _, c := range ofAccount {
			base.CertManager = c
			found = append(found, base)
		}
	}
	return found
}

// overlap returns the narrower of two scopes, or "" if they have nothing in common.
func overlap(a, b string) string {
	switch {
	case a == b || a == clusterScope:
		return b
	case b == clusterScope:
		return a
	}
	return ""
}

// reach returns the scope of what an object can name that somebody writes in scope, or "" if the controller does not take it.
func (c *certManager) reach(isCluster bool, scope string) string {
	switch {
	case !isCluster:
		return overlap(scope, cmp.Or(c.Namespace, clusterScope))
	case c.Namespace != "":
		return ""
	}
	return c.ClusterNamespace
}

// secretKeys are those of what the controller reads in a scope.
func (c *certManager) secretKeys(scope string, access *Access) []string {
	var keys []string
	for i := range c.secrets {
		g := &c.grants[c.secrets[i].grant]
		where, names := overlap(scope, g.scope()), g.rule.ResourceNames
		switch {
		case where == "":
			continue
		case len(names) > 0:
			for _, name := range names {
				keys = append(keys, dataKey(theStores, where, name))
			}
			keys = append(keys, dataKey(theNamedStores, where, ""))
			continue
		case where == clusterScope || where == systemNamespace:
			keys = append(keys, GoalSecrets)
		}
		keys = append(keys, dataKey(theStores, where, ""))
	}
	if access != nil && access.isMountedIn(scope) &&
		slices.ContainsFunc(c.asked, func(h hit) bool { return overlap(scope, c.grants[h.grant].scope()) != "" }) {
		keys = append(keys, theAccess)
	}
	return keys
}

// tokenKeys are those of the ServiceAccounts in a scope that the controller may make a token of.
func (c *certManager) tokenKeys(scope string) []string {
	var keys []string
	for i := range c.tokens {
		g := &c.grants[c.tokens[i].grant]
		if where := overlap(scope, g.scope()); where != "" {
			keys = append(keys, accountKeys(where, g.rule.ResourceNames)...)
		}
	}
	return keys
}

// keyedStep is a step with the keys of where it leads.
type keyedStep struct {
	step
	keys []string
}

// issuerSteps returns where grants lead through an Issuer or a ClusterIssuer, by a new one and by a change of one that is there,
// and the types of those that they can write where no known controller takes them.
func issuerSteps(controllers []certManager, grants []grant, access *Access) (made, changed []keyedStep, unknown []string) {
	for _, t := range issuerTypes {
		addTo := func(steps *[]keyedStep, hits []hit, change string) {
			for i := range hits {
				h := &hits[i]
				g, isTaken := &grants[h.grant], false
				if t.isCluster && g.scope() != clusterScope {
					continue // a Role gives nothing on it
				}
				for j := range controllers {
					c := &controllers[j]
					scope := c.reach(t.isCluster, g.scope())
					if scope == "" {
						continue
					}
					isTaken = true
					where := ""
					if t.isCluster {
						where = " in namespace " + scope
					}
					add := func(what string, keys []string) {
						if len(keys) > 0 {
							note := "cert-manager sends " + what + where + " that " + t.one + " names to the server that it names"
							*steps = append(*steps, keyedStep{step{kind: issuerStep, hit: *h, note: joinNotes(note, change)}, keys})
						}
					}
					add("a Secret", c.secretKeys(scope, access))
					add("a token of the ServiceAccount", c.tokenKeys(scope))
				}
				isMeant := slices.Contains(h.resources, t.resource) || slices.Contains(h.apiGroups, certManagerGroup)
				if !isTaken && isMeant && g.via == "" && !slices.Contains(unknown, t.plural) { // a group has its own warning
					unknown = append(unknown, t.plural)
				}
			}
		}
		addTo(&made, makeHits(grants, probe{group: certManagerGroup, resource: t.resource, verbs: createVerb, clusterScoped: t.isCluster}), "")
		addTo(&changed, scan(grants, []probe{{group: certManagerGroup, resource: t.resource, verbs: changeVerbs, clusterScoped: t.isCluster}}), changeNote)
	}
	return made, changed, unknown
}
