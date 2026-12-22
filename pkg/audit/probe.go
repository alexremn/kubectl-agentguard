package audit

import (
	"slices"
	"strings"
)

var (
	readVerbs  = []string{"get", "list", "watch"}
	writeVerbs = []string{"create", "patch", "update"}
	createVerb = []string{"create"}
)

// probe asks whether a grant allows at least one of some verbs on one resource. By default it is about any object of
// that resource, so a rule limited to resourceNames matches too.
type probe struct {
	group         string
	resource      string // "resource" or "resource/subresource"
	verbs         []string
	unnamed       bool // asks about arbitrary objects: a rule limited to real resourceNames does not match
	clusterScoped bool // the resource has no namespace, so a RoleBinding cannot grant it
}

// hit is a probe that a grant answered with yes, with the entries of the grant's rule that did it.
type hit struct {
	grant                       int // index in the probed slice
	probe                       probe
	apiGroups, resources, verbs []string
}

// scan runs every probe against every grant. Full wildcards are skipped: they belong to AG003.
func scan(grants []grant, probes []probe) []hit {
	var hits []hit
	for i := range grants {
		if grants[i].isFullWildcard() {
			continue
		}
		for _, p := range probes {
			if h, ok := p.match(&grants[i]); ok {
				h.grant = i
				hits = append(hits, h)
			}
		}
	}
	return hits
}

func (p probe) match(g *grant) (hit, bool) {
	if p.clusterScoped && g.namespace != "" {
		return hit{}, false
	}
	h := hit{
		probe:     p,
		apiGroups: matching(g.rule.APIGroups, func(entry string) bool { return apiGroupMatches(entry, p.group) }),
		resources: matching(g.rule.Resources, func(entry string) bool { return resourceMatches(entry, p.resource) }),
	}
	for _, verb := range p.verbsUnder(g.rule.ResourceNames) {
		h.verbs = append(h.verbs, matching(g.rule.Verbs, func(entry string) bool { return verbMatches(entry, verb) })...)
	}
	h.verbs = sortedUnique(h.verbs)
	return h, len(h.apiGroups) > 0 && len(h.resources) > 0 && len(h.verbs) > 0
}

// verbsUnder returns the probe's verbs that a rule limited to resourceNames can allow. The API server compares the name
// in the request. A create or deletecollection request has none, except create on a subresource and the create of a
// server-side apply, which also needs patch and is left to applyHits, and a list or watch
// request has one only if it asks for it. The entry "" allows the requests without a name, on every object.
func (p probe) verbsUnder(resourceNames []string) []string {
	if len(resourceNames) == 0 {
		return p.verbs
	}
	isSubresource, allowsNoName := strings.Contains(p.resource, "/"), slices.Contains(resourceNames, "")
	allowsName := !p.unnamed && slices.ContainsFunc(resourceNames, func(name string) bool { return name != "" })
	return slices.DeleteFunc(slices.Clone(p.verbs), func(verb string) bool {
		switch {
		case verb == "deletecollection", verb == "create" && !isSubresource:
			return !allowsNoName
		case verb == "list", verb == "watch":
			return !allowsNoName && !allowsName
		default:
			return !allowsName
		}
	})
}

func matching(entries []string, match func(string) bool) []string {
	var out []string
	for _, entry := range entries {
		if match(entry) {
			out = append(out, entry)
		}
	}
	return sortedUnique(out)
}

// probedResources names what the hits were about, whatever wildcard the rules wrote.
func probedResources(hits []hit) []string {
	out := make([]string, 0, len(hits))
	for i := range hits {
		out = append(out, hits[i].probe.resource)
	}
	return sortedUnique(out)
}
