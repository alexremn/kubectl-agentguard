package audit

import (
	"slices"
	"strings"
)

var (
	deleteVerbs      = []string{"delete", "deletecollection"}
	destructionProbe = []probe{
		{group: "apps", resource: "statefulsets", verbs: deleteVerbs},
		{resource: "persistentvolumeclaims", verbs: deleteVerbs},
		{resource: "namespaces", verbs: deleteVerbs}, // a RoleBinding grants it for the binding's own namespace
		{group: "apiextensions.k8s.io", resource: "customresourcedefinitions", verbs: deleteVerbs, clusterScoped: true},
	}

	databaseNames = []string{
		"postgres", "mysql", "mariadb", "mongo", "redis", "kafka", "elasticsearch", "opensearch", "cassandra", "clickhouse",
		"cockroach", "dbcluster", "dbinstance",
	}
)

func checkDestruction(grants []grant) (string, []item) {
	hits := scan(grants, destructionProbe)
	for i := range grants {
		found := scan(grants[i:i+1], databaseProbes(&grants[i]))
		for j := range found {
			found[j].grant = i
		}
		hits = append(hits, found...)
	}
	items := itemsOf(grants, hits)
	if len(items) == 0 {
		return "", nil
	}
	return message("can delete "+strings.Join(probedResources(hits), ", "), items), items
}

// databaseProbes returns a probe for every custom resource that the rule of g names and that looks like a database.
// This is a name heuristic; looking up the categories of the CRDs in the cluster would replace it.
func databaseProbes(g *grant) []probe {
	var probes []probe
	for _, group := range g.rule.APIGroups {
		for _, resource := range g.rule.Resources {
			if isDatabase(group, resource) {
				probes = append(probes, probe{group: group, resource: resource, verbs: deleteVerbs})
			}
		}
	}
	return probes
}

func isDatabase(group, resource string) bool {
	if !strings.Contains(group, ".") || strings.HasSuffix(group, ".k8s.io") || strings.Contains(resource, "/") {
		return false
	}
	return resource == "databases" || resource == "database" || resource == "clusters" && group == "postgresql.cnpg.io" ||
		slices.ContainsFunc(databaseNames, func(name string) bool { return strings.Contains(resource, name) })
}
