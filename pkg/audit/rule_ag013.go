package audit

var nodeWriteProbes = []probe{{resource: "nodes", verbs: []string{"delete", "deletecollection", "patch", "update"}, clusterScoped: true}}

func checkNodeWrites(grants []grant) (string, []item) {
	items := itemsOf(grants, scan(grants, nodeWriteProbes))
	if len(items) == 0 {
		return "", nil
	}
	return message("can change or delete nodes", items), items
}
