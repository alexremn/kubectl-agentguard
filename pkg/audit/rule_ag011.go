package audit

// nodeProxyProbes ask about the verbs that the kubelet and the API server derive from the HTTP method. Even get lets its
// holder run commands: the kubelet starts them over a WebSocket, which begins with a GET.
var nodeProxyProbes = []probe{{resource: "nodes/proxy", verbs: []string{"create", "delete", "get", "patch", "update"}, clusterScoped: true}}

func checkNodeProxy(grants []grant) (string, []item) {
	items := itemsOf(grants, scan(grants, nodeProxyProbes))
	if len(items) == 0 {
		return "", nil
	}
	return message("can use the kubelet API of nodes", items), items
}
