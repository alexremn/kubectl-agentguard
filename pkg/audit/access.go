package audit

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Access is a permission to ask about, as "kubectl auth can-i" does.
type Access struct {
	Verb, Group, Resource string
	Subresource, Name     string // "" when not asked about
	Namespace             string // "" for any

	clusterScoped bool // objects of the type belong to no namespace
}

// ParseAccess reads the arguments VERB TYPE[.GROUP][/NAME]. The warning, if any, says that the type is not one that this
// package knows, so that a spelling mistake does not look like a permission that nobody has.
func ParseAccess(verb, resource, subresource, namespace string) (access *Access, warning string, err error) {
	resource, name, hasName := strings.Cut(resource, "/")
	kind, group, hasGroup := strings.Cut(resource, ".")
	if version, rest, isLonger := strings.Cut(group, "."); isLonger && apiVersion.MatchString(version) {
		group = rest // TYPE.VERSION.GROUP
	}
	if verb == "" || kind == "" || hasName && name == "" || hasGroup && group == "" {
		return nil, "", fmt.Errorf("invalid permission %q %q: want VERB TYPE[.GROUP][/NAME], such as get secrets or patch deployments.apps/web", verb, resource)
	}
	access = &Access{Verb: strings.ToLower(verb), Group: group, Resource: strings.ToLower(kind), Subresource: subresource, Name: name, Namespace: namespace}
	for _, known := range knownResources {
		if slices.Contains(known.names, access.Resource) && (!hasGroup || group == known.group) {
			access.Resource, access.Group, access.clusterScoped = known.names[0], known.group, known.clusterScoped
			if access.clusterScoped && namespace != "" {
				access.Namespace = ""
				warning = access.Resource + " belong to no namespace: the one given does not count"
			}
			return access, warning, nil
		}
	}
	switch known := slices.IndexFunc(knownResources, func(k knownResource) bool { return slices.Contains(k.names, access.Resource) }); {
	case access.Resource == "*":
	case known >= 0:
		warning = fmt.Sprintf("the type %s is looked for in the API group %s, but the one of Kubernetes is in %q", access.Resource, group, knownResources[known].group)
	case !hasGroup:
		warning = fmt.Sprintf("%q is not a resource type that kubectl-agentguard knows: it is looked for by that name in the core API group; give other types as TYPE.GROUP", kind)
	}
	return access, warning, nil
}

var apiVersion = regexp.MustCompile(`^v\d+((alpha|beta)\d+)?$`)

// knownResource is a type of Kubernetes.
type knownResource struct {
	group         string
	names         []string // plural, singular and short names
	clusterScoped bool
}

// knownResources are the types that can be named without their group, among them all of the core group, and those without
// a namespace.
var knownResources = []knownResource{
	{"", []string{"pods", "pod", "po"}, false},
	{"", []string{"secrets", "secret"}, false},
	{"", []string{"configmaps", "configmap", "cm"}, false},
	{"", []string{"services", "service", "svc"}, false},
	{"", []string{"endpoints", "ep"}, false},
	{"", []string{"events", "event", "ev"}, false},
	{"", []string{"namespaces", "namespace", "ns"}, false},
	{"", []string{"nodes", "node", "no"}, true},
	{"", []string{"serviceaccounts", "serviceaccount", "sa"}, false},
	{"", []string{"persistentvolumeclaims", "persistentvolumeclaim", "pvc"}, false},
	{"", []string{"persistentvolumes", "persistentvolume", "pv"}, true},
	{"", []string{"replicationcontrollers", "replicationcontroller", "rc"}, false},
	{"", []string{"bindings", "binding"}, false},
	{"", []string{"limitranges", "limitrange", "limits"}, false},
	{"", []string{"podtemplates", "podtemplate"}, false},
	{"", []string{"resourcequotas", "resourcequota", "quota"}, false},
	{"", []string{"componentstatuses", "componentstatus", "cs"}, true},
	{"", []string{"users", "user"}, true},
	{"", []string{"groups", "group"}, true},
	{"apps", []string{"deployments", "deployment", "deploy"}, false},
	{"apps", []string{"statefulsets", "statefulset", "sts"}, false},
	{"apps", []string{"daemonsets", "daemonset", "ds"}, false},
	{"apps", []string{"replicasets", "replicaset", "rs"}, false},
	{"batch", []string{"jobs", "job"}, false},
	{"batch", []string{"cronjobs", "cronjob", "cj"}, false},
	{"networking.k8s.io", []string{"ingresses", "ingress", "ing"}, false},
	{"networking.k8s.io", []string{"networkpolicies", "networkpolicy", "netpol"}, false},
	{"rbac.authorization.k8s.io", []string{"roles", "role"}, false},
	{"rbac.authorization.k8s.io", []string{"rolebindings", "rolebinding"}, false},
	{"rbac.authorization.k8s.io", []string{"clusterroles", "clusterrole"}, true},
	{"rbac.authorization.k8s.io", []string{"clusterrolebindings", "clusterrolebinding"}, true},
	{"admissionregistration.k8s.io", []string{"mutatingwebhookconfigurations", "mutatingwebhookconfiguration"}, true},
	{"admissionregistration.k8s.io", []string{"validatingwebhookconfigurations", "validatingwebhookconfiguration"}, true},
	{"certificates.k8s.io", []string{"certificatesigningrequests", "certificatesigningrequest", "csr"}, true},
	{"storage.k8s.io", []string{"storageclasses", "storageclass", "sc"}, true},
	{"apiextensions.k8s.io", []string{"customresourcedefinitions", "customresourcedefinition", "crd", "crds"}, true},
	{"scheduling.k8s.io", []string{"priorityclasses", "priorityclass", "pc"}, true},
	{"networking.k8s.io", []string{"ingressclasses", "ingressclass"}, true},
	{"node.k8s.io", []string{"runtimeclasses", "runtimeclass"}, true},
	{"apiregistration.k8s.io", []string{"apiservices", "apiservice"}, true},
	{"admissionregistration.k8s.io", []string{"validatingadmissionpolicies", "validatingadmissionpolicy"}, true},
	{"admissionregistration.k8s.io", []string{"validatingadmissionpolicybindings", "validatingadmissionpolicybinding"}, true},
	{"admissionregistration.k8s.io", []string{"mutatingadmissionpolicies", "mutatingadmissionpolicy"}, true},
	{"admissionregistration.k8s.io", []string{"mutatingadmissionpolicybindings", "mutatingadmissionpolicybinding"}, true},
	{"storage.k8s.io", []string{"volumeattachments", "volumeattachment"}, true},
	{"storage.k8s.io", []string{"csidrivers", "csidriver"}, true},
	{"storage.k8s.io", []string{"csinodes", "csinode"}, true},
	{"certificates.k8s.io", []string{"clustertrustbundles", "clustertrustbundle"}, true},
	{"flowcontrol.apiserver.k8s.io", []string{"flowschemas", "flowschema"}, true},
	{"flowcontrol.apiserver.k8s.io", []string{"prioritylevelconfigurations", "prioritylevelconfiguration"}, true},
	{"resource.k8s.io", []string{"deviceclasses", "deviceclass"}, true},
	{"resource.k8s.io", []string{"resourceslices", "resourceslice"}, true},
	{"networking.k8s.io", []string{"ipaddresses", "ipaddress", "ip"}, true},
	{"networking.k8s.io", []string{"servicecidrs", "servicecidr"}, true},
	{"storage.k8s.io", []string{"volumeattributesclasses", "volumeattributesclass", "vac"}, true},
}

func (a *Access) resource() string {
	if a.Subresource != "" {
		return a.Resource + "/" + a.Subresource
	}
	return a.Resource
}

// String names the permission: "get secrets named db in namespace agents".
func (a *Access) String() string {
	text := a.Verb + " " + a.resource()
	if a.Group != "" {
		text += " (API group " + a.Group + ")"
	}
	if a.Name != "" {
		text += " named " + a.Name
	}
	if a.Namespace != "" {
		text += " in namespace " + a.Namespace
	}
	return text
}

// isImpersonation reports whether the access is one to impersonate somebody, with a verb of constrained impersonation too.
func (a *Access) isImpersonation() bool {
	return strings.HasPrefix(a.Verb, "impersonate") || a.Verb == "*" && (a.Resource == "users" || a.Resource == "groups")
}

// isMountedIn reports whether a pod that runs in scope can mount what the access reads.
func (a *Access) isMountedIn(scope string) bool {
	return a.Verb == "get" && a.Group == "" && a.Subresource == "" && (a.Resource == "secrets" || a.Resource == "configmaps") &&
		(scope == clusterScope || a.Namespace == "" || a.Namespace == scope)
}

// hits returns the grants that allow the access. Without a name to ask for, a grant that is limited to some names counts;
// its evidence says so.
func (a *Access) hits(grants []grant) []hit {
	p := probe{group: a.Group, resource: a.resource(), verbs: []string{a.Verb}, clusterScoped: a.clusterScoped}
	// The API server decides about these before it knows a name, so a grant for named objects does not allow them.
	p.unnamed = a.Subresource == "" && (a.Verb == "create" || a.Verb == "deletecollection")
	var hits []hit
	for i := range grants {
		g := &grants[i]
		if a.Namespace != "" && g.namespace != "" && g.namespace != a.Namespace {
			continue
		}
		if names := g.rule.ResourceNames; a.Name != "" && len(names) > 0 && !slices.Contains(names, a.Name) {
			continue
		}
		if h, ok := p.match(g); ok {
			h.grant = i
			hits = append(hits, h)
		}
	}
	return hits
}
