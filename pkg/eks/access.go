package eks

import (
	"cmp"
	_ "embed" // for accessPolicyData
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"sigs.k8s.io/yaml"
)

// ClusterAccess is one way into an EKS cluster for an IAM principal: an access entry, an access policy that is associated
// with one, or a line of the ConfigMap aws-auth.
type ClusterAccess struct {
	Cluster    string // the name; "" when it is not known, as for aws-auth
	Principal  Principal
	Username   string   // in Kubernetes; it may have variables such as {{SessionName}}
	Groups     []string // in Kubernetes
	Policy     string   // the name of the access policy, or ""
	Namespaces []string // that Policy is for, "dev-*" for all that start with it; nil for the whole cluster
	IsAWSAuth  bool
	Source     Source
}

// Principal is an IAM role or user.
type Principal struct {
	Kind string // "role" or "user"
	Name string // without the path; the Terraform address of a role whose name is not known

	Account string // the number of its AWS account, or "" when not known
}

// AccessRule is one rule of an access policy, with the fields of a rule of a Kubernetes ClusterRole.
type AccessRule struct {
	APIGroups       []string `json:"apiGroups"`
	Resources       []string `json:"resources"`
	NonResourceURLs []string `json:"nonResourceURLs"`
	Verbs           []string `json:"verbs"`
}

// accessPolicyData has the rules of the access policies of EKS by their names. "make access-policies" writes it.
//
//go:embed access_policies.json
var accessPolicyData []byte

var accessPolicies = sync.OnceValue(func() map[string][]AccessRule {
	var data struct{ Policies map[string][]AccessRule }
	if err := json.Unmarshal(accessPolicyData, &data); err != nil {
		panic(fmt.Sprintf("access_policies.json: %v", err)) // a defect of the build
	}
	return data.Policies
})

// Rules returns what the access policy of a allows; nothing for one that is not in the list.
func (a *ClusterAccess) Rules() []AccessRule { return accessPolicies()[a.Policy] }

// SelectCluster leaves out the access to other clusters than the one with that name, and the associations of their pods.
// What names no cluster stays. Without a name, the access must not be to several clusters.
func (inv *Inventory) SelectCluster(name string) error {
	names := map[string]bool{}
	for i := range inv.Access {
		names[inv.Access[i].Cluster] = true
	}
	if name != "" {
		for i := range inv.Associations {
			names[inv.Associations[i].ClusterName] = true
		}
	}
	maps.DeleteFunc(names, func(cluster string, _ bool) bool { return cluster == "" || !isKnown(cluster) })
	known := strings.Join(slices.Sorted(maps.Keys(names)), ", ")
	switch {
	case name == "" && len(names) > 1:
		return errors.New("the access entries are for several EKS clusters: " + known)
	case name == "" || len(names) == 0:
		return nil
	case !names[name]:
		return fmt.Errorf("nothing is for the EKS cluster %q, only for: %s", name, known)
	}
	isOther := func(cluster string) bool { return names[cluster] && cluster != name }
	inv.Access = slices.DeleteFunc(inv.Access, func(a ClusterAccess) bool { return isOther(a.Cluster) })
	inv.Associations = slices.DeleteFunc(inv.Associations, func(a Association) bool { return isOther(a.ClusterName) })
	return nil
}

// Assumption says that a session of each of Callers may assume each of Roles.
type Assumption struct{ Callers, Roles []*Role }

// Assumptions returns who may assume which roles, as far as the policies of both show it. What a wildcard allows is one
// Assumption for all who have it, because the pairs of many roles would take too much memory.
func (inv *Inventory) Assumptions() []Assumption {
	g := newRoleGraph(inv, everySession)
	t := g.trusts[0] // of sessions without tags: one with tags may assume no more
	callers := map[*Role][]*Role{}
	wildcards := map[[2]string]*Assumption{}
	var out []*Assumption
	if len(t.anyone) > 0 {
		out = append(out, &Assumption{Callers: inv.Roles, Roles: t.anyone})
	}
	needsPolicy := func(roles []*Role) []*Role {
		return slices.DeleteFunc(slices.Clone(roles), func(role *Role) bool { return !t.account[role] })
	}
	for _, caller := range inv.Roles {
		for _, role := range t.caller[caller] {
			callers[role] = append(callers[role], caller)
		}
		for _, target := range g.targets(caller) {
			pattern := target.pattern()
			if target.address != "" || !strings.ContainsAny(pattern, "*?") {
				named, _ := g.named(target)
				for _, role := range needsPolicy(named) {
					callers[role] = append(callers[role], caller)
				}
				continue
			}
			key := [2]string{pattern, accountOf(target.text)} // all that named looks at for a wildcard
			if wildcards[key] == nil {
				named, _ := g.named(target)
				wildcards[key] = &Assumption{Roles: needsPolicy(named)}
				out = append(out, wildcards[key])
			}
			wildcards[key].Callers = append(wildcards[key].Callers, caller)
		}
	}
	for _, role := range inv.Roles {
		if len(callers[role]) > 0 {
			out = append(out, &Assumption{Callers: callers[role], Roles: []*Role{role}})
		}
	}
	assumptions := make([]Assumption, len(out))
	for i, a := range out {
		assumptions[i] = *a
	}
	return assumptions
}

// UnnamedLike returns the roles that pods or other roles can get and whose name is only known at plan time, but could be name.
// It returns nothing when a role has that name.
func (inv *Inventory) UnnamedLike(name string) []*Role {
	var like []*Role
	for _, role := range inv.Roles {
		if strings.EqualFold(role.Name, name) {
			return nil
		}
		if role.Name == "" && role.mayBeNamed("role/"+name, true) && (role.AdmitsPods() || trustsAWS(role.Trust)) {
			like = append(like, role)
		}
	}
	return like
}

func trustsAWS(trust *Document) bool {
	return slices.ContainsFunc(trust.Statements, func(s Statement) bool { return len(s.Principals["AWS"]) > 0 || len(s.Principals["*"]) > 0 })
}

// TrustKind says whom the trust policy lets in: "pod-identity", "irsa", "other" or "none".
func (r *Role) TrustKind() string {
	kind, _ := classifyTrust(r.Trust)
	return kind
}

// AWSAuth reads the data of the ConfigMap aws-auth. The warnings are about what it leaves out.
func AWSAuth(data map[string]string, source Source) (access []ClusterAccess, warnings []string) {
	warnf := func(format string, args ...any) {
		warnings = append(warnings, source.File+": aws-auth: "+fmt.Sprintf(format, args...))
	}
	type line struct {
		RoleARN  string   `json:"rolearn"`
		UserARN  string   `json:"userarn"`
		Username string   `json:"username"`
		Groups   []string `json:"groups"`
	}
	for _, key := range []string{"mapRoles", "mapUsers"} {
		var lines []line
		if err := yaml.Unmarshal([]byte(data[key]), &lines); err != nil {
			warnf("%s is not readable, so nobody in it is followed: %v", key, err)
			continue
		}
		for i := range lines {
			l := &lines[i]
			arn := l.RoleARN
			if key == "mapUsers" {
				arn = l.UserARN
			}
			principal, ok := mappedPrincipal(arn)
			if !ok {
				warnf("%s: %q is not an ARN; not followed", key, arn)
				continue
			}
			access = append(access, ClusterAccess{
				Principal: principal, Username: cmp.Or(l.Username, arn), Groups: l.Groups, IsAWSAuth: true, Source: source,
			})
		}
	}
	var accounts []any
	if err := yaml.Unmarshal([]byte(data["mapAccounts"]), &accounts); err != nil || len(accounts) > 0 {
		warnf("mapAccounts lets in all principals of an AWS account; not followed")
	}
	return access, warnings
}

// mappedPrincipal returns the principal of an ARN in aws-auth, where capital letters do not count. One that is neither a role
// nor a user, such as a federated user, is a user with the whole resource as its name.
func mappedPrincipal(arn string) (Principal, bool) {
	parts := strings.SplitN(arn, ":", arnFields)
	if len(parts) < arnFields || !strings.EqualFold(parts[0], "arn") {
		return Principal{}, false
	}
	resource := parts[arnFields-1]
	kind, name, _ := strings.Cut(resource, "/")
	service := strings.ToLower(parts[2])
	kind = strings.ToLower(kind)
	if service == "sts" && kind == "assumed-role" {
		role, _, _ := strings.Cut(name, "/")
		service, kind, name = "iam", "role", role
	}
	account := parts[4]
	if name != "" {
		kind += "/" + name
	}
	if principal, ok := principalOf("arn:aws:" + service + "::" + account + ":" + kind); ok {
		return principal, true
	}
	return Principal{Kind: "user", Name: resource, Account: account}, resource != ""
}

// principalOf returns the principal of an ARN, of which the part before the name may be unknown. The root user of an account
// is the user "root".
func principalOf(arn string) (Principal, bool) {
	if name := roleNameOf(arn); name != "" {
		return Principal{Kind: "role", Name: name, Account: accountOf(arn)}, true
	}
	if strings.HasSuffix(arn, ":root") {
		return Principal{Kind: "user", Name: "root", Account: accountOf(arn)}, true
	}
	const marker = ":user/"
	if i := strings.LastIndex(arn, marker); i >= 0 && isKnown(arn[i:]) && !strings.HasSuffix(arn, "/") {
		return Principal{Kind: "user", Name: arn[strings.LastIndex(arn, "/")+1:], Account: accountOf(arn)}, true
	}
	return Principal{}, false
}

// notStandard reports whether an access entry of that type is for nodes, which have neither groups nor policies.
func notStandard(entryType string) bool { return entryType != "" && entryType != "STANDARD" }

const (
	unknownPrincipal = "principal_arn is not statically known or names no IAM role or user; its access to the cluster is not followed (the JSON of a plan or of aws eks can show it)"
	unknownGroups    = "kubernetes_groups is not statically known; the groups are not followed (the JSON of a plan or of aws eks can show them)"
	unknownUsername  = "user_name is not statically known; the user is not followed (the JSON of a plan or of aws eks can show it)"
	unknownScope     = "access_scope is not statically known; taken for the whole cluster"
	unknownAWSAuth   = "data of aws-auth is known only after apply; who is in it is not followed"
	awsAuthResource  = "aws-auth is not read from Terraform code; give the JSON of a plan, or of the ConfigMap itself"
)

// isAWSAuth reports whether a ConfigMap is the one that EKS reads. Only that of another namespace is certainly not.
func isAWSAuth(name, namespace any) bool {
	return name == "aws-auth" && (namespace == nil || namespace == "" || namespace == "kube-system")
}

// awsAuthKinds are the resources of the Kubernetes provider that can hold the ConfigMap aws-auth.
var awsAuthKinds = []string{"kubernetes_config_map", "kubernetes_config_map_v1", "kubernetes_config_map_v1_data"}

// addAccess adds a way into a cluster. label names it in warnings.
func (inv *Inventory) addAccess(a ClusterAccess, label string) {
	if a.Principal == (Principal{}) { // it has a warning
		return
	}
	if a.Policy != "" && a.Rules() == nil {
		inv.accessWarnf("%s: the permissions of the access policy %s are not known; not followed", label, a.Policy)
	}
	inv.Access = append(inv.Access, a)
}

// accessWarnf keeps the warnings about access to clusters apart: only paths looks at it.
func (inv *Inventory) accessWarnf(format string, args ...any) {
	inv.AccessWarnings = append(inv.AccessWarnings, fmt.Sprintf(format, args...))
}

func accessPolicyName(arn string) string {
	if _, name, ok := strings.Cut(arn, ":cluster-access-policy/"); ok && isKnown(name) {
		return name
	}
	return "(unknown)"
}

// scopeOf returns the namespaces of an access scope, or nil for the whole cluster. ok is false when it is not known.
func scopeOf(scopeType string, namespaces []string) (_ []string, ok bool) {
	if scopeType == "cluster" {
		return nil, true
	}
	if scopeType != "namespace" || len(namespaces) == 0 || countUnknown(namespaces) > 0 {
		return nil, false
	}
	return namespaces, true
}

func (t *terraform) label(b terraformBlock) string {
	return fmt.Sprintf("%s:%d: %s", b.source.File, b.source.Line, b.address)
}

// addNames keeps the names of clusters and users, which access entries refer to.
func (t *terraform) addNames(b terraformBlock) { t.names[b.address] = b.text("name") }

// clusterName is the name in cluster_name, or "" when it is not known.
func (t *terraform) clusterName(b terraformBlock) string {
	expr := b.expression("cluster_name")
	return cmp.Or(staticText(expr), t.names[resourceReference(expr, "aws_eks_cluster")])
}

// instances returns what expr is in each instance of the block: one expression when that is not known, or the same for all.
func (b terraformBlock) instances(expr hclsyntax.Expression) []hclsyntax.Expression {
	if values := b.forEachValues(expr); values != nil {
		return values
	}
	return []hclsyntax.Expression{expr}
}

// principals returns those of all instances of the block, an empty one where it is not known.
func (t *terraform) principals(b terraformBlock) []Principal {
	exprs := b.instances(b.expression("principal_arn"))
	out := make([]Principal, len(exprs))
	for i, expr := range exprs {
		if role := t.roles[resourceReference(expr, "aws_iam_role")]; role != nil {
			out[i] = Principal{Kind: "role", Name: cmp.Or(role.Name, role.Address), Account: role.Account}
		} else if name := t.names[resourceReference(expr, "aws_iam_user")]; name != "" {
			out[i] = Principal{Kind: "user", Name: name}
		} else if principal, ok := principalOf(partialText(expr)); ok {
			out[i] = principal
		} else {
			t.inv.accessWarnf("%s: %s", t.label(b), unknownPrincipal)
		}
	}
	return out
}

func (t *terraform) addAccessEntry(b terraformBlock) {
	if notStandard(b.text("type")) {
		return
	}
	var groups []string
	if expr := b.expression("kubernetes_groups"); expr != nil && evaluate(expr) != nil {
		groups = stringList(evaluate(expr))
		if countUnknown(groups) > 0 {
			t.inv.accessWarnf("%s: %s", t.label(b), unknownGroups)
			groups = slices.DeleteFunc(slices.Clone(groups), func(group string) bool { return !isKnown(group) })
		}
	}
	principals, arns, usernames := t.principals(b), b.instances(b.expression("principal_arn")), b.instances(b.expression("user_name"))
	for i, principal := range principals {
		username := usernames[0]
		if len(usernames) == len(principals) {
			username = usernames[i]
		}
		if username != nil && !isKnown(partialText(username)) || len(usernames) > len(principals) {
			t.inv.accessWarnf("%s: %s", t.label(b), unknownUsername)
		}
		t.inv.addAccess(ClusterAccess{
			Cluster: t.clusterName(b), Principal: principal, Username: cmp.Or(staticText(username), staticText(arns[i])),
			Groups: groups, Source: b.source,
		}, t.label(b))
	}
}

func (t *terraform) addAccessPolicy(b terraformBlock) {
	var namespaces []string
	isScopeKnown := false
	for _, d := range b.definitions {
		for _, block := range d.body.Blocks {
			if block.Type != "access_scope" {
				continue
			}
			scope := terraformBlock{definitions: []definition{{source: d.source, body: block.Body}}}
			var list []string
			if expr := scope.expression("namespaces"); expr != nil {
				list = stringList(evaluate(expr))
			}
			namespaces, isScopeKnown = scopeOf(scope.text("type"), list)
		}
	}
	if !isScopeKnown {
		t.inv.accessWarnf("%s: %s", t.label(b), unknownScope)
	}
	for _, principal := range t.principals(b) {
		t.inv.addAccess(ClusterAccess{
			Cluster: t.clusterName(b), Principal: principal, Policy: accessPolicyName(partialText(b.expression("policy_arn"))),
			Namespaces: namespaces, Source: b.source,
		}, t.label(b))
	}
}

func (t *terraform) warnAWSAuth(b terraformBlock) {
	for _, d := range b.definitions {
		for _, block := range d.body.Blocks {
			metadata := terraformBlock{definitions: []definition{{source: d.source, body: block.Body}}}
			if block.Type == "metadata" && isAWSAuth(metadata.text("name"), metadata.text("namespace")) {
				t.inv.accessWarnf("%s: %s", t.label(b), awsAuthResource)
			}
		}
	}
}

// addAccessResource reads a resource of a plan that lets a principal into a cluster.
func (f *jsonFile) addAccessResource(resourceType, label string, values map[string]any) {
	text := func(key string) string { s, _ := values[key].(string); return s }
	a := ClusterAccess{Cluster: text("cluster_name"), Source: f.source}
	if resourceType == "aws_eks_access_entry" {
		if notStandard(text("type")) {
			return
		}
		a.Username = cmp.Or(text("user_name"), text("principal_arn"))
		if values["kubernetes_groups"] != nil {
			a.Groups = stringList(values["kubernetes_groups"])
		}
	} else {
		a.Policy = accessPolicyName(text("policy_arn"))
		var scope map[string]any
		if scopes, ok := values["access_scope"].([]any); ok && len(scopes) == 1 {
			scope, _ = scopes[0].(map[string]any)
		}
		a.Namespaces = f.accessScope(scope, label)
	}
	f.addPrincipal(a, text("principal_arn"), label)
}

// accessScope returns the namespaces of an access scope, with a warning when it is not known.
func (f *jsonFile) accessScope(scope map[string]any, label string) []string {
	scopeType, _ := scope["type"].(string)
	namespaces, ok := scopeOf(scopeType, stringList(scope["namespaces"]))
	if !ok {
		f.inv.accessWarnf("%s: %s", label, unknownScope)
	}
	return namespaces
}

func (f *jsonFile) addPrincipal(a ClusterAccess, arn, label string) {
	principal, ok := principalOf(arn)
	if !ok {
		f.inv.accessWarnf("%s: %s", label, unknownPrincipal)
		return
	}
	a.Principal = principal
	f.inv.addAccess(a, label)
}

// addClusterAccess reads the output of "aws eks describe-access-entry", of "aws eks list-associated-access-policies" and
// the ConfigMap aws-auth. It returns false when object is none of them.
func (f *jsonFile) addClusterAccess(object map[string]any) bool {
	text := func(key string) string { s, _ := object[key].(string); return s }
	label := f.location()
	metadata, _ := object["metadata"].(map[string]any)
	policies, hasPolicies := object["associatedAccessPolicies"].([]any)
	_, hasGroups := object["kubernetesGroups"]
	switch {
	case object["kind"] == "ConfigMap" && isAWSAuth(metadata["name"], metadata["namespace"]):
		data, _ := object["data"].(map[string]any)
		f.addAWSAuth(data)
	case !isText(object["principalArn"]):
		return false
	case hasPolicies:
		for _, item := range policies {
			policy, _ := item.(map[string]any)
			scope, _ := policy["accessScope"].(map[string]any)
			arn, _ := policy["policyArn"].(string)
			f.addPrincipal(ClusterAccess{
				Cluster: text("clusterName"), Policy: accessPolicyName(arn), Namespaces: f.accessScope(scope, label), Source: f.source,
			}, text("principalArn"), label)
		}
	case hasGroups:
		if !notStandard(text("type")) {
			f.addPrincipal(ClusterAccess{
				Cluster: text("clusterName"), Username: cmp.Or(text("username"), text("principalArn")),
				Groups: stringList(object["kubernetesGroups"]), Source: f.source,
			}, text("principalArn"), label)
		}
	default:
		return false
	}
	return true
}

func (f *jsonFile) addAWSAuth(data map[string]any) {
	texts := make(map[string]string, len(data))
	for key, value := range data {
		text, ok := value.(string)
		if !ok { // the API server refuses it, but it shows what is meant, and JSON is YAML
			raw, _ := json.Marshal(value) // it comes from JSON
			text = string(raw)
		}
		texts[key] = text
	}
	access, warnings := AWSAuth(texts, f.source)
	f.inv.Access = append(f.inv.Access, access...)
	f.inv.AccessWarnings = append(f.inv.AccessWarnings, warnings...)
}
