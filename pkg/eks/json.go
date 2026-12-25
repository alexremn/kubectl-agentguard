package eks

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// jsonFile collects the IAM objects of one JSON file: a raw policy, the output of "aws iam" commands or of
// "terraform show -json", or anything else that has policy documents in it.
type jsonFile struct {
	*scope
	source Source
	roles  map[string]*Role // by role name
	order  []*Role

	ofPeople       bool            // the value being walked belongs to a user or a group
	path           []string        // the way from the root to the value being walked: ".key", "[0]"
	unknownTargets map[string]bool // the addresses of a plan's associations with a target_role_arn known only after apply
	unknownData    map[string]bool // the addresses of a plan's resources of which data, or a part of it, is known only after apply
	oldVersions    int             // versions of managed policies that are not in force
}

// maxPathLength limits the paths in names and warnings; only hostile files nest longer ones.
const maxPathLength = 1000

// location names the value being walked: "<file>#$.Policies[0].Document". Of a very long path it keeps the end.
func (f *jsonFile) location() string {
	start, length := len(f.path), 0
	for start > 0 && length+len(f.path[start-1]) <= maxPathLength {
		start--
		length += len(f.path[start])
	}
	root := "#$"
	if start > 0 {
		root = "#$..."
	}
	return f.source.File + root + strings.Join(f.path[start:], "")
}

// within runs visit with the path one step longer. The path is joined only by location: a string for every
// level would take memory quadratic in the nesting.
func (f *jsonFile) within(step string, visit func()) {
	f.path = append(f.path, step)
	visit()
	f.path = f.path[:len(f.path)-1]
}

func (s *scope) loadJSON(path string) error {
	content, err := readFile(path)
	if err != nil {
		return err
	}
	name := displayPath(path)
	var root any
	if err := json.Unmarshal(content, &root); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if strings.HasSuffix(name, ".tf.json") || strings.HasSuffix(name, ".tofu.json") {
		s.inv.warnf("%s: Terraform JSON syntax is not supported: only complete policy documents in it are audited", name)
	}
	// encoding/json gives no positions, so everything is on line 1; a token scanner would replace it.
	f := &jsonFile{scope: s, source: Source{File: name, Line: 1}, roles: map[string]*Role{}}
	if plan, ok := root.(map[string]any); ok && plan["planned_values"] != nil {
		// The rest of a plan repeats these resources as they were before the change.
		f.unknownTargets, f.unknownData = unknownsOf(plan)
		f.within(".planned_values", func() { f.walk(plan["planned_values"], nil) })
	} else {
		f.walk(root, nil)
	}
	if f.oldVersions > 0 {
		s.inv.warnf("%s: %d policy versions that are not the default version were skipped", name, f.oldVersions)
	}
	s.roles = append(s.roles, f.order...)
	return nil
}

// unknownsOf reads what the values of a plan leave out.
func unknownsOf(plan map[string]any) (targets, data map[string]bool) {
	targets, data = map[string]bool{}, map[string]bool{}
	changes, _ := plan["resource_changes"].([]any)
	for _, item := range changes {
		resource, _ := item.(map[string]any)
		change, _ := resource["change"].(map[string]any)
		afterUnknown, _ := change["after_unknown"].(map[string]any)
		address, _ := resource["address"].(string)
		targets[address] = afterUnknown["target_role_arn"] == true
		parts, _ := afterUnknown["data"].(map[string]any)
		data[address] = afterUnknown["data"] == true || len(parts) > 0
	}
	return targets, data
}

// walk looks for policy documents in v. role is the role of the nearest ancestor that names one, or nil.
func (f *jsonFile) walk(v any, role *Role) {
	if raw, ok := asPolicy(v); ok {
		f.addPolicy(raw, role)
		return
	}
	switch v := v.(type) {
	case []any:
		for i, item := range v {
			f.within("["+strconv.Itoa(i)+"]", func() { f.walk(item, role) })
		}
	case map[string]any:
		if f.addClusterAccess(v) {
			return
		}
		if v["IsDefaultVersion"] == false {
			f.oldVersions++
			return
		}
		resourceType, _ := v["type"].(string)
		if values, ok := v["values"].(map[string]any); ok {
			address, _ := v["address"].(string)
			known := false
			f.within(".values", func() { known = f.addResource(resourceType, address, values, role) })
			if known {
				return
			}
		}
		if isText(v["UserName"]) || isText(v["GroupName"]) {
			defer func(before bool) { f.ofPeople = before }(f.ofPeople)
			f.ofPeople = true
		}
		if arn, ok := v["PolicyArn"].(string); ok { // in AttachedManagedPolicies
			if role != nil {
				f.attach(role, arn)
			} else if f.ofPeople {
				f.peoplesARNs[arn] = true
			}
		}
		// "aws iam list-attached-role-policies" does not print whose policies they are.
		if attached, ok := v["AttachedPolicies"].([]any); ok && role == nil {
			for _, item := range attached {
				entry, _ := item.(map[string]any)
				if arn, ok := entry["PolicyArn"].(string); ok {
					f.attach(nil, arn)
				}
			}
		}
		if arn, ok := v["Arn"].(string); ok && v["PolicyVersionList"] != nil {
			before := len(f.inv.Unattached)
			defer func() { f.policyARNs[arn] = f.inv.Unattached[before:] }()
		}
		trust := ""
		if name, ok := v["RoleName"].(string); ok && name != "" {
			role, trust = f.role(name), "AssumeRolePolicyDocument"
			if path, ok := v["Path"].(string); ok {
				role.Path = path
			}
			if arn, ok := v["Arn"].(string); ok {
				role.Account = accountOf(arn)
			}
			if id, ok := v["RoleId"].(string); ok {
				role.ID = id
			}
			if v[trust] != nil { // "aws iam get-role-policy" does not print it
				f.within("."+trust, func() { f.addTrust(role, v[trust], trust) })
			}
		}
		f.walkMembers(v, role, trust)
	}
}

// walkMembers walks the members of object, in order, except the one named skip.
func (f *jsonFile) walkMembers(object map[string]any, role *Role, skip string) {
	for _, key := range slices.Sorted(maps.Keys(object)) {
		if key != skip {
			f.within("."+key, func() { f.walk(object[key], role) })
		}
	}
}

// addResource reads one resource of "terraform show -json". It returns false when there is nothing special
// about the type.
func (f *jsonFile) addResource(resourceType, address string, values map[string]any, role *Role) bool {
	text := func(key string) string { s, _ := values[key].(string); return s }
	switch resourceType {
	case "aws_iam_policy_document":
		// The resource that uses the document has a copy of it.
	case "aws_iam_role":
		role = f.role(text("name"))
		if role.Name == "" {
			role.Address = address // all there is to tell the role by
		}
		role.Path, role.Account, role.ID = text("path"), accountOf(text("arn")), text("unique_id")
		f.within(".assume_role_policy", func() { f.addTrust(role, values["assume_role_policy"], address) })
		for _, arn := range stringList(values["managed_policy_arns"]) {
			f.attach(role, arn)
		}
		f.walkMembers(values, role, "assume_role_policy")
	case "aws_iam_role_policy", "aws_iam_policy", "aws_iam_user_policy", "aws_iam_group_policy":
		if name := text("role"); name != "" {
			role = f.role(name)
		}
		f.within(".policy", func() {
			if raw, ok := asPolicy(values["policy"]); ok {
				before := len(f.inv.Unattached)
				f.ofPeople = resourceType == "aws_iam_user_policy" || resourceType == "aws_iam_group_policy"
				f.addPolicy(raw, role)
				f.ofPeople = false
				f.policyARNs[text("arn")] = f.inv.Unattached[before:]
			} else {
				f.warnUnresolved(address, "")
			}
		})
	case "aws_iam_role_policy_attachment":
		f.attachAll([]string{text("role")}, stringList(values["policy_arn"]))
	case "aws_iam_role_policy_attachments_exclusive":
		f.attachAll([]string{text("role_name")}, stringList(values["policy_arns"]))
	case "aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment":
		f.peoplesARNs[text("policy_arn")] = true
	case "aws_iam_policy_attachment":
		f.peoplesARNs[text("policy_arn")] = true // unless it has roles too, which linkCustomerPolicies looks at
		names := stringList(values["roles"])
		if _, isKnown := values["roles"]; !isKnown {
			names = []string{""}
		}
		f.attachAll(names, stringList(values["policy_arn"]))
	case "aws_eks_pod_identity_association":
		tags := hasTagsByDefault // a plan leaves out what is only known after apply
		if disabled, isKnown := values["disable_session_tags"]; isKnown {
			tags = tagsUnless(disabled)
		}
		var target *roleTarget // without a text when it is known only after apply
		if values["target_role_arn"] != nil || f.unknownTargets[address] {
			target = &roleTarget{text: text("target_role_arn"), source: f.source}
		}
		f.associations = append(f.associations, namedAssociation{
			Association: Association{
				ClusterName: text("cluster_name"), Namespace: text("namespace"), ServiceAccount: text("service_account"), Source: f.source,
			},
			roleName: roleNameOf(text("role_arn")),
			tags:     tags,
			target:   target,
			label:    f.location() + ": " + address,
		})
	case "aws_eks_access_entry", "aws_eks_access_policy_association":
		f.addAccessResource(resourceType, f.source.File+": "+address, values)
	default:
		if slices.Contains(awsAuthKinds, resourceType) {
			if metadata, ok := values["metadata"].([]any); ok && len(metadata) == 1 {
				if object, _ := metadata[0].(map[string]any); isAWSAuth(object["name"], object["namespace"]) {
					if f.unknownData[address] {
						f.inv.accessWarnf("%s: %s: %s", f.source.File, address, unknownAWSAuth)
					}
					data, _ := values["data"].(map[string]any)
					f.addAWSAuth(data)
				}
			}
			return false
		}
		if slices.Contains(unsupportedKinds, resourceType) {
			f.inv.warnf("%s: %s: "+unsupported, f.source.File, address, resourceType)
		}
		return false
	}
	return true
}

// attachAll attaches managed policies to roles; a role is "" or Unknown when its name is only known after apply.
func (f *jsonFile) attachAll(names, arns []string) {
	for _, name := range names {
		var role *Role
		if name != "" && isKnown(name) {
			role = f.role(name)
		}
		for _, arn := range arns {
			f.attach(role, arn)
		}
	}
}

// attach links a managed policy to role, or keeps it as unattached when role is nil. Of a customer managed policy
// only its absence is of interest: it is audited where the input has it. An ARN that is only known after apply
// belongs to a policy of the same plan.
func (f *jsonFile) attach(role *Role, arn string) {
	document := managedPolicy(arn, f.source)
	switch {
	case !isKnown(arn):
	case document == nil:
		name := ""
		if role != nil {
			name = role.Name
		}
		f.attachments = append(f.attachments, attachment{file: f.source.File, role: name, arn: arn})
	default:
		f.link(role, document)
	}
}

// role returns the role of that name in this file.
func (f *jsonFile) role(name string) *Role {
	role := f.roles[name]
	if role == nil || name == "" {
		role = &Role{Name: name, Source: f.source}
		f.roles[name] = role
		f.order = append(f.order, role)
	}
	return role
}

// addTrust sets the trust policy of role. One that cannot be read, or differs from an earlier one, leaves the
// role with an incomplete trust policy. object names the policy in a warning.
func (f *jsonFile) addTrust(role *Role, v any, object string) {
	trust := &Document{Name: f.location(), Incomplete: true, Source: f.source}
	if raw, ok := asPolicy(v); ok {
		trust = f.document(raw, true)
	} else {
		f.warnUnresolved(object, notPinned)
	}
	switch {
	case role.Trust == nil:
		role.Trust = trust
	case trust.Incomplete:
		role.Trust.Incomplete = true
	case !reflect.DeepEqual(role.Trust.Statements, trust.Statements):
		role.Trust.Incomplete = true
		f.inv.warnf("%s: role %q has more than one trust policy in this file; only the first one is used%s", trust.Name, role.Name, notPinned)
	}
}

// addPolicy links an identity policy to role. A policy with principals is a resource policy and ignored.
func (f *jsonFile) addPolicy(raw map[string]any, role *Role) {
	if decodePolicy(raw, f.source).hasPrincipal {
		return
	}
	document := f.document(raw, false)
	if role == nil {
		document.ForPeople = f.ofPeople
		f.inv.Unattached = append(f.inv.Unattached, document)
		return
	}
	role.Policies = append(role.Policies, document)
}

func isText(v any) bool { text, ok := v.(string); return ok && text != "" }

func (f *jsonFile) document(raw map[string]any, isTrust bool) *Document {
	policy := decodePolicy(raw, f.source)
	name := f.location()
	for _, warning := range policy.warnings(isTrust) {
		f.inv.warnf("%s: %s", name, warning)
	}
	return policy.document(name, f.source)
}

func (f *jsonFile) warnUnresolved(object, suffix string) {
	f.inv.warnf("%s: %s: policy is not statically resolvable (not a policy document, or only known after apply); not audited%s",
		f.location(), object, suffix)
}
