package eks

import (
	_ "embed" // for managedPolicyData
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

// managedPolicyData has, by the path and name of every AWS managed policy, the statements about iam, sts and eks
// actions, which are all that the rules look at. "make managed-policies" writes it.
//
//go:embed managed_policies.json
var managedPolicyData []byte

var managedPolicies = sync.OnceValue(func() map[string][]any {
	var data struct{ Policies map[string][]any }
	if err := json.Unmarshal(managedPolicyData, &data); err != nil {
		panic(fmt.Sprintf("managed_policies.json: %v", err)) // a defect of the build
	}
	return data.Policies
})

// managedPolicy returns the AWS managed policy with that ARN, in any partition, or nil when it is not one of
// managedPolicies. source is where it is attached.
func managedPolicy(arn string, source Source) *Document {
	_, name, _ := strings.Cut(arn, ":iam::aws:policy/")
	statements, ok := managedPolicies()[name]
	if !ok {
		return nil
	}
	policy := decodePolicy(map[string]any{"Statement": statements}, source)
	return policy.document(strings.ReplaceAll(arn, Unknown, "*"), source)
}

// link is a policy that a role has, or that is attached to no known role at source.
type link struct {
	role   *Role
	policy string
	source Source
}

// link adds the policy to the role, unless the role has it already. Without a role it is unattached.
func (s *scope) link(role *Role, document *Document) {
	key := link{role: role, policy: document.Name}
	if role == nil {
		key.source = document.Source
	}
	if s.links[key] {
		return
	}
	s.links[key] = true
	if role == nil {
		s.inv.Unattached = append(s.inv.Unattached, document)
	} else {
		role.Policies = append(role.Policies, document)
	}
}

// unsupportedKinds are the resources of the Cloud Control provider that hold IAM policies.
var unsupportedKinds = []string{
	"awscc_iam_role", "awscc_iam_role_policy", "awscc_iam_managed_policy",
	"awscc_iam_user", "awscc_iam_user_policy", "awscc_iam_group", "awscc_iam_group_policy",
}

const unsupported = "%s is not supported; its policies are not audited completely"
