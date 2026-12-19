package eks

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const (
	agentRoleHCL = `
resource "aws_iam_role" "agent" {
  name               = "agent"
  assume_role_policy = jsonencode({ Statement = { Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "pods.eks.amazonaws.com" } } })
}
`
	passRoleHCL = `
resource "aws_iam_role_policy" "pass" {
  role   = aws_iam_role.agent.name
  policy = jsonencode({ Statement = { Effect = "Allow", Action = "iam:PassRole", Resource = "*" } })
}
`
	denyAllHCL = `jsonencode({ Statement = { Effect = "Deny", Action = "*", Resource = "*" } })`
	adminARN   = "arn:aws:iam::aws:policy/AdministratorAccess"
	otherARN   = "arn:aws:iam::aws:policy/NotAPolicyOfAWS"
)

// actionsByPolicy is "policy: actions (role)" for every violation.
func actionsByPolicy(violations []Violation) []string {
	out := make([]string, 0, len(violations))
	for i := range violations {
		v := &violations[i]
		role := "-"
		if v.Role != nil {
			role = v.Role.Name
		}
		out = append(out, fmt.Sprintf("%s: %s (%s)", v.Policy, strings.Join(v.Actions, ","), role))
	}
	return out
}

func TestLoad_WarnsAboutDynamicInlinePolicies(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": strings.Replace(agentRoleHCL, `name               = "agent"`, `name = "agent"
  dynamic "inline_policy" {
    for_each = var.policies
    content { policy = inline_policy.value }
  }`, 1)}))
	if len(inv.Warnings) != 1 || !strings.HasSuffix(inv.Warnings[0], `dynamic "inline_policy" is not statically resolvable; not audited`) {
		t.Errorf("warnings = %q", inv.Warnings)
	}
}

// A policy that may not exist still limits itself: where its Allow is in force, so is its Deny.
func TestLoad_CountsTheDenyOfAPolicyThatMayNotExistForItsOwnStatements(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": agentRoleHCL + `
resource "aws_iam_role_policy" "p" {
  count  = var.create ? 1 : 0
  role   = aws_iam_role.agent.name
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }, { Effect = "Deny", Action = ["iam:*", "eks:*"], Resource = "*" }] })
}`}))

	if got := Check(inv); len(got) != 0 || len(inv.Warnings) != 0 {
		t.Errorf("violations = %q, warnings = %q, want none", summaries(got), inv.Warnings)
	}
}

func TestLoad_DoesNotLetAJSONFileClearATerraformRole(t *testing.T) {
	for name, content := range map[string]string{
		"a Deny":                 `{"RoleName": "agent", "PolicyName": "guardrail", "PolicyDocument": {"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}}}`,
		"a pinned trust policy":  `{"RoleName": "agent", "AssumeRolePolicyDocument": {"Statement": [` + pinnedStatementJSON + `]}}`,
		"both, as a second role": `{"RoleName": "agent", "AssumeRolePolicyDocument": {"Statement": [` + pinnedStatementJSON + `]}, "RolePolicyList": [{"PolicyDocument": {"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}}}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": agentRoleHCL + passRoleHCL, "notes.json": content}))

			if got := actionsByPolicy(Check(inv)); !reflect.DeepEqual(got, []string{"aws_iam_role_policy.pass: iam:PassRole (agent)"}) {
				t.Errorf("violations = %q", got)
			}
		})
	}
}

func TestLoad_DoesNotLetATerraformDenyClearAPolicyFromJSON(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{
		"main.tf":   agentRoleHCL + "resource \"aws_iam_role_policy\" \"deny\" {\nrole = aws_iam_role.agent.name\npolicy = " + denyAllHCL + "\n}\n",
		"role.json": `{"RoleName": "agent", "PolicyName": "pass", "PolicyDocument": ` + passRoleJSON + `}`,
	}))

	got := Check(inv)

	if len(got) != 1 || got[0].Role == nil || got[0].Role.Name != "agent" || got[0].Trust != "pod-identity" {
		t.Errorf("violations = %q, want one of the role agent", summaries(got))
	}
}

func TestLoad_AuditsAWSManagedPoliciesHoweverTheyAreAttached(t *testing.T) {
	role := func(body string) string {
		return strings.Replace(agentRoleHCL, `name               = "agent"`, `name = "agent"`+"\n"+body, 1)
	}
	resource := func(kind, body string) string {
		return agentRoleHCL + `resource "` + kind + `" "a" {` + "\n" + body + "\n}\n"
	}
	planned := func(resources string) string {
		return `{"planned_values": {"root_module": {"resources": [{"address": "aws_iam_role.agent", "type": "aws_iam_role", "values": {"name": "agent",
			"assume_role_policy": "{\"Statement\":{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"pods.eks.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}}"` + resources + `]}}}`
	}
	forms := map[string]func(arn string) (file, content string){
		"managed_policy_arns": func(arn string) (string, string) { return "main.tf", role(`managed_policy_arns = ["` + arn + `"]`) },
		"aws_iam_role_policy_attachment": func(arn string) (string, string) {
			return "main.tf", resource("aws_iam_role_policy_attachment", "role = aws_iam_role.agent.name\npolicy_arn = \""+arn+`"`)
		},
		"aws_iam_policy_attachment": func(arn string) (string, string) {
			return "main.tf", resource("aws_iam_policy_attachment", "roles = [aws_iam_role.agent.name]\npolicy_arn = \""+arn+`"`)
		},
		"aws_iam_role_policy_attachments_exclusive": func(arn string) (string, string) {
			return "main.tf", resource("aws_iam_role_policy_attachments_exclusive", "role_name = aws_iam_role.agent.name\npolicy_arns = [\""+arn+`"]`)
		},
		"plan, role": func(arn string) (string, string) {
			return "plan.json", planned(`, "managed_policy_arns": ["` + arn + `"]}}`)
		},
		"plan, attachment of a role": func(arn string) (string, string) {
			return "plan.json", planned(`}}, {"address": "a", "type": "aws_iam_role_policy_attachment", "values": {"role": "agent", "policy_arn": "` + arn + `"}}`)
		},
		"plan, attachment of a policy": func(arn string) (string, string) {
			return "plan.json", planned(`}}, {"address": "a", "type": "aws_iam_policy_attachment", "values": {"roles": ["agent"], "policy_arn": "` + arn + `"}}`)
		},
		"plan, exclusive attachments": func(arn string) (string, string) {
			return "plan.json", planned(`}}, {"address": "a", "type": "aws_iam_role_policy_attachments_exclusive", "values": {"role_name": "agent", "policy_arns": ["` + arn + `"]}}`)
		},
		"plan, attached twice": func(arn string) (string, string) {
			return "plan.json", planned(`, "managed_policy_arns": ["` + arn + `"]}}, {"address": "a", "type": "aws_iam_role_policy_attachment", "values": {"role": "agent", "policy_arn": "` + arn + `"}}`)
		},
		"account details": func(arn string) (string, string) {
			return "details.json", `{"RoleDetailList": [{"RoleName": "agent", "AssumeRolePolicyDocument": {"Statement": [` + openStatementJSON + `]},
				"AttachedManagedPolicies": [{"PolicyName": "x", "PolicyArn": "` + arn + `"}]}], "Policies": []}`
		},
	}
	both := createAssociation + "," + passRole
	for form, content := range forms {
		for arn, actions := range map[string]string{
			adminARN: both,
			"arn:aws-cn:iam::aws:policy/AdministratorAccess": both,
			"arn:aws:iam::aws:policy/IAMFullAccess":          passRole,
			"arn:aws:iam::aws:policy/PowerUserAccess":        createAssociation,
			otherARN: "",
			"arn:aws:iam::123456789012:policy/AdministratorAccess": "",
		} {
			t.Run(form+" "+arn, func(t *testing.T) {
				file, text := content(arn)
				inv := mustLoad(t, writeFiles(t, map[string]string{file: text}))

				want, warnings := []string{arn + ": " + actions + " (agent)"}, 0
				if actions == "" {
					want, warnings = []string{}, 1
				}
				if got := actionsByPolicy(Check(inv)); !reflect.DeepEqual(got, want) {
					t.Errorf("violations = %q, want %q", got, want)
				}
				if len(inv.Warnings) != warnings {
					t.Fatalf("warnings = %q, want %d", inv.Warnings, warnings)
				}
				if warnings == 1 && !strings.HasSuffix(inv.Warnings[0], "("+arn+") does not name a policy of this directory; not audited") {
					t.Errorf("warning = %q", inv.Warnings[0])
				}
			})
		}
	}
}

func TestLoad_JudgesAnAWSManagedPolicyByItsContent(t *testing.T) {
	tests := []struct {
		policy string
		want   string // actions, or "" when the policy gives none of the dangerous ones
	}{
		{"AmazonEKSClusterPolicy", ""},
		{"AmazonEKSWorkerNodePolicy", ""},
		{"AmazonEKS_CNI_Policy", ""},
		{"AmazonEC2ContainerRegistryReadOnly", ""},
		{"AmazonSSMManagedInstanceCore", ""},
		{"service-role/AmazonEBSCSIDriverPolicy", ""},
		{"ReadOnlyAccess", ""},
		{"AmazonEKSComputePolicy", passRole},
		{"AmazonCloudWatchRUMFullAccess", passRole},
	}
	for _, tt := range tests {
		t.Run(tt.policy, func(t *testing.T) {
			arn := "arn:aws:iam::aws:policy/" + tt.policy
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": strings.Replace(agentRoleHCL, "{\n", "{\nmanaged_policy_arns = [\""+arn+"\"]\n", 1)}))

			want := []string{}
			if tt.want != "" {
				want = []string{arn + ": " + tt.want + " (agent)"}
			}
			if got := actionsByPolicy(Check(inv)); !reflect.DeepEqual(got, want) {
				t.Errorf("violations = %q, want %q", got, want)
			}
			if len(inv.Warnings) != 0 {
				t.Errorf("warnings = %q, want none", inv.Warnings)
			}
		})
	}
}

func TestLoad_ResolvesAnAttachmentForEachLiteralPolicy(t *testing.T) {
	const worker, iamFull = "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy", "arn:aws:iam::aws:policy/IAMFullAccess"
	tests := []struct {
		name, forEach, policyARN string
		wantWarning              bool
	}{
		{"set, value", `toset(["` + worker + `", "` + iamFull + `"])`, "each.value", false},
		{"set, key", `toset(["` + worker + `", "` + iamFull + `"])`, "each.key", false},
		{"map, value", `{ worker = "` + worker + `", iam = "` + iamFull + `" }`, "each.value", false},
		{"map, key", `{ "` + worker + `" = 1, "` + iamFull + `" = 2 }`, "each.key", false},
		{"one entry is computed", `toset([var.arn, "` + iamFull + `"])`, "each.value", true},
		{"attribute of the value", `{ iam = { arn = "` + iamFull + `" } }`, "each.value.arn", true},
		{"computed", "var.arns", "each.value", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": agentRoleHCL + `
resource "aws_iam_role_policy_attachment" "a" {
  for_each   = ` + tt.forEach + `
  role       = aws_iam_role.agent.name
  policy_arn = ` + tt.policyARN + `
}`}))

			want := []string{iamFull + ": iam:PassRole (agent)"}
			if tt.name == "computed" || tt.name == "attribute of the value" {
				want = []string{}
			}
			if got := actionsByPolicy(Check(inv)); !reflect.DeepEqual(got, want) {
				t.Errorf("violations = %q, want %q", got, want)
			}
			if (len(inv.Warnings) != 0) != tt.wantWarning {
				t.Errorf("warnings = %q, want some: %t", inv.Warnings, tt.wantWarning)
			}
		})
	}
}

func TestLoad_AcceptsAnExclusiveAttachmentWithoutPolicies(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": agentRoleHCL + `
resource "aws_iam_role_policy_attachments_exclusive" "none" {
  role_name   = aws_iam_role.agent.name
  policy_arns = []
}`}))
	if got := Check(inv); len(got) != 0 || len(inv.Warnings) != 0 {
		t.Errorf("violations = %q, warnings = %q, want none", actionsByPolicy(got), inv.Warnings)
	}
}

func TestLoad_AuditsAManagedPolicyOfAnUnknownPartition(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": strings.Replace(agentRoleHCL, "{\n", "{\n"+
		`managed_policy_arns = ["arn:${data.aws_partition.current.partition}:iam::aws:policy/IAMFullAccess"]`+"\n", 1)}))

	if got := actionsByPolicy(Check(inv)); !reflect.DeepEqual(got, []string{"arn:*:iam::aws:policy/IAMFullAccess: iam:PassRole (agent)"}) {
		t.Errorf("violations = %q", got)
	}
}

func TestLoad_LinksAPolicyOfTheDirectoryHoweverItIsAttached(t *testing.T) {
	const policy = `resource "aws_iam_policy" "p" { policy = jsonencode({ Statement = { Effect = "Allow", Action = "iam:PassRole", Resource = "*" } }) }` + "\n"
	for name, attachment := range map[string]string{
		"managed_policy_arns": strings.Replace(agentRoleHCL, "{\n", "{\nmanaged_policy_arns = [aws_iam_policy.p.arn]\n", 1),
		"policy attachment":   agentRoleHCL + "resource \"aws_iam_policy_attachment\" \"a\" {\nroles = [aws_iam_role.agent.name]\npolicy_arn = aws_iam_policy.p.arn\n}",
		"exclusive":           agentRoleHCL + "resource \"aws_iam_role_policy_attachments_exclusive\" \"a\" {\nrole_name = aws_iam_role.agent.name\npolicy_arns = [aws_iam_policy.p.arn]\n}",
	} {
		t.Run(name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": policy + attachment}))

			if got := actionsByPolicy(Check(inv)); !reflect.DeepEqual(got, []string{"aws_iam_policy.p: iam:PassRole (agent)"}) || len(inv.Warnings) != 0 {
				t.Errorf("violations = %q, warnings = %q", got, inv.Warnings)
			}
		})
	}
}

func TestLoad_WarnsAboutAListOfPoliciesOrRolesThatTerraformComputes(t *testing.T) {
	attachment := func(kind, body string) string {
		return agentRoleHCL + `resource "` + kind + `" "a" {` + "\n" + body + "\n}\n"
	}
	for name, tt := range map[string]struct {
		terraform, warning string
		want               []string
	}{
		"managed_policy_arns": {strings.Replace(agentRoleHCL, "{\n", "{\nmanaged_policy_arns = var.arns\n", 1),
			"managed_policy_arns does not name a policy of this directory; not audited", []string{}},
		"policy_arns": {attachment("aws_iam_role_policy_attachments_exclusive", "role_name = \"agent\"\npolicy_arns = var.arns"),
			"policy_arns does not name a policy of this directory; not audited", []string{}},
		"roles": {attachment("aws_iam_policy_attachment", "roles = var.roles\npolicy_arn = \""+adminARN+`"`),
			"role is not statically resolvable to a role of this directory; its policy is audited as unattached",
			[]string{adminARN + ": " + createAssociation + "," + passRole + " (-)"}},
	} {
		t.Run(name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": tt.terraform}))

			if len(inv.Warnings) != 1 || !strings.HasSuffix(inv.Warnings[0], tt.warning) {
				t.Errorf("warnings = %q, want one that ends in %q", inv.Warnings, tt.warning)
			}
			if got := actionsByPolicy(Check(inv)); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("violations = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLoad_DoesNotWarnAboutAnAttachedPolicyThatTheInputContains(t *testing.T) {
	const arn = "arn:aws:iam::123456789012:policy/pass"
	for name, content := range map[string]string{
		"account details": `{"RoleDetailList": [{"RoleName": "agent", "AttachedManagedPolicies": [{"PolicyName": "pass", "PolicyArn": "` + arn + `"}]}],
			"Policies": [{"PolicyName": "pass", "Arn": "` + arn + `", "PolicyVersionList": [{"Document": ` + passRoleJSON + `}]}]}`,
		"plan": `{"planned_values": {"root_module": {"resources": [
			{"address": "a", "type": "aws_iam_role_policy_attachment", "values": {"role": "agent", "policy_arn": "` + arn + `"}},
			{"address": "p", "type": "aws_iam_policy", "values": {"name": "pass", "arn": "` + arn + `", "policy": ` + passRoleJSON + `}}]}}}`,
		"plan of a new policy": `{"planned_values": {"root_module": {"resources": [
			{"address": "a", "type": "aws_iam_role_policy_attachment", "values": {"role": "agent"}},
			{"address": "p", "type": "aws_iam_policy", "values": {"name": "pass", "policy": ` + passRoleJSON + `}}]}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"a.json": content}))

			if got := Check(inv); len(got) != 1 || len(inv.Warnings) != 0 {
				t.Errorf("violations = %q, warnings = %q, want one violation and no warning", summaries(got), inv.Warnings)
			}
		})
	}
}

func TestLoad_AuditsThePoliciesOfUsersAndGroups(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": `
resource "aws_iam_user_policy" "u" {
  user   = "agent"
  policy = jsonencode({ Statement = { Effect = "Allow", Action = "iam:PassRole", Resource = "*" } })
}
resource "aws_iam_group_policy" "g" {
  group  = "agents"
  policy = jsonencode({ Statement = { Effect = "Allow", Action = "iam:*", Resource = "*" } })
}`}))

	want := []string{"aws_iam_user_policy.u: iam:PassRole (-)", "aws_iam_group_policy.g: iam:PassRole (-)"}
	if got := actionsByPolicy(Check(inv)); !reflect.DeepEqual(got, want) || len(inv.Warnings) != 0 {
		t.Errorf("violations = %q, want %q; warnings = %q", got, want, inv.Warnings)
	}
}

func TestLoad_WarnsAboutTheIAMResourcesOfTheCloudControlProvider(t *testing.T) {
	for file, content := range map[string]string{
		"main.tf": `resource "awscc_iam_role" "agent" {}` + "\n" + `resource "awscc_iam_oidc_provider" "p" {}`,
		"plan.json": `{"planned_values": {"root_module": {"resources": [{"address": "awscc_iam_role.agent", "type": "awscc_iam_role", "values": {}},
			{"address": "awscc_iam_oidc_provider.p", "type": "awscc_iam_oidc_provider", "values": {}}]}}}`,
	} {
		inv := mustLoad(t, writeFiles(t, map[string]string{file: content}))

		if len(inv.Warnings) != 1 || !strings.HasSuffix(inv.Warnings[0], "awscc_iam_role.agent: awscc_iam_role is not supported; its policies are not audited completely") {
			t.Errorf("%s: warnings = %q", file, inv.Warnings)
		}
	}
}

// The command does not print the name of the role, so all that can be reported is the policy.
func TestLoad_AuditsTheOutputOfListAttachedRolePolicies(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{"attached.json": `{"AttachedPolicies": [
		{"PolicyName": "AdministratorAccess", "PolicyArn": "` + adminARN + `"}, {"PolicyName": "ReadOnlyAccess", "PolicyArn": "` + otherARN + `"}]}`}))
	if got, want := actionsByPolicy(Check(inv)), []string{adminARN + ": " + createAssociation + "," + passRole + " (-)"}; !reflect.DeepEqual(got, want) {
		t.Errorf("violations = %q, want %q", got, want)
	}
	if len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], otherARN) {
		t.Errorf("warnings = %q, want one about %s", inv.Warnings, otherARN)
	}
}
