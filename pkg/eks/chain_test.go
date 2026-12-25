package eks

import (
	"fmt"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	anyResource = `"*"`
	accountRoot = `{ AWS = "arn:aws:iam::123456789012:root" }`
)

// assumeHCL lets the role "agent", which every pod can get, assume resource.
func assumeHCL(resource string) string {
	return agentRoleHCL + `
resource "aws_iam_role_policy" "assume" {
  role   = aws_iam_role.agent.name
  policy = jsonencode({ Statement = { Effect = "Allow", Action = "sts:AssumeRole", Resource = ` + resource + ` } })
}
`
}

// powerfulHCL is a role that passes any role and trusts principal.
func powerfulHCL(principal, condition string) string {
	return `
resource "aws_iam_role" "power" {
  name               = "power"
  path               = "/team/"
  assume_role_policy = jsonencode({ Statement = { Effect = "Allow", Action = "sts:AssumeRole", Principal = ` + principal + `, Condition = ` + condition + ` } })
}
resource "aws_iam_role_policy" "power" {
  role   = aws_iam_role.power.name
  policy = jsonencode({ Statement = { Effect = "Allow", Action = "iam:PassRole", Resource = "*" } })
}
`
}

// chainSummaries is "role <- via: policy" for every violation.
func chainSummaries(violations []Violation) []string {
	out := make([]string, 0, len(violations))
	for i := range violations {
		via := make([]string, 0, len(violations[i].Via))
		for _, role := range violations[i].Via {
			via = append(via, role.Name)
		}
		out = append(out, fmt.Sprintf("%s <- %s: %s", violations[i].Role.Name, strings.Join(via, ", "), violations[i].Policy))
	}
	return out
}

func TestCheck_FollowsAssumeRoleToTheNextRole(t *testing.T) {
	const none = "{}"
	tests := []struct {
		name, resource, principal, condition string
		isFollowed                           bool
	}{
		{"any role, trusted by the account", anyResource, accountRoot, none, true},
		{"account by its number", anyResource, `{ AWS = "123456789012" }`, none, true},
		{"by reference", "aws_iam_role.power.arn", accountRoot, none, true},
		{"by ARN", `"arn:aws:iam::123456789012:role/team/power"`, accountRoot, none, true},
		{"by ARN of a computed account", `"arn:aws:iam::${var.account}:role/team/power"`, accountRoot, none, true},
		{"by the name of a reference", `"arn:aws:iam::123456789012:role/team/${aws_iam_role.power.name}"`, accountRoot, none, true},
		{"by pattern", `"arn:aws:iam::*:role/team/*"`, accountRoot, none, true},
		{"shortened ARN", `"arn:aws:iam::*"`, accountRoot, none, true},
		{"part of the word role", `"arn:aws:iam::123456789012:ro*"`, accountRoot, none, true},
		{"all of the account", `"arn:aws:iam::123456789012:*"`, accountRoot, none, true},
		{"account is computed", anyResource, `{ AWS = "arn:aws:iam::${var.account}:root" }`, none, true},
		{"trusts the role by reference", `"arn:aws:iam::123456789012:role/nobody"`, `{ AWS = aws_iam_role.agent.arn }`, none, true},
		{"trusts the role by ARN", `"arn:aws:iam::123456789012:role/nobody"`, `{ AWS = ["arn:aws:iam::123456789012:role/agent"] }`, none, true},
		{"trusts the session of the role", `"arn:aws:iam::123456789012:role/nobody"`, `{ AWS = "arn:aws:sts::123456789012:assumed-role/agent/eks" }`, none, true},
		{"condition that pins nothing", anyResource, accountRoot, `{ StringEquals = { "sts:ExternalId" = "x" } }`, true},
		{"tags that the caller chooses", anyResource, accountRoot,
			`{ StringEquals = { "aws:RequestTag/kubernetes-namespace" = "a", "aws:RequestTag/eks-cluster-name" = "c" } }`, true},

		{"another role", `"arn:aws:iam::123456789012:role/team/other"`, accountRoot, none, false},
		{"another path", `"arn:aws:iam::123456789012:role/power"`, accountRoot, none, false},
		{"another pattern", `"arn:aws:iam::123456789012:role/deploy-*"`, accountRoot, none, false},
		{"trusts another role only", anyResource, `{ AWS = "arn:aws:iam::123456789012:role/admin" }`, none, false},
		{"trusts a service only", anyResource, `{ Service = "lambda.amazonaws.com" }`, none, false},
		{"trust policy pinned by the tags of the session", anyResource, accountRoot,
			`{ StringEquals = { "aws:PrincipalTag/kubernetes-namespace" = "a", "aws:PrincipalTag/eks-cluster-name" = "c" } }`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": assumeHCL(tt.resource) + powerfulHCL(tt.principal, tt.condition)}))

			want := []string{}
			if tt.isFollowed {
				want = []string{"power <- agent: aws_iam_role_policy.power"}
			}
			if got := chainSummaries(Check(inv)); !reflect.DeepEqual(got, want) {
				t.Errorf("violations = %q, want %q", got, want)
			}
		})
	}
}

func TestCheck_DoesNotFollowAssumeRoleFrom(t *testing.T) {
	power := powerfulHCL(accountRoot, "{}")
	pinnedTrust := strings.Replace(assumeHCL(anyResource), `{ Service = "pods.eks.amazonaws.com" }`,
		`{ Service = "pods.eks.amazonaws.com" }, Condition = { StringEquals = { "aws:RequestTag/kubernetes-namespace" = "a", "aws:RequestTag/eks-cluster-name" = "c" } }`, 1)
	for name, terraform := range map[string]string{
		"a role that no pod can get":    strings.Replace(assumeHCL(anyResource), "pods.eks", "lambda", 1) + power,
		"a role that is pinned itself":  pinnedTrust + power,
		"a role without the permission": agentRoleHCL + power,
		"a role that the document stops": agentRoleHCL + `
resource "aws_iam_role_policy" "assume" {
  role   = aws_iam_role.agent.name
  policy = jsonencode({ Statement = [{ Effect = "Deny", Action = "sts:*", Resource = "*" }, { Effect = "Allow", Action = "sts:AssumeRole", Resource = "*" }] })
}` + power,
		"a statement that pins the tags": strings.Replace(assumeHCL(anyResource), `Resource = "*"`,
			`Resource = "*", Condition = { StringEquals = { "aws:PrincipalTag/kubernetes-namespace" = "a", "aws:PrincipalTag/eks-cluster-name" = "c" } }`, 1) + power,
	} {
		t.Run(name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": terraform}))

			if got := chainSummaries(Check(inv)); len(got) != 0 {
				t.Errorf("violations = %q, want none", got)
			}
		})
	}
}

func TestCheck_FollowsAssumeRoleOverSeveralRolesAndThroughACycle(t *testing.T) {
	middle := `
resource "aws_iam_role" "middle" {
  name               = "middle"
  assume_role_policy = jsonencode({ Statement = { Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = [aws_iam_role.agent.arn, aws_iam_role.power.arn] } } })
}
`
	inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": agentRoleHCL + middle + powerfulHCL("{ AWS = aws_iam_role.middle.arn }", "{}")}))

	if got, want := chainSummaries(Check(inv)), []string{"power <- agent, middle: aws_iam_role_policy.power"}; !reflect.DeepEqual(got, want) {
		t.Errorf("violations = %q, want %q", got, want)
	}
}

func TestCheck_FollowsReferencesInPolicyDocumentDataSources(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": agentRoleHCL + `
data "aws_iam_policy_document" "assume" {
  statement {
    actions   = ["sts:AssumeRole"]
    resources = [aws_iam_role.power[0].arn]
  }
}
resource "aws_iam_role_policy" "assume" {
  role   = aws_iam_role.agent.name
  policy = data.aws_iam_policy_document.assume.json
}
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
}
resource "aws_iam_role" "power" {
  count              = 1
  name               = "${var.prefix}-power"
  assume_role_policy = data.aws_iam_policy_document.trust.json
  inline_policy {
    policy = jsonencode({ Statement = { Effect = "Allow", Action = "iam:PassRole", Resource = "*" } })
  }
}
`}))
	got := Check(inv)
	if len(got) != 1 || got[0].Role.Address != "aws_iam_role.power" || len(got[0].Via) != 1 {
		t.Errorf("violations = %q, want one of aws_iam_role.power", chainSummaries(got))
	}
	if len(inv.Warnings) != 0 {
		t.Errorf("warnings = %q, want none", inv.Warnings)
	}
}

func TestCheck_FollowsAnARNToARoleOfAnotherDirectory(t *testing.T) {
	const agentARN = `{ AWS = "arn:aws:iam::123456789012:role/agent" }`
	inv := mustLoad(t, writeFiles(t, map[string]string{
		"cluster/main.tf": agentRoleHCL,
		"account/main.tf": powerfulHCL(agentARN, "{}"),
	}))
	if got, want := chainSummaries(Check(inv)), []string{"power <- agent: aws_iam_role_policy.power"}; !reflect.DeepEqual(got, want) {
		t.Errorf("violations = %q, want %q", got, want)
	}

	// The role of the same directory is meant when there is one, and a reference never leaves its directory.
	pinned := strings.Replace(agentRoleHCL, "pods.eks", "lambda", 1)
	for _, principal := range []string{agentARN, "{ AWS = aws_iam_role.agent.arn }"} {
		inv = mustLoad(t, writeFiles(t, map[string]string{
			"cluster/main.tf": agentRoleHCL,
			"account/main.tf": pinned + powerfulHCL(principal, "{}"),
		}))
		if got := chainSummaries(Check(inv)); len(got) != 0 {
			t.Errorf("%s: violations = %q, want none", principal, got)
		}
	}
}

func TestLoad_WarnsAboutARoleThatCannotBeFollowed(t *testing.T) {
	tests := []struct{ name, resource, want string }{
		{"not in the files", `"arn:aws:iam::210987654321:role/deployer"`,
			`role "agent" may assume arn:aws:iam::210987654321:role/deployer, which --iam-dir does not contain by that name; not followed`},
		{"computed", "var.target", `role "agent" may assume a role that is only known at plan time; not followed`},
		{"any role", anyResource, ""},
		{"in the files", "aws_iam_role.power.arn", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": assumeHCL(tt.resource) + powerfulHCL(accountRoot, "{}")}))

			if tt.want == "" {
				if len(inv.Warnings) != 0 {
					t.Errorf("warnings = %q, want none", inv.Warnings)
				}
				return
			}
			if len(inv.Warnings) != 1 || !strings.HasSuffix(inv.Warnings[0], tt.want) {
				t.Errorf("warnings = %q, want one that ends in %q", inv.Warnings, tt.want)
			}
		})
	}
}

// AG009 asks what a hijacked agent can do, so it does not matter that only that agent gets the first or the next role.
func TestCheckAdmin_FollowsAssumeRoleThroughPinnedPolicies(t *testing.T) {
	const tags = `{ StringEquals = { "aws:%[1]sTag/kubernetes-namespace" = "a", "aws:%[1]sTag/eks-cluster-name" = "c" } }`
	byPrincipal, byRequest := fmt.Sprintf(tags, "Principal"), fmt.Sprintf(tags, "Request")
	admin := func(condition string) string {
		return strings.Replace(powerfulHCL(accountRoot, condition), "iam:PassRole", "iam:*", 1)
	}
	pinnedPolicy := strings.Replace(assumeHCL(anyResource), `Resource = "*"`, `Resource = "*", Condition = `+byPrincipal, 1)
	pinnedRole := strings.Replace(assumeHCL(anyResource), `"pods.eks.amazonaws.com" }`, `"pods.eks.amazonaws.com" }, Condition = `+byRequest, 1)
	followed := []string{"power <- : aws_iam_role_policy.power", "power <- agent: aws_iam_role_policy.power"}
	for name, tt := range map[string]struct {
		terraform string
		want      []string
	}{
		"nothing pinned":          {assumeHCL(anyResource) + admin("{}"), followed},
		"first role pinned":       {pinnedRole + admin("{}"), followed},
		"policy of it pinned":     {pinnedPolicy + admin("{}"), followed},
		"next role pinned":        {assumeHCL(anyResource) + admin(byPrincipal), followed},
		"no pod gets the first":   {strings.Replace(assumeHCL(anyResource), "pods.eks", "lambda", 1) + admin("{}"), followed[:1]},
		"first has no permission": {agentRoleHCL + admin("{}"), followed[:1]},
	} {
		t.Run(name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": tt.terraform}))
			if got := chainSummaries(CheckAdmin(inv)); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("violations = %q, want %q", got, tt.want)
			}
		})
	}
}

// In the output of "aws iam get-account-authorization-details" these policies are not inside of the role.
func TestCheck_FollowsAssumeRoleThroughCustomerManagedPolicies(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{"details.json": `{"RoleDetailList": [
		{"RoleName": "agent", "Path": "/", "AssumeRolePolicyDocument": {"Statement": [` + openStatementJSON + `]},
		 "AttachedManagedPolicies": [{"PolicyName": "assume", "PolicyArn": "arn:aws:iam::1:policy/assume"}]},
		{"RoleName": "power", "Path": "/", "AssumeRolePolicyDocument": {"Statement": {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": "arn:aws:iam::1:root"}}},
		 "AttachedManagedPolicies": [{"PolicyName": "pass", "PolicyArn": "arn:aws:iam::1:policy/pass"}]}],
		"Policies": [
		{"PolicyName": "assume", "Arn": "arn:aws:iam::1:policy/assume", "PolicyVersionList": [{"IsDefaultVersion": true,
		 "Document": {"Statement": {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::1:role/power"}}}]},
		{"PolicyName": "pass", "Arn": "arn:aws:iam::1:policy/pass", "PolicyVersionList": [{"IsDefaultVersion": true, "Document": ` + passRoleJSON + `}]}]}`}))

	var got []Violation
	for _, v := range Check(inv) {
		if v.Role != nil {
			got = append(got, v)
		}
	}
	if len(got) != 1 || got[0].Role.Name != "power" || len(got[0].Via) != 1 || got[0].Via[0].Name != "agent" {
		t.Errorf("violations = %+v, want one of power through agent", got)
	}
}

func TestLoad_FollowsOnlyWhatCanBeARole(t *testing.T) {
	for _, resource := range []string{
		`["arn:aws:s3:::bucket", "arn:aws:s3:::bucket/*", "arn:aws:kms:eu-west-1:123456789012:key/abc"]`,
		`"arn:aws:iam::123456789012:user/*"`,
		`"arn:aws:s3:::bucket/${aws_iam_role.power.name}"`,
	} {
		t.Run(resource, func(t *testing.T) {
			terraform := strings.Replace(assumeHCL(resource), `Action = "sts:AssumeRole", Resource`, `Action = "*", Resource`, 1)
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": terraform + powerfulHCL(accountRoot, "{}")}))

			for _, got := range chainSummaries(Check(inv)) {
				if strings.HasPrefix(got, "power") {
					t.Errorf("violation = %q, want none for power", got)
				}
			}
			if len(inv.Warnings) != 0 {
				t.Errorf("warnings = %q, want none", inv.Warnings)
			}
		})
	}
}

// AWS shows the ID of a role in the trust policy of another one for a while after the role was made, and Terraform keeps it in
// its state.
func TestCheck_FollowsAssumeRoleIfTheTrustPolicyHasTheIDOfTheRole(t *testing.T) {
	const id, other = "AROAEXAMPLEEXAMPLE001", "AROAEXAMPLEEXAMPLE002"
	trust := func(id string) string {
		return `{"Statement": {"Effect": "Allow", "Action": ["sts:AssumeRole", "sts:TagSession"], "Principal": {"AWS": "` + id + `"}}}`
	}
	const open, pass = `{"Statement": [` + openStatementJSON + `]}`, `{"Statement": {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}}`
	details := func(trusted string) string {
		return `{"RoleDetailList": [
			{"RoleName": "agent", "RoleId": "` + id + `", "AssumeRolePolicyDocument": ` + open + `},
			{"RoleName": "power", "RoleId": "` + other + `", "AssumeRolePolicyDocument": ` + trust(trusted) + `, "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": ` + pass + `}]}]}`
	}
	state := func(trusted string) string {
		return `{"values": {"root_module": {"resources": [
			{"address": "aws_iam_role.agent", "type": "aws_iam_role", "values": {"name": "agent", "unique_id": "` + id + `", "assume_role_policy": ` + strconv.Quote(open) + `}},
			{"address": "aws_iam_role.power", "type": "aws_iam_role", "values": {"name": "power", "unique_id": "` + other + `", "assume_role_policy": ` + strconv.Quote(trust(trusted)) + `}},
			{"address": "aws_iam_role_policy.power", "type": "aws_iam_role_policy", "values": {"role": "power", "policy": ` + strconv.Quote(pass) + `}}]}}}`
	}
	for _, tt := range []struct {
		name, file string
		want       int
	}{
		{"account details", details(id), 1},
		{"account details, of a deleted role", details("AROAEXAMPLEEXAMPLE003"), 0},
		{"state", state(id), 1},
		{"state, of a deleted role", state("AROAEXAMPLEEXAMPLE003"), 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := chainSummaries(Check(mustLoad(t, writeFiles(t, map[string]string{"roles.json": tt.file}))))
			if len(got) != tt.want || tt.want == 1 && !strings.HasPrefix(got[0], "power <- agent: ") {
				t.Errorf("violations = %q, want %d of power through agent", got, tt.want)
			}
		})
	}
}

// An account can have thousands of roles. Looking at every pair of them would take minutes.
func TestCheck_FollowsAssumeRoleInALargeAccount(t *testing.T) {
	const count = 20000
	source := Source{File: "account.json", Line: 1}
	trust := func(principalType, principal string) *Document {
		return &Document{Statements: []Statement{{
			Effect: "Allow", Actions: []string{"sts:AssumeRole"}, Principals: map[string][]string{principalType: {principal}}, Source: source,
		}}}
	}
	allow := func(action string) []*Document {
		return []*Document{{Name: action, Statements: []Statement{{Effect: "Allow", Actions: []string{action}, Resources: []string{"*"}, Source: source}}}}
	}
	inv := &Inventory{Roles: []*Role{{Name: "agent", Path: "/", Trust: trust("Service", podIdentityPrincipal), Policies: allow(assumeRole), Source: source}}}
	for i := range count {
		inv.Roles = append(inv.Roles, &Role{Name: fmt.Sprintf("role-%d", i), Path: "/", Trust: trust("AWS", "arn:aws:iam::123456789012:root"), Source: source})
	}
	inv.Roles[count].Policies = allow("iam:PassRole")

	start := time.Now()
	got := Check(inv)
	if want := []string{fmt.Sprintf("role-%d <- agent: iam:PassRole", count-1)}; !reflect.DeepEqual(chainSummaries(got), want) {
		t.Errorf("violations = %q, want %q", chainSummaries(got), want)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %s", took)
	}
}

// Terraform merges conditions with the same operator and key, so the unknown one could add a namespace.
func TestCheck_DoesNotTrustAPinNextToAnUnknownCondition(t *testing.T) {
	trust := `
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.agent.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalTag/kubernetes-namespace"
      values   = ["a"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalTag/eks-cluster-name"
      values   = ["c"]
    }
    DYNAMIC
  }
}
resource "aws_iam_role" "power" {
  name               = "power"
  assume_role_policy = data.aws_iam_policy_document.trust.json
  inline_policy {
    policy = jsonencode({ Statement = { Effect = "Allow", Action = "iam:PassRole", Resource = "*" } })
  }
}
`
	for dynamic, want := range map[string]int{
		"": 0,
		`dynamic "condition" {
      for_each = var.conditions
      content {
        test     = condition.value.test
        variable = condition.value.variable
        values   = condition.value.values
      }
    }`: 1,
	} {
		inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": agentRoleHCL + strings.Replace(trust, "DYNAMIC", dynamic, 1)}))
		got := 0
		for _, v := range Check(inv) {
			if len(v.Via) > 0 {
				got++
			}
		}
		if got != want {
			t.Errorf("with %q: %d violations through agent, want %d", dynamic, got, want)
		}
	}
}

func TestLoad_WarnsAboutAPowerfulRoleThatTrustsAnUnknownPrincipal(t *testing.T) {
	const want = `role "power" trusts an AWS principal that is only known at plan time; which roles lead to it is not known`
	harmless := strings.Replace(powerfulHCL("{ AWS = var.trusted }", "{}"), "iam:PassRole", "s3:GetObject", 1)
	for name, tt := range map[string]struct {
		terraform string
		isWarned  bool
	}{
		"reference":                {agentRoleHCL + powerfulHCL("{ AWS = module.agent.role_arn }", "{}"), true},
		"part of the name":         {agentRoleHCL + powerfulHCL(`{ AWS = "arn:aws:iam::123456789012:role/${var.name}" }`, "{}"), true},
		"administrator":            {agentRoleHCL + strings.Replace(powerfulHCL("{ AWS = var.trusted }", "{}"), "iam:PassRole", "iam:PutRolePolicy", 1), true},
		"leads to other roles":     {agentRoleHCL + strings.Replace(powerfulHCL("{ AWS = var.trusted }", "{}"), "iam:PassRole", "sts:AssumeRole", 1), true},
		"account of unknown id":    {agentRoleHCL + powerfulHCL(`{ AWS = "arn:aws:iam::${var.account}:root" }`, "{}"), false},
		"reference to a role here": {agentRoleHCL + powerfulHCL("{ AWS = aws_iam_role.agent.arn }", "{}"), false},
		"followed from a policy":   {assumeHCL(anyResource) + powerfulHCL("{ AWS = var.trusted }", "{}"), false},
		"role without power":       {agentRoleHCL + harmless, false},
	} {
		t.Run(name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": tt.terraform}))
			if !tt.isWarned {
				if len(inv.Warnings) != 0 {
					t.Errorf("warnings = %q, want none", inv.Warnings)
				}
				return
			}
			if len(inv.Warnings) != 1 || !strings.HasSuffix(inv.Warnings[0], want) {
				t.Errorf("warnings = %q, want one that ends in %q", inv.Warnings, want)
			}
		})
	}
}

// Which role a name means is not always known. Then a role with power must not pass in silence.
func TestLoad_WarnsWhenAnotherRoleCouldBeMeant(t *testing.T) {
	const (
		toAdmin   = `"arn:aws:iam::222222222222:role/team/power"`
		byAgent   = `{ AWS = "arn:aws:iam::123456789012:role/agent" }`
		byDev     = `{ AWS = "arn:aws:iam::123456789012:role/dev-agent" }`
		ofSession = `{ AWS = "arn:aws:sts::123456789012:assumed-role/dev-agent/eks" }`
		other     = `could be role "agent" of another directory`
	)
	power := powerfulHCL(accountRoot, "{}")
	harmless := strings.Replace(power, "iam:PassRole", "s3:GetObject", 1)
	noPod := strings.Replace(agentRoleHCL, "pods.eks", "lambda", 1)
	named := func(name string) string {
		return strings.Replace(agentRoleHCL, `"agent"
`, name+"\n", 1)
	}
	for name, tt := range map[string]struct {
		files map[string]string
		want  string
	}{
		"target of another account": {map[string]string{"a/main.tf": assumeHCL(toAdmin) + harmless, "b/main.tf": power}, `could be role "power" of another directory`},
		"caller of another account": {map[string]string{"a/main.tf": agentRoleHCL, "b/main.tf": noPod + powerfulHCL(byAgent, "{}")}, other},
		"caller with a computed name": {map[string]string{"main.tf": named(`"${var.env}-agent"`) + powerfulHCL(byDev, "{}")},
			`could be role "aws_iam_role.agent", whose name is only known at plan time`},
		"session of a computed name": {map[string]string{"main.tf": named(`"${var.env}-agent"`) + powerfulHCL(ofSession, "{}")},
			`could be role "aws_iam_role.agent", whose name is only known at plan time`},
		"caller with a name prefix": {map[string]string{"main.tf": strings.Replace(named(`"dev-"`), "name  ", "name_prefix  ", 1) + powerfulHCL(byDev, "{}")},
			`could be role "aws_iam_role.agent", whose name is only known at plan time`},
		"target with a computed name next to a match": {map[string]string{"main.tf": assumeHCL(`"arn:aws:iam::123456789012:role/team/po*"`) + harmless +
			strings.NewReplacer(`"aws_iam_role" "power"`, `"aws_iam_role" "second"`, `"aws_iam_role_policy" "power"`, `"aws_iam_role_policy" "second"`,
				"aws_iam_role.power", "aws_iam_role.second", `= "power"`, `= "${var.env}-power"`).Replace(power)},
			`could be role "aws_iam_role.second", whose name is only known at plan time`},

		"computed name that does not fit": {map[string]string{"main.tf": named(`"${var.env}-web"`) + powerfulHCL(byDev, "{}")}, ""},
		"the other target is harmless":    {map[string]string{"a/main.tf": assumeHCL(toAdmin) + harmless, "b/main.tf": harmless}, ""},
		"the same in every environment":   {map[string]string{"a/main.tf": assumeHCL(toAdmin) + power, "b/main.tf": assumeHCL(toAdmin) + power}, ""},
		"account is the own one":          {map[string]string{"a/main.tf": assumeHCL(`"arn:aws:iam::${var.account}:role/team/power"`) + harmless, "b/main.tf": power}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, tt.files))
			if tt.want == "" {
				if len(inv.Warnings) != 0 {
					t.Errorf("warnings = %q, want none", inv.Warnings)
				}
				return
			}
			if len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], tt.want) {
				t.Errorf("warnings = %q, want one with %q", inv.Warnings, tt.want)
			}
		})
	}
}

// The output of "aws iam" says which account a role is in.
func TestCheck_FollowsARNsToTheRoleOfTheirAccount(t *testing.T) {
	account := func(id, policy string) string {
		return `{"RoleDetailList": [
		{"RoleName": "agent", "Path": "/", "Arn": "arn:aws:iam::` + id + `:role/agent", "AssumeRolePolicyDocument": {"Statement": [` + openStatementJSON + `]},
		 "RolePolicyList": [{"PolicyName": "a", "PolicyDocument": {"Statement": {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::222222222222:role/power"}}}]},
		{"RoleName": "power", "Path": "/", "Arn": "arn:aws:iam::` + id + `:role/power", "AssumeRolePolicyDocument": {"Statement": {"Effect": "Allow", "Action": "sts:AssumeRole",
		 "Principal": {"AWS": "arn:aws:iam::111111111111:root"}}}, "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": ` + policy + `}]}]}`
	}
	const harmless = `{"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}`
	for name, tt := range map[string]struct {
		first, second string
		want          int
	}{
		"power in the account of the ARN": {harmless, passRoleJSON, 2}, // through the agent of either account: the trust of a root is not compared
		"power in another account":        {passRoleJSON, harmless, 0},
	} {
		t.Run(name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"a/a.json": account("111111111111", tt.first), "b/b.json": account("222222222222", tt.second)}))
			if got := Check(inv); len(got) != tt.want || len(inv.Warnings) != 0 {
				t.Errorf("violations = %q, warnings = %q, want %d and none", chainSummaries(got), inv.Warnings, tt.want)
			}
		})
	}
}

// Work for every pair of an agent and a role must stay small. The memory measures it: unlike the time, it does not
// depend on what else the computer does.
func TestChecks_DoLittleForEveryPairOfAgentAndRole(t *testing.T) {
	const agents, others, maxBytesPerPair = 300, 3000, 800
	source := Source{File: "account.json", Line: 1}
	inv := &Inventory{}
	add := func(name, principalType, principal, action string) {
		trust := Statement{Effect: "Allow", Actions: []string{assumeRole}, Principals: map[string][]string{principalType: {principal}}, Source: source}
		inv.Roles = append(inv.Roles, &Role{Name: name, Path: "/", Source: source, Trust: &Document{Statements: []Statement{trust}},
			Policies: []*Document{{Statements: []Statement{{Effect: "Allow", Actions: []string{action}, Resources: []string{"*"}, Source: source}}}}})
	}
	for i := range agents {
		add(fmt.Sprintf("agent-%d", i), "Service", podIdentityPrincipal, assumeRole)
	}
	for i := range others {
		add(fmt.Sprintf("other-%d", i), "AWS", "arn:aws:iam::123456789012:root", "s3:GetObject")
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if got := len(Check(inv)) + len(CheckAdmin(inv)); got != 0 {
		t.Errorf("%d violations, want none", got)
	}
	inv.warnUnfollowed()
	runtime.ReadMemStats(&after)
	if got := (after.TotalAlloc - before.TotalAlloc) / (agents * others); got > maxBytesPerPair {
		t.Errorf("%d bytes for every pair, want at most %d", got, maxBytesPerPair)
	}
}

func TestCheck_FollowsAssumeRoleInJSON(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{"details.json": `{"RoleDetailList": [
		{"RoleName": "agent", "Path": "/", "AssumeRolePolicyDocument": {"Statement": [` + openStatementJSON + `]},
		 "RolePolicyList": [{"PolicyName": "assume", "PolicyDocument": {"Statement": {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::1:role/team/power"}}}]},
		{"RoleName": "power", "Path": "/team/", "AssumeRolePolicyDocument": {"Statement": {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": "arn:aws:iam::1:root"}}},
		 "RolePolicyList": [{"PolicyName": "pass", "PolicyDocument": ` + passRoleJSON + `}]}]}`}))

	got := Check(inv)
	if len(got) != 1 || got[0].Role.Name != "power" || len(got[0].Via) != 1 || got[0].Via[0].Name != "agent" {
		t.Errorf("violations = %q", chainSummaries(got))
	}
	if len(inv.Warnings) != 0 {
		t.Errorf("warnings = %q, want none", inv.Warnings)
	}
}
