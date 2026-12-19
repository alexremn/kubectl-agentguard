package eks

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// adminActions returns the actions that CheckAdmin reports for a role named agent with one policy of the statements.
func adminActions(statements ...Statement) []string {
	role := &Role{Name: "agent", Policies: []*Document{{Name: "policy", Statements: statements}}}
	var got []string
	violations := CheckAdmin(&Inventory{Roles: []*Role{role}})
	for i := range violations {
		got = append(got, violations[i].Actions...)
	}
	return got
}

func on(s Statement, resources ...string) Statement {
	return with(s, func(s *Statement) { s.Resources = resources })
}

func TestCheckAdmin_ReportsActionsThatLeadToAdministratorAccess(t *testing.T) {
	const everyRole = "arn:aws:iam::123456789012:role/*"
	access := []string{"eks:AssociateAccessPolicy", "eks:CreateAccessEntry", "eks:UpdateAccessEntry"}
	tests := []struct {
		name       string
		statements []Statement
		want       []string
	}{
		{"everything", []Statement{allow("*")}, []string{"*"}},
		{"all of IAM", []Statement{allow("iam:*")}, []string{"iam:*"}},
		{"a prefix", []Statement{allow("iam:Attach*", "s3:*")}, []string{"iam:Attach*"}},
		{"another case", []Statement{allow("IAM:putrolepolicy")}, []string{"IAM:putrolepolicy"}},
		{"NotAction lists what it leaves in", []Statement{{Effect: "Allow", NotActions: []string{"iam:*"}, Resources: []string{"*"}}}, access},
		{"NotAction of all of them", []Statement{{Effect: "Allow", NotActions: []string{"iam:*", "eks:*"}, Resources: []string{"*"}}}, nil},
		{"data access", []Statement{allow("s3:*", "secretsmanager:*", "rds:*")}, nil},
		{"reading IAM", []Statement{allow("iam:Get*", "iam:List*", "eks:Describe*")}, nil},
		{"a narrow iam:PassRole", []Statement{allow(passRole, createAssociation)}, nil},

		{"every role", []Statement{on(allow("iam:AttachRolePolicy"), everyRole)}, []string{"iam:AttachRolePolicy"}},
		{"every role of every account", []Statement{on(allow("iam:AttachRolePolicy"), "arn:aws:iam::*")}, []string{"iam:AttachRolePolicy"}},
		{"everything in IAM", []Statement{on(allow("iam:CreateAccessKey"), "arn:aws:iam::123456789012:*")}, []string{"iam:CreateAccessKey"}},
		{"NotResource", []Statement{on(allow("iam:PutUserPolicy"), []string{}...)}, []string{"iam:PutUserPolicy"}},
		{"one role", []Statement{on(allow("iam:AttachRolePolicy"), "arn:aws:iam::123456789012:role/app")}, nil},
		{"roles with a prefix or path", []Statement{on(allow("iam:AttachRolePolicy"), "arn:aws:iam::123456789012:role/app-*", "arn:aws:iam::123456789012:role/app/*")}, nil},
		{"every object of another type", []Statement{on(allow("iam:AttachRolePolicy"), "arn:aws:iam::123456789012:policy/*")}, nil},
		{"every object of another service", []Statement{on(allow("*"), "arn:aws:s3:::*")}, nil},
		{"every role, written otherwise", []Statement{on(allow("iam:UpdateAssumeRolePolicy"), "arn:aws:iam::123456789012:role/?*")}, []string{"iam:UpdateAssumeRolePolicy"}},
		{"every role by *?", []Statement{on(allow("iam:UpdateAssumeRolePolicy"), "arn:aws:iam::123456789012:role/*?")}, []string{"iam:UpdateAssumeRolePolicy"}},
		{"everything by *?", []Statement{on(allow("iam:UpdateAssumeRolePolicy"), "*?")}, []string{"iam:UpdateAssumeRolePolicy"}},
		{"everything in IAM by *?", []Statement{on(allow("iam:UpdateAssumeRolePolicy"), "arn:aws:iam::123456789012:*?")}, []string{"iam:UpdateAssumeRolePolicy"}},
		{"an incomplete ARN, which AWS completes with wildcards", []Statement{on(allow("iam:UpdateAssumeRolePolicy"), "arn:aws:iam")}, []string{"iam:UpdateAssumeRolePolicy"}},
		{"an incomplete ARN of another service", []Statement{on(allow("iam:UpdateAssumeRolePolicy"), "arn:aws:s3")}, nil},
		{"one role by ?", []Statement{on(allow("iam:UpdateAssumeRolePolicy"), "arn:aws:iam::123456789012:role/app-?")}, nil},
		{"a narrow and an open Resource", []Statement{on(allow("iam:UpdateAssumeRolePolicy"), "arn:aws:iam::123456789012:role/app", everyRole)}, []string{"iam:UpdateAssumeRolePolicy"}},
		{"its own role", []Statement{on(allow("iam:PutRolePolicy"), "arn:aws:iam::123456789012:role/agent")}, []string{"iam:PutRolePolicy"}},
		{"its own role, with a path", []Statement{on(allow("iam:AttachRolePolicy"), "arn:aws:iam::123456789012:role/team/agent")}, []string{"iam:AttachRolePolicy"}},
		{"its own role by a prefix", []Statement{on(allow("iam:AttachRolePolicy"), "arn:aws:iam::123456789012:role/ag*")}, []string{"iam:AttachRolePolicy"}},
		{"its own role by a path and a prefix", []Statement{on(allow("iam:AttachRolePolicy"), "arn:aws:iam::123456789012:role/team/ag*")}, []string{"iam:AttachRolePolicy"}},
		{"access entries of one cluster", []Statement{on(allow("eks:CreateAccessEntry"), "arn:aws:eks:eu-west-1:123456789012:cluster/prod")}, []string{"eks:CreateAccessEntry"}},

		{"access entries by a wildcard", []Statement{on(allow("eks:*"), "arn:aws:eks:*:*:access-entry/*")}, []string{"eks:*"}},
		{"another object of a cluster", []Statement{on(allow("eks:*"), "arn:aws:eks:*:*:nodegroup/*")}, nil},

		{"Deny in the same document", []Statement{allow("*"), deny("iam:*", "eks:*")}, nil},
		{"Deny of one action", []Statement{allow("iam:PutRolePolicy", "iam:PutUserPolicy"), deny("iam:PutRolePolicy")}, []string{"iam:PutUserPolicy"}},
		{"Deny on one role", []Statement{allow("iam:PutRolePolicy"), on(deny("iam:PutRolePolicy"), "arn:aws:iam::123456789012:role/admin")}, []string{"iam:PutRolePolicy"}},
		{"Deny of another action", []Statement{allow("iam:PutRolePolicy"), deny("iam:AttachRolePolicy", "iam:PutUserPolicy")}, []string{"iam:PutRolePolicy"}},
		{"Deny in another case and by a wildcard", []Statement{allow("iam:PutRolePolicy"), deny("IAM:put*")}, nil},
		{"Deny with a condition", []Statement{allow("iam:PutRolePolicy"), with(deny("iam:*"), func(s *Statement) {
			s.Conditions = []Condition{{"Bool", "aws:MultiFactorAuthPresent", []string{"false"}}}
		})}, []string{"iam:PutRolePolicy"}},
		{"Deny with NotResource", []Statement{allow("iam:PutRolePolicy"), on(deny("iam:*"), []string{}...)}, []string{"iam:PutRolePolicy"}},
		{"Deny by NotAction that leaves the action out", []Statement{allow("iam:PutRolePolicy"), {Effect: "Deny", NotActions: []string{"iam:Put*"}}}, []string{"iam:PutRolePolicy"}},
		{"Deny by NotAction of everything but reading", []Statement{allow("iam:PutRolePolicy"), {Effect: "Deny", NotActions: []string{"iam:Get*"}}}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := adminActions(tt.statements...); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("actions = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCheckAdmin_AcceptsOnlyConditionsThatLimitTheTarget(t *testing.T) {
	const (
		aws       = "arn:aws:iam::aws:policy/"
		customer  = "arn:aws:iam::123456789012:policy/"
		access    = "arn:aws:eks::aws:cluster-access-policy/"
		policy    = "iam:PolicyARN"
		boundary  = "iam:PermissionsBoundary"
		entry     = "eks:policyArn"
		attach    = "iam:AttachRolePolicy"
		put       = "iam:PutRolePolicy"
		associate = "eks:AssociateAccessPolicy"
	)
	one := func(operator, key string, values ...string) []Condition { return []Condition{{operator, key, values}} }
	for _, tt := range []struct {
		action     string
		conditions []Condition
		reported   bool
	}{
		// A policy that gives no administrative power limits. One that does, or might, does not.
		{attach, one("ArnEquals", policy, aws+"ReadOnlyAccess"), false},
		{attach, one("ArnEquals", policy, aws+"AdministratorAccess"), true},
		{attach, one("ArnEquals", policy, aws+"IAMFullAccess"), true},
		{attach, one("ArnEquals", policy, aws+"PowerUserAccess"), true},
		{attach, one("ArnEquals", policy, "arn:aws-cn:iam::aws:policy/AdministratorAccess"), true},
		{attach, one("StringEqualsIgnoreCase", policy, strings.ToLower(aws+"AdministratorAccess")), true},
		{attach, one("StringEquals", "IAM:policyarn", aws+"AdministratorAccess"), true},
		{attach, one("StringEquals", "IAM:policyarn", aws+"ReadOnlyAccess"), false},
		{attach, one("ArnEquals", policy, aws+"ReadOnlyAccess", aws+"AdministratorAccess"), true},
		{attach, one("ArnLike", policy, aws+"*"), true},
		{attach, one("ArnLike", policy, "arn:aws:iam::aws:policy*"), true},
		{attach, one("StringLike", policy, "*Administrator*"), true},
		{attach, one("ArnLike", policy, aws+"Admin*"), true},
		{attach, one("ArnLike", policy, aws+"?dministratorAccess"), true},
		{attach, one("ArnLike", policy, "arn:*:iam::*:policy/Power*"), true},
		{attach, one("ArnLike", policy, aws+"AmazonS3*"), false},
		{attach, one("ArnNotEquals", policy, aws+"AdministratorAccess"), true},
		{attach, one("StringEquals", policy, "${aws:PrincipalTag/policy}"), true},

		// What a customer managed policy allows is not looked up.
		{attach, one("ArnEquals", policy, customer+"app"), false},
		{attach, one("ArnLike", policy, customer+"app-*"), false},
		{attach, one("ArnLike", policy, customer+"*"), true},

		{put, one("StringEquals", boundary, customer+"boundary"), false},
		{put, one("StringEquals", boundary, aws+"AdministratorAccess"), true},
		{put, one("StringLike", boundary, "*"), true},

		{associate, one("ArnEquals", entry, access+"AmazonEKSViewPolicy"), false},
		{associate, one("ArnEquals", entry, access+"AmazonEKSClusterAdminPolicy"), true},
		{associate, one("ArnEquals", entry, access+"AmazonEKSAdminPolicy"), true},
		{associate, one("ArnLike", entry, access+"AmazonEKS*"), true},
		{associate, one("ArnLike", entry, access+"AmazonEKSAdminView*"), false},

		// IfExists and ForAllValues are true for a request without the key.
		{put, one("StringEqualsIfExists", boundary, customer+"boundary"), true},
		{put, one("ForAllValues:StringEquals", boundary, customer+"boundary"), true},
		{put, one("ForAnyValue:StringEquals", boundary, customer+"boundary"), false},
		{put, one("Null", boundary, "false"), true},

		{put, one("StringEquals", "aws:ResourceTag/team", "agents"), false},
		{put, one("StringEquals", "AWS:resourcetag/team", "agents"), false},
		{put, one("StringLike", "iam:ResourceTag/team", "agents-*"), false},
		{put, one("StringLike", "aws:ResourceTag/team", "*"), true},
		{put, one("StringLike", "aws:ResourceTag/team", "?*"), true},
		{put, one("StringLike", "aws:ResourceTag/team", "agents", "*?"), true},
		{put, one("StringEqualsIfExists", "aws:ResourceTag/team", "agents"), true},
		{put, one("StringEquals", "aws:ResourceTag/team", "${aws:PrincipalTag/team}"), true},    // the role itself can have the tag
		{associate, one("StringEquals", "aws:ResourceTag/team", "agents"), true},                // one cluster is enough
		{"eks:CreateAccessEntry", one("StringEquals", "eks:kubernetesGroups", "viewers"), true}, // what the group may do is not known

		// Only an AWS service can use a service-linked role. Any other principal could be one that the agent gets.
		{"eks:CreateAccessEntry", one("ArnLike", "eks:principalArn", "arn:aws:iam::*:role/aws-service-role/batch.amazonaws.com/AWSServiceRoleForBatch"), false},
		{"eks:CreateAccessEntry", one("ArnLike", "eks:principalArn", "arn:aws:iam::*:role/aws-service-role/*", "arn:aws:iam::*:role/app"), true},
		{"eks:CreateAccessEntry", one("ArnLikeIfExists", "eks:principalArn", "arn:aws:iam::*:role/aws-service-role/*"), true},
		{"eks:CreateAccessEntry", one("ArnEquals", "eks:principalArn", "arn:aws:iam::123456789012:role/app"), true},
		{"eks:CreateAccessEntry", one("ArnLike", "eks:principalArn", "arn:aws:iam::*:role/*/aws-service-role/x"), true},
		{"eks:CreateAccessEntry", one("StringLike", "eks:principalArn", "*aws-service-role/*"), true},

		// Who, when and where, but not what.
		{put, one("StringEquals", "aws:PrincipalTag/kubernetes-namespace", "agents"), true},
		{put, one("StringEquals", "aws:RequestedRegion", "eu-west-1"), true},

		// All conditions must hold, so one limit is enough, unless an unknown block could widen it.
		{put, []Condition{{"StringEquals", "aws:RequestedRegion", []string{"eu-west-1"}}, {"StringEquals", boundary, []string{customer + "boundary"}}}, false},
		{put, []Condition{{Unknown, Unknown, []string{Unknown}}}, true},
		{put, []Condition{{"StringEquals", boundary, []string{customer + "boundary"}}, {Unknown, Unknown, []string{Unknown}}}, true},

		// Not statically known: only the name of a policy tells what it is.
		{attach, one("ArnEquals", policy, "arn:"+Unknown+":iam::aws:policy/AdministratorAccess"), true},
		{attach, one("ArnEquals", policy, "arn:aws:iam::"+Unknown+":policy/app"), false},
		{attach, one("ArnEquals", policy, Unknown), false}, // with a warning
	} {
		s := with(allow(tt.action), func(s *Statement) { s.Conditions = tt.conditions })
		if got := len(adminActions(s)) > 0; got != tt.reported {
			t.Errorf("%s with %q: reported = %v, want %v", tt.action, tt.conditions, got, tt.reported)
		}
	}
}

// The documents come from managedPolicy as it is, so this also holds for what else it may know.
func TestCheckAdmin_ReportsTheAdministrativePoliciesOfAWS(t *testing.T) {
	for _, name := range []string{"AdministratorAccess", "IAMFullAccess", "PowerUserAccess"} {
		document := managedPolicy("arn:aws:iam::aws:policy/"+name, Source{})
		if got := CheckAdmin(&Inventory{Roles: []*Role{{Name: "agent", Policies: []*Document{document}}}}); len(got) != 1 {
			t.Errorf("%s: %d violations, want 1", name, len(got))
		}
	}
}

// The statements of the same policies as AWS writes them, so that nothing here rests on what managedPolicy has.
func TestCheckAdmin_ReportsTheDocumentsOfIAMFullAccessAndPowerUserAccess(t *testing.T) {
	iamFullAccess := allow("iam:*", "organizations:DescribeAccount", "organizations:ListPolicies")
	if got := adminActions(iamFullAccess); !reflect.DeepEqual(got, []string{"iam:*"}) {
		t.Errorf("IAMFullAccess: %q, want its iam:*", got)
	}

	everythingElse := Statement{Effect: "Allow", NotActions: []string{"iam:*", "organizations:*", "account:*"}, Resources: []string{"*"}}
	few := allow("account:GetAccountInformation", "iam:CreateServiceLinkedRole", "iam:DeleteServiceLinkedRole", "iam:ListRoles", "organizations:DescribeOrganization")
	want := []string{"eks:AssociateAccessPolicy", "eks:CreateAccessEntry", "eks:UpdateAccessEntry"}
	if got := adminActions(everythingElse, few); !reflect.DeepEqual(got, want) {
		t.Errorf("PowerUserAccess: %q, want the access entry actions that its NotAction leaves in", got)
	}
	if got := adminActions(few); len(got) != 0 {
		t.Errorf("the small Allow of PowerUserAccess alone: %q, want nothing", got)
	}
}

const pinnedTrustHCL = `
resource "aws_iam_role" "agent" {
  name               = "agent"
  assume_role_policy = jsonencode({ Statement = [` + `{ Effect = "Allow", Action = "sts:AssumeRoleWithWebIdentity",
    Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/X" },
    Condition = { StringEquals = { "oidc.eks.eu-west-1.amazonaws.com/id/X:sub" = "system:serviceaccount:agents:ai-agent" } } }] })
}
`

// A pinned trust policy says who gets the role, not what they can do with it.
func TestCheck_APinnedTrustPolicyClearsPassRoleButNotAdministratorAccess(t *testing.T) {
	passing := mustLoad(t, writeFiles(t, map[string]string{"main.tf": pinnedTrustHCL + passRoleHCL}))
	if got := summaries(append(Check(passing), CheckAdmin(passing)...)); len(got) != 0 {
		t.Errorf("iam:PassRole behind a pinned trust policy: %q, want nothing", got)
	}

	admin := mustLoad(t, writeFiles(t, map[string]string{"main.tf": pinnedTrustHCL + `
resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.agent.name
  policy_arn = "` + adminARN + `"
}`}))
	if got := Check(admin); len(got) != 0 {
		t.Errorf("Check = %q, want nothing: the trust policy is pinned", summaries(got))
	}
	if got := actionsByPolicy(CheckAdmin(admin)); !reflect.DeepEqual(got, []string{adminARN + ": * (agent)"}) {
		t.Errorf("CheckAdmin = %q", got)
	}
}

func TestRole_AdmitsPods(t *testing.T) {
	service := func(name string) *Document {
		return &Document{Statements: []Statement{{Effect: "Allow", Actions: []string{"sts:AssumeRole"}, Principals: map[string][]string{"Service": {name}}}}}
	}
	for name, tt := range map[string]struct {
		trust *Document
		want  bool
	}{
		"EKS":     {service(podIdentityPrincipal), true},
		"EC2":     {service("ec2.amazonaws.com"), true},
		"Lambda":  {service("lambda.amazonaws.com"), false},
		"unknown": {nil, true},
	} {
		if got := (&Role{Trust: tt.trust}).AdmitsPods(); got != tt.want {
			t.Errorf("%s: %v, want %v", name, got, tt.want)
		}
	}
}

// "aws iam get-account-authorization-details" lists a customer managed policy apart from the role that has it.
func TestCheckAdmin_FollowsCustomerManagedPoliciesOfJSONToTheRole(t *testing.T) {
	const arn = "arn:aws:iam::123456789012:policy/power"
	policy := func(arn string) string {
		return `{"PolicyName": "power", "Arn": "` + arn + `", "PolicyVersionList": [{"IsDefaultVersion": true, "Document": {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}}]}`
	}
	details := `{"RoleDetailList": [{"RoleName": "agent", "AssumeRolePolicyDocument": {"Statement": [` + pinnedStatementJSON + `]},
		"AttachedManagedPolicies": [{"PolicyName": "power", "PolicyArn": "` + arn + `"}]}], "Policies": [` + policy(arn) + `, ` + policy(arn+"-unused") + `]}`

	inv := mustLoad(t, writeFiles(t, map[string]string{"details.json": details}))

	const policies = "details.json#$.Policies"
	want := []string{policies + "[0].PolicyVersionList[0].Document: * (agent)", policies + "[1].PolicyVersionList[0].Document: * (-)"}
	got := actionsByPolicy(CheckAdmin(inv))
	for i := range got {
		got[i] = got[i][strings.LastIndex(got[i], "details.json"):] // without the temporary directory
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("violations = %q, want one of the role and one of the policy that no role has: %q", got, want)
	}
}

func TestCheckAdmin_ReportsAPolicyThatIsAttachedTwiceOnce(t *testing.T) {
	const attached = `{"PolicyName": "power", "PolicyArn": "arn:aws:iam::123456789012:policy/power"}`
	inv := mustLoad(t, writeFiles(t, map[string]string{"details.json": `{"RoleDetailList": [{"RoleName": "agent", "AssumeRolePolicyDocument": {"Statement": [` + pinnedStatementJSON + `]},
		"AttachedManagedPolicies": [` + attached + `, ` + attached + `]}], "Policies": [{"PolicyName": "power", "Arn": "arn:aws:iam::123456789012:policy/power",
		"PolicyVersionList": [{"IsDefaultVersion": true, "Document": {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}}]}]}`}))

	if got := CheckAdmin(inv); len(got) != 1 {
		t.Errorf("violations = %q, want one", actionsByPolicy(got))
	}
}

// Roles of one account often share the policy that limits what they may attach.
func TestCheckAdmin_IsFastInALargeAccount(t *testing.T) {
	const policies, roles = 1000, 300
	inv := &Inventory{Managed: map[string][]*Document{}}
	for i := range policies {
		document := &Document{}
		for range 10 {
			document.Statements = append(document.Statements, allow("s3:GetObject"))
		}
		inv.Managed[fmt.Sprintf("arn:aws:iam::123456789012:policy/p%d", i)] = []*Document{document}
	}
	shared := &Document{Statements: []Statement{with(allow("iam:*"), func(s *Statement) {
		s.Conditions = []Condition{{"StringLike", "iam:PolicyARN", []string{"arn:aws:iam::123456789012:policy/p*"}}}
	})}}
	for range roles {
		inv.Roles = append(inv.Roles, &Role{Name: "agent", Policies: []*Document{shared}})
	}

	start := time.Now()
	if got := CheckAdmin(inv); len(got) != 0 { // all the policies that the condition names are harmless
		t.Errorf("%d violations, want none", len(got))
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %s", took)
	}
}

func TestLoad_WarnsWhenTheTargetOfAnEscalationIsNotKnown(t *testing.T) {
	load := func(statement string) []string {
		return mustLoad(t, writeFiles(t, map[string]string{"main.tf": agentRoleHCL + `
resource "aws_iam_role_policy" "p" {
  role   = aws_iam_role.agent.name
  policy = jsonencode({ Statement = { Effect = "Allow", ` + statement + ` } })
}`})).Warnings
	}
	const boundary = `Condition = { StringEquals = { "iam:PermissionsBoundary" = `
	for _, unknown := range []string{
		`Action = "iam:PutRolePolicy", Resource = var.roles`,
		`Action = "iam:PutRolePolicy", Resource = "*", ` + boundary + `var.boundary } }`,
	} {
		const want = "iam:PutRolePolicy is allowed with a Resource or Condition that is not statically known; it is audited as limited to specific targets"
		if got := load(unknown); len(got) != 1 || !strings.Contains(got[0], want) {
			t.Errorf("%s: warnings = %q", unknown, got)
		}
	}
	for _, known := range []string{
		`Action = "s3:GetObject", Resource = var.bucket`,
		`Action = "iam:PutRolePolicy", Resource = "arn:aws:iam::${var.account}:role/app"`,
		`Action = "iam:PutRolePolicy", Resource = "*"`,
		`Action = "iam:PutRolePolicy", Resource = "*", ` + boundary + `"arn:aws:iam::${var.account}:policy/boundary" } }`,
	} {
		if got := load(known); len(got) != 0 {
			t.Errorf("%s: warnings = %q, want none", known, got)
		}
	}
}

// The administrators among the people of an account are no agents: no pod gets the permissions of a user or a group.
func TestChecks_LeaveOutPoliciesThatOnlyUsersAndGroupsHave(t *testing.T) {
	const (
		arn       = "arn:aws:iam::123456789012:policy/power"
		document  = `{"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}`
		attached  = `"AttachedManagedPolicies": [{"PolicyName": "power", "PolicyArn": "` + arn + `"}]`
		managed   = `"Policies": [{"PolicyName": "power", "Arn": "` + arn + `", "PolicyVersionList": [{"IsDefaultVersion": true, "Document": ` + document + `}]}]`
		group     = `"GroupDetailList": [{"GroupName": "sre", ` + attached + `}]`
		user      = `"UserDetailList": [{"UserName": "ann", ` + attached + `}]`
		policyHCL = `resource "aws_iam_policy" "power" { policy = jsonencode(` + document + `) }
`
		toGroup = `resource "aws_iam_group_policy_attachment" "a" {
  group      = "sre"
  policy_arn = aws_iam_policy.power.arn
}
`
	)
	planned := func(resources string) string {
		return `{"planned_values": {"root_module": {"resources": [` + resources + `]}}}`
	}
	plannedPolicy := func(arn string) string {
		return `{"address": "aws_iam_policy.power", "type": "aws_iam_policy", "values": {` + arn + `"policy": ` + strconv.Quote(document) + `}}`
	}
	for _, tt := range []struct {
		name, file, content string
		want                int
	}{
		{"attached to a group", "a.json", `{` + group + `, ` + managed + `}`, 0},
		{"attached to a user", "a.json", `{` + user + `, ` + managed + `}`, 0},
		{"attached to a group and a role", "a.json", `{` + group + `, "RoleDetailList": [{"RoleName": "agent", ` + attached + `}], ` + managed + `}`, 1},
		{"attached to a group and a role that is not named", "a.json", `{` + group + `, "AttachedPolicies": [{"PolicyArn": "` + arn + `"}], ` + managed + `}`, 1},
		{"attached to nobody", "a.json", `{` + managed + `}`, 1},
		{"inline in a group", "a.json", `{"GroupDetailList": [{"GroupName": "sre", "GroupPolicyList": [{"PolicyName": "p", "PolicyDocument": ` + document + `}]}]}`, 0},
		{"inline in a user", "a.json", `{"UserName": "ann", "PolicyName": "p", "PolicyDocument": ` + document + `}`, 0},
		{"inline in a role next to a group", "a.json", `{` + group + `, "RoleDetailList": [{"RoleName": "agent", "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": ` + document + `}]}]}`, 1},

		{"inline in a group of a plan", "a.json", planned(`{"address": "aws_iam_group_policy.p", "type": "aws_iam_group_policy", "values": {"group": "sre", "policy": ` + strconv.Quote(document) + `}}`), 0},
		{"attached to a group in a plan", "a.json", planned(plannedPolicy(`"arn": "`+arn+`", `) + `, {"address": "a", "type": "aws_iam_group_policy_attachment", "values": {"group": "sre", "policy_arn": "` + arn + `"}}`), 0},
		{"attached in a plan that creates it", "a.json", planned(plannedPolicy("") + `, {"address": "a", "type": "aws_iam_group_policy_attachment", "values": {"group": "sre"}}`), 1},

		{"inline in a user of Terraform", "main.tf", `resource "aws_iam_user_policy" "p" {
  user   = "ann"
  policy = jsonencode(` + document + `)
}`, 0},
		{"attached to a group in Terraform", "main.tf", policyHCL + toGroup, 0},
		{"attached to groups by aws_iam_policy_attachment", "main.tf", policyHCL + `resource "aws_iam_policy_attachment" "a" {
  name       = "a"
  groups     = ["sre"]
  policy_arn = aws_iam_policy.power.arn
}`, 0},
		{"attached to nobody in Terraform", "main.tf", policyHCL, 1},
		{"attached to a group and an unknown role in Terraform", "main.tf", policyHCL + toGroup + `resource "aws_iam_role_policy_attachment" "a" {
  role       = var.role
  policy_arn = aws_iam_policy.power.arn
}`, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{tt.file: tt.content}))
			if got := CheckAdmin(inv); len(got) != tt.want {
				t.Errorf("%d violations %q, want %d", len(got), actionsByPolicy(got), tt.want)
			}
			if got := Check(inv); len(got) != tt.want { // the policy allows iam:PassRole too
				t.Errorf("AG007: %d violations %q, want %d", len(got), actionsByPolicy(got), tt.want)
			}
		})
	}
}

func TestCheckAdmin_JudgesTheCustomerPolicyThatAConditionNames(t *testing.T) {
	const arn = "arn:aws:iam::123456789012:policy/boundary"
	count := func(named, boundary string) int {
		return len(CheckAdmin(mustLoad(t, writeFiles(t, map[string]string{"a.json": `{"RoleDetailList": [{"RoleName": "agent", "RolePolicyList": [{"PolicyName": "p", "PolicyDocument":
			{"Statement": {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": "*", "Condition": {"StringLike": {"iam:PermissionsBoundary": "` + named + `"}}}}}]}],
			"GroupDetailList": [{"GroupName": "sre", "AttachedManagedPolicies": [{"PolicyArn": "` + arn + `"}]}],
			"Policies": [{"Arn": "` + arn + `", "PolicyVersionList": [{"IsDefaultVersion": true, "Document": {"Statement": ` + boundary + `}}]}]}`}))))
	}
	const everything = `{"Effect": "Allow", "Action": "*", "Resource": "*"}`
	for _, tt := range []struct {
		name, named, boundary string
		want                  int
	}{
		{"allows everything", arn, everything, 1},
		{"allows everything, named by a pattern", "arn:aws:iam::123456789012:policy/bound*", everything, 1},
		{"allows data access", arn, `{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}`, 0},
		{"allows IAM with itself as the boundary", arn, `{"Effect": "Allow", "Action": "iam:*", "Resource": "*", "Condition": {"StringEquals": {"iam:PermissionsBoundary": "` + arn + `"}}}`, 0},
		{"is not in the directory", arn + "-2", everything, 0},
	} {
		if got := count(tt.named, tt.boundary); got != tt.want {
			t.Errorf("a boundary that %s: %d violations, want %d", tt.name, got, tt.want)
		}
	}
}
