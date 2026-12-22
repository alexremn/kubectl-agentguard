package eks

import (
	"slices"
	"strings"
	"testing"
)

const (
	onlyAssume    = `"sts:AssumeRole"`
	assumeAndTag  = `["sts:AssumeRole", "sts:TagSession"]`
	podsOfEKS     = `{ Service = "pods.eks.amazonaws.com" }`
	serviceOfIRSA = `{ Federated = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/A" }`
	byFirst       = `{ AWS = aws_iam_role.first.arn }`
	bySecond      = `{ AWS = aws_iam_role.second.arn }`
	withTags      = `
resource "aws_eks_pod_identity_association" "first" {
  cluster_name    = "c"
  namespace       = "agents"
  service_account = "agent"
  role_arn        = aws_iam_role.first.arn
}
`
)

func trustHCL(action, principal string) string {
	return `{ Effect = "Allow", Action = ` + action + `, Principal = ` + principal + ` }`
}

// roleHCL is a role with the trust statements, that may do action.
func roleHCL(name, action string, trust ...string) string {
	return `
resource "aws_iam_role" "` + name + `" {
  name               = "` + name + `"
  assume_role_policy = jsonencode({ Statement = [` + strings.Join(trust, ", ") + `] })
}
resource "aws_iam_role_policy" "` + name + `" {
  role   = aws_iam_role.` + name + `.name
  policy = jsonencode({ Statement = { Effect = "Allow", Action = "` + action + `", Resource = "*" } })
}
`
}

// AWS refuses sts:AssumeRole from a session with transitive tags when the trust policy of the role does not allow
// sts:TagSession, and EKS Pod Identity sets such tags. Tried with AWS STS on 2026-12-20.
func TestChecks_FollowASessionWithTagsOnlyWhereTheTrustPolicyAllowsTags(t *testing.T) {
	first := roleHCL("first", "s3:GetObject", trustHCL(assumeAndTag, podsOfEKS))
	last := func(trust ...string) string { return roleHCL("last", "iam:*", trust...) }
	untagged := last(trustHCL(onlyAssume, byFirst))
	turnedOff := func(value string) string {
		return strings.Replace(withTags, "\n}", "\n  disable_session_tags = "+value+"\n}", 1)
	}
	const (
		followed = "followed"
		warned   = "warned"
		stopped  = "stopped"
	)
	for name, tt := range map[string]struct{ terraform, want string }{
		"no sts:TagSession":                   {withTags + first + untagged, stopped},
		"sts:TagSession":                      {withTags + first + last(trustHCL(assumeAndTag, byFirst)), followed},
		"by wildcard":                         {withTags + first + last(trustHCL(`"sts:*"`, byFirst)), followed},
		"everything":                          {withTags + first + last(trustHCL(`"*"`, byFirst)), followed},
		"in another statement":                {withTags + first + last(trustHCL(onlyAssume, byFirst), trustHCL(`"sts:TagSession"`, byFirst)), followed},
		"with an unknown condition":           {withTags + first + last(trustHCL(onlyAssume, byFirst), strings.Replace(trustHCL(`"sts:TagSession"`, byFirst), "{", "{ Condition = var.c,", 1)), followed},
		"action is computed":                  {withTags + first + last(trustHCL(onlyAssume, byFirst), trustHCL(`var.action`, byFirst)), followed},
		"only for a CI service":               {withTags + first + last(trustHCL(onlyAssume, byFirst), trustHCL(`["sts:AssumeRoleWithWebIdentity", "sts:TagSession"]`, `{ Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }`)), stopped},
		"only for an AWS service":             {withTags + first + last(trustHCL(onlyAssume, byFirst), trustHCL(assumeAndTag, `{ Service = "codebuild.amazonaws.com" }`)), stopped},
		"for a service and the role":          {withTags + first + last(trustHCL(onlyAssume, byFirst), trustHCL(`"sts:TagSession"`, `{ Service = "codebuild.amazonaws.com", AWS = aws_iam_role.first.arn }`)), followed},
		"for everybody":                       {withTags + first + last(trustHCL(onlyAssume, byFirst), trustHCL(`"sts:TagSession"`, `"*"`)), followed},
		"for whom is computed":                {withTags + first + last(trustHCL(onlyAssume, byFirst), trustHCL(`"sts:TagSession"`, `var.principal`)), followed},
		"for which type is computed":          {withTags + first + last(trustHCL(onlyAssume, byFirst), trustHCL(`"sts:TagSession"`, `{ (var.type) = "x" }`)), followed},
		"for all but one":                     {withTags + first + last(trustHCL(onlyAssume, byFirst), strings.Replace(trustHCL(`"sts:TagSession"`, `{ AWS = "arn:aws:iam::123456789012:role/x" }`), "Principal", "NotPrincipal", 1)), followed},
		"only denied":                         {withTags + first + last(trustHCL(onlyAssume, byFirst), strings.Replace(trustHCL(`"sts:TagSession"`, byFirst), "Allow", "Deny", 1)), stopped},
		"trusts the account":                  {withTags + roleHCL("first", "sts:AssumeRole", trustHCL(assumeAndTag, podsOfEKS)) + last(trustHCL(onlyAssume, accountRoot)), stopped},
		"tags stay for the whole way":         {withTags + first + roleHCL("second", "s3:GetObject", trustHCL(assumeAndTag, byFirst)) + last(trustHCL(onlyAssume, bySecond)), stopped},
		"whole way allows tags":               {withTags + first + roleHCL("second", "s3:GetObject", trustHCL(assumeAndTag, byFirst)) + last(trustHCL(assumeAndTag, bySecond)), followed},
		"role between does not allow them":    {withTags + first + roleHCL("second", "s3:GetObject", trustHCL(onlyAssume, byFirst)) + last(trustHCL(assumeAndTag, bySecond)), stopped},
		"IRSA":                                {roleHCL("first", "s3:GetObject", trustHCL(`"sts:AssumeRoleWithWebIdentity"`, serviceOfIRSA)) + untagged, followed},
		"Pod Identity and IRSA":               {withTags + roleHCL("first", "s3:GetObject", trustHCL(assumeAndTag, podsOfEKS), trustHCL(`"sts:AssumeRoleWithWebIdentity"`, serviceOfIRSA)) + untagged, followed},
		"Pod Identity and EC2":                {withTags + roleHCL("first", "s3:GetObject", trustHCL(assumeAndTag, `{ Service = ["pods.eks.amazonaws.com", "ec2.amazonaws.com"] }`)) + untagged, followed},
		"Pod Identity and a computed one":     {withTags + roleHCL("first", "s3:GetObject", trustHCL(assumeAndTag, podsOfEKS), trustHCL(onlyAssume, "{ Service = var.service }")) + untagged, followed},
		"Pod Identity and CI":                 {withTags + roleHCL("first", "s3:GetObject", trustHCL(assumeAndTag, podsOfEKS), trustHCL(onlyAssume, `{ Service = "codebuild.amazonaws.com" }`)) + untagged, stopped},
		"first role does not allow tags":      {withTags + roleHCL("first", "s3:GetObject", trustHCL(onlyAssume, podsOfEKS)) + untagged, followed},
		"tags turned off":                     {turnedOff("true") + first + untagged, followed},
		"tags perhaps turned off":             {turnedOff("var.no_tags") + first + untagged, followed},
		"tags turned on":                      {turnedOff("false") + first + untagged, stopped},
		"one association of two without":      {withTags + strings.Replace(turnedOff("true"), `"first"`, `"other"`, 1) + first + untagged, followed},
		"none, and its namespace is computed": {withTags + strings.NewReplacer(`"first"`, `"other"`, `"agents"`, "var.namespace").Replace(turnedOff("true")) + first + untagged, followed},
		"none, and its role is computed":      {withTags + strings.NewReplacer(`"first"`, `"other"`, "aws_iam_role.first.arn", "var.role").Replace(turnedOff("true")) + first + untagged, followed},
		"association is not in the files":     {first + untagged, warned},
		"and the role has no power":           {first + roleHCL("last", "s3:GetObject", trustHCL(onlyAssume, byFirst)), stopped},
		"and a role after it has":             {first + roleHCL("second", "s3:GetObject", trustHCL(onlyAssume, byFirst)) + last(trustHCL(onlyAssume, bySecond)), warned},
		"and the trust policy requires tags":  {strings.Replace(first, "{ Effect", `{ Condition = { StringEquals = { "aws:RequestTag/kubernetes-namespace" = "a", "aws:RequestTag/eks-cluster-name" = "c" } }, Effect`, 1) + untagged, stopped},
	} {
		t.Run(name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": tt.terraform}))

			for rule, violations := range map[string][]Violation{"AG007": Check(inv), "AG009": CheckAdmin(inv)} {
				isFollowed := false
				for i := range violations {
					isFollowed = isFollowed || violations[i].Role.Name == "last" && len(violations[i].Via) > 0
				}
				if isFollowed != (tt.want == followed) {
					t.Errorf("%s: followed = %v, want it %s: %q", rule, isFollowed, tt.want, chainSummaries(violations))
				}
			}
			if strings.HasSuffix(name, "computed") { // has a warning of its own
				return
			}
			if tt.want != warned {
				if len(inv.Warnings) != 0 {
					t.Errorf("warnings = %q, want none", inv.Warnings)
				}
				return
			}
			const want = `role "last" can be reached from role "first" if a Pod Identity association of that role turns the session tags off`
			if len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], want) {
				t.Errorf("warnings = %q, want one with %q", inv.Warnings, want)
			}
		})
	}
}

// AWS refuses a caller that passes a session tag which its session already has, and EKS sets the tags itself when it assumes
// the target of an association. Tried with target_role_arn on EKS on 2026-12-22: a pod of another namespace is refused.
func TestCheck_RequestTagsPinTheNextRoleOnlyForASessionWithTags(t *testing.T) {
	pinnedBy := func(statement, conditions string) string {
		return strings.Replace(statement, "{ Effect", "{ Condition = { StringEquals = { "+conditions+" } }, Effect", 1)
	}
	const (
		namespace = `"aws:RequestTag/kubernetes-namespace" = "a"`
		both      = namespace + `, "aws:RequestTag/eks-cluster-name" = "c"`
		followed  = "followed"
		warned    = "warned"
		stopped   = "stopped"
	)
	first := roleHCL("first", "sts:AssumeRole", trustHCL(assumeAndTag, podsOfEKS))
	noStep := roleHCL("first", "s3:GetObject", trustHCL(assumeAndTag, podsOfEKS))
	last := func(trust ...string) string { return roleHCL("last", "iam:PassRole", trust...) }
	pinned := pinnedBy(trustHCL(assumeAndTag, byFirst), both)
	withTarget := strings.Replace(withTags, "\n}", "\n  target_role_arn = aws_iam_role.last.arn\n}", 1)
	turnedOff := strings.Replace(withTarget, "\n}", "\n  disable_session_tags = true\n}", 1)
	for name, tt := range map[string]struct{ terraform, want string }{
		"target of an association":       {withTarget + first + last(pinned), stopped},
		"no target":                      {withTags + first + last(pinned), stopped},
		"cluster by its ARN":             {withTags + first + last(pinnedBy(trustHCL(assumeAndTag, byFirst), namespace+`, "aws:RequestTag/eks-cluster-arn" = "x"`)), stopped},
		"cluster as a principal tag":     {withTags + first + last(pinnedBy(trustHCL(assumeAndTag, byFirst), namespace+`, "aws:PrincipalTag/eks-cluster-name" = "c"`)), stopped},
		"target that trusts the account": {withTarget + first + last(pinnedBy(trustHCL(assumeAndTag, accountRoot), both)), stopped},
		"trusts everybody":               {withTags + first + last(pinnedBy(trustHCL(assumeAndTag, `"*"`), both)), stopped},
		"an open statement for another":  {withTags + first + roleHCL("ci", "s3:GetObject", trustHCL(onlyAssume, `{ Service = "codebuild.amazonaws.com" }`)) + last(pinned, trustHCL(assumeAndTag, `{ AWS = aws_iam_role.ci.arn }`)), stopped},
		"an open statement for the role": {withTags + first + last(pinned, trustHCL(assumeAndTag, byFirst)), followed},
		"only the namespace":             {withTags + first + last(pinnedBy(trustHCL(assumeAndTag, byFirst), namespace)), followed},
		"any namespace":                  {withTags + first + last(strings.NewReplacer("StringEquals", "StringLike", `= "a"`, `= "*"`).Replace(pinned)), followed},
		"tags turned off":                {turnedOff + first + last(pinned), followed},
		"tags turned off, and only the association shows the step": {turnedOff + noStep + last(pinnedBy(trustHCL(assumeAndTag, accountRoot), both)), followed},
		"tags turned on, and only the association shows the step":  {withTarget + noStep + last(pinnedBy(trustHCL(assumeAndTag, accountRoot), both)), stopped},
		"IRSA":                            {roleHCL("first", "s3:GetObject", trustHCL(`"sts:AssumeRoleWithWebIdentity"`, serviceOfIRSA)) + last(pinned), followed},
		"association is not in the files": {first + last(pinned), warned},
	} {
		t.Run(name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": tt.terraform}))

			isFollowed := false
			for _, v := range Check(inv) {
				isFollowed = isFollowed || v.Role.Name == "last" && len(v.Via) > 0
			}
			if isFollowed != (tt.want == followed) {
				t.Errorf("followed = %v, want it %s", isFollowed, tt.want)
			}
			const text = `role "last" can be reached from role "first" if a Pod Identity association of that role turns the session tags off, which the files do not tell; AG007 does not follow it`
			isWarned := len(inv.Warnings) == 1 && strings.Contains(inv.Warnings[0], text)
			if isWarned != (tt.want == warned) || !isWarned && len(inv.Warnings) != 0 {
				t.Errorf("warnings = %q, want it %s", inv.Warnings, tt.want)
			}
		})
	}
}

// What a role can do in AWS does not depend on who gets it, so AG009 follows the step anyway.
func TestCheckAdmin_FollowsAStepThatRequestTagsPin(t *testing.T) {
	pinned := `{ Condition = { StringEquals = { "aws:RequestTag/kubernetes-namespace" = "a", "aws:RequestTag/eks-cluster-name" = "c" } }, Effect`
	inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": withTags + roleHCL("first", "s3:GetObject", trustHCL(assumeAndTag, podsOfEKS)) +
		strings.Replace(roleHCL("last", "iam:*", trustHCL(assumeAndTag, byFirst)), "{ Effect", pinned, 1)}))

	const want = "last <- first: aws_iam_role_policy.last"
	if got := chainSummaries(CheckAdmin(inv)); !slices.Contains(got, want) {
		t.Errorf("violations = %q, want one that is %q", got, want)
	}
}

func TestLoad_ReadsFromAPlanWhetherSessionTagsAreTurnedOff(t *testing.T) {
	plan := func(association string) string {
		return `{"planned_values": {"root_module": {"resources": [
		{"address": "aws_iam_role.first", "type": "aws_iam_role", "values": {"name": "first", "assume_role_policy": "{\"Statement\":{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"pods.eks.amazonaws.com\"},\"Action\":[\"sts:AssumeRole\",\"sts:TagSession\"]}}"}},
		{"address": "aws_iam_role.last", "type": "aws_iam_role", "values": {"name": "last", "assume_role_policy": "{\"Statement\":{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::123456789012:role/first\"},\"Action\":\"sts:AssumeRole\"}}",
		 "inline_policy": [{"name": "p", "policy": "{\"Statement\":{\"Effect\":\"Allow\",\"Action\":\"iam:PassRole\",\"Resource\":\"*\"}}"}]}},
		{"address": "aws_eks_pod_identity_association.a", "type": "aws_eks_pod_identity_association", "values": {"cluster_name": "c", "namespace": "agents",
		 "service_account": "agent", "role_arn": "arn:aws:iam::123456789012:role/first"` + association + `}}]}}}`
	}
	for association, want := range map[string]struct{ violations, warnings int }{
		"":                                {0, 1}, // a plan leaves out what is only known after apply
		`, "disable_session_tags": null`:  {0, 0},
		`, "disable_session_tags": false`: {0, 0},
		`, "disable_session_tags": true`:  {1, 0},
	} {
		inv := mustLoad(t, writeFiles(t, map[string]string{"plan.json": plan(association)}))
		if got := Check(inv); len(got) != want.violations || len(inv.Warnings) != want.warnings {
			t.Errorf("%q: violations = %q, warnings = %q, want %+v", association, chainSummaries(got), inv.Warnings, want)
		}
	}
}
