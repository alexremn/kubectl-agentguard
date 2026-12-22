package eks

import (
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestLoad_AuditsEveryDefinitionOfAnAddress(t *testing.T) {
	const roleHCL = `
resource "aws_iam_role" "agent" {
  name               = "agent"
  assume_role_policy = "{\"Statement\": {\"Effect\": \"Allow\", \"Principal\": {\"Service\": \"pods.eks.amazonaws.com\"}, \"Action\": \"sts:AssumeRole\"}}"
}
`
	statement := func(effect, action string) string {
		return `jsonencode({ Statement = { Effect = "` + effect + `", Action = "` + action + `", Resource = "*" } })`
	}
	resource := func(kind, body string) string { return `resource "` + kind + `" "p" {` + "\n" + body + "\n}\n" }
	document := func(effect, action string) string {
		return `data "aws_iam_policy_document" "p" {
  statement {
    effect    = "` + effect + `"
    actions   = ["` + action + `"]
    resources = ["*"]
  }
}`
	}
	dangerous, harmless := "policy = "+statement("Allow", "iam:PassRole"), "policy = "+statement("Allow", "s3:*")
	tests := []struct {
		name         string
		main, second string
	}{
		{"policy", resource("aws_iam_policy", harmless), resource("aws_iam_policy", dangerous)},
		{"policy, dangerous first", resource("aws_iam_policy", dangerous), resource("aws_iam_policy", harmless)},
		{"policy document", document("Allow", "s3:*"), document("Allow", "iam:PassRole")},
		{"policy that the override no longer denies", resource("aws_iam_policy", "policy = "+statement("Deny", "*")), resource("aws_iam_policy", dangerous)},
		{"document that the override no longer denies", document("Deny", "*"), document("Allow", "iam:PassRole")},
		{"role policy whose override has only the policy", roleHCL + resource("aws_iam_role_policy", "role = aws_iam_role.agent.id\n"+harmless), resource("aws_iam_role_policy", dangerous)},
	}
	for _, tt := range tests {
		for _, second := range []string{"override.tf", "a_override.tf"} {
			t.Run(tt.name+" in "+second, func(t *testing.T) {
				inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": tt.main, second: tt.second}))

				if got := Check(inv); len(got) != 1 || !reflect.DeepEqual(got[0].Actions, []string{passRole}) {
					t.Errorf("violations = %q, want one", summaries(got))
				}
				want := second + ":1; all definitions are audited together, without their Deny statements"
				if len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], "main.tf:") || !strings.HasSuffix(inv.Warnings[0], want) {
					t.Errorf("warnings = %q, want one that ends in %q", inv.Warnings, want)
				}
			})
		}
	}
}

func TestLoad_MergesAnOverriddenAssociationLikeTerraform(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{
		"main.tf": `resource "aws_iam_role" "agent" {
  name               = "agent"
  assume_role_policy = "{\"Statement\": []}"
}
resource "aws_eks_pod_identity_association" "a" {
  namespace       = "old"
  service_account = "agent"
  role_arn        = aws_iam_role.agent.arn
}`,
		"a_override.tf": `resource "aws_eks_pod_identity_association" "a" { namespace = "new" }`,
	}))

	if len(inv.Associations) != 1 || inv.Associations[0].Namespace != "new" || inv.Associations[0].ServiceAccount != "agent" {
		t.Errorf("associations = %+v", inv.Associations)
	}
	if len(inv.Warnings) != 1 || !strings.HasSuffix(inv.Warnings[0], "a_override.tf:1; the last value of every attribute is used") {
		t.Errorf("warnings = %q", inv.Warnings)
	}
}

func TestLoad_DoesNotEvaluateIterations(t *testing.T) {
	const depth, deadline = 12, 5 * time.Second
	numbers := "[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]"
	var loops, directives, conditionals strings.Builder
	for i := range depth {
		fmt.Fprintf(&loops, "[for v%d in %s : ", i, numbers)
		fmt.Fprintf(&directives, "%%{for v%d in %s}", i, numbers)
	}
	for range 400 {
		conditionals.WriteString("true ? [1, ")
	}
	for name, expression := range map[string]string{
		"for expressions":     "jsonencode(" + loops.String() + "1" + strings.Repeat("]", depth) + ")",
		"for in a document":   "jsonencode({ Statement = " + loops.String() + "1" + strings.Repeat("]", depth) + "[0] })",
		"template directives": `"` + directives.String() + "x" + strings.Repeat("%{endfor}", depth) + `"`,
		"splat expressions":   "jsonencode(" + numbers + strings.Repeat("[*]", 1000) + ")",
		"conditionals":        "jsonencode(" + conditionals.String() + "1" + strings.Repeat("] : [2]", 400) + ")",
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeFiles(t, map[string]string{"main.tf": "resource \"aws_iam_role\" \"r\" {\n  assume_role_policy = " + expression + "\n}\n"})
			done := make(chan *Inventory, 1)
			go func() {
				inv, err := Load(dir)
				if err != nil {
					t.Errorf("Load: %.300v", err)
				}
				done <- inv
			}()

			select {
			case inv := <-done:
				if inv != nil && (len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], "not statically resolvable")) {
					t.Errorf("warnings = %.300q", inv.Warnings)
				}
			case <-time.After(deadline):
				t.Fatal("Load is still running")
			}
		})
	}
}

func TestLoad_ReadsOpenTofuFilesLikeTerraformFiles(t *testing.T) {
	got := summaries(Check(mustLoad(t, "testdata/tofu")))

	want := []string{"- aws_iam_policy.pass sid= iam:PassRole missing=" + bothTags + " trust=none testdata/tofu/main.tofu:2"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("violations = %q, want %q", got, want)
	}
}

func TestLoad_DecodesEveryPartOfATerraformPolicyDocument(t *testing.T) {
	dir := writeFiles(t, map[string]string{"main.tf": `
resource "aws_iam_role" "r" {
  name               = "r-${var.env}"
  assume_role_policy = data.aws_iam_policy_document.d.json
}
data "aws_iam_policy_document" "d" {
  statement {
    not_actions   = ["iam:*"]
    not_resources = ["arn:x"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    principals {
      type        = "AWS"
      identifiers = var.accounts
    }
    condition {
      test     = "StringLike"
      variable = "aws:PrincipalArn"
      values   = ["a-&{aws:username}", "b-${var.x}"]
    }
    condition {
      test     = "StringLike"
      variable = "aws:PrincipalArn"
      values   = ["c"]
    }
  }
}`})

	role := mustLoad(t, dir).Roles[0]

	want := Statement{
		Effect:       "Allow",
		NotActions:   []string{"iam:*"},
		Resources:    []string{},
		Principals:   map[string][]string{"*": {"*"}, "AWS": {Unknown}},
		NotResources: []string{"arn:x"},
		Conditions:   []Condition{{Operator: "StringLike", Key: "aws:PrincipalArn", Values: []string{"a-${aws:username}", "b-" + Unknown, "c"}}},
		Source:       Source{File: filepath.ToSlash(filepath.Join(dir, "main.tf")), Line: 7},
	}
	if got := role.Trust.Statements[0]; !reflect.DeepEqual(got, want) {
		t.Errorf("statement =\n%+v, want\n%+v", got, want)
	}
	if role.Name != "" {
		t.Errorf("a role name with an interpolation is not statically known, got %q", role.Name)
	}
}

// The parts of a Pod Identity trust policy that names one cluster and one namespace.
const (
	pinnedConditionsHCL = `
    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/kubernetes-namespace"
      values   = ["agents"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/eks-cluster-name"
      values   = ["prod"]
    }`
	pinnedStatementHCL = `
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["pods.eks.amazonaws.com"]
    }` + pinnedConditionsHCL + `
  }`
	pinnedStatementJSON = `{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "pods.eks.amazonaws.com"},
		"Condition": {"StringEquals": {"aws:RequestTag/kubernetes-namespace": "agents", "aws:RequestTag/eks-cluster-name": "prod"}}}`
	openStatementJSON = `{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "pods.eks.amazonaws.com"}}`
	passRoleJSON      = `{"Statement": {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}}`
)
