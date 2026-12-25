package audit

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
)

// The session tags of EKS Pod Identity stay with a session on its whole way, and AWS refuses the next role to a session
// with tags if its trust policy does not allow sts:TagSession.
func TestPaths_ASessionWithTagsGetsOnlyRolesThatAllowThem(t *testing.T) {
	const (
		admits  = `Action = ["sts:AssumeRole", "sts:TagSession"], Principal = { AWS = aws_iam_role.bot.arn }`
		refuses = `Action = "sts:AssumeRole", Principal = { AWS = aws_iam_role.bot.arn }`
		untag   = "  role_arn        = aws_iam_role.bot.arn\n"
		podOnly = `Action = ["sts:AssumeRole", "sts:TagSession"], Principal = { Service = "pods.eks.amazonaws.com" }`

		bot     = "ServiceAccount/agents/bot: iam-role IAMRole/bot, assume-role IAMRole/deploy, full-control cluster-admin"
		botRole = "IAMRole/bot: assume-role IAMRole/deploy, full-control cluster-admin"
		deploy  = "IAMRole/deploy: full-control cluster-admin"
	)
	// A role after deploy, and one that may go on to deploy as well.
	role := func(name, action, caller string) string {
		return `
resource "aws_iam_role" "` + name + `" {
  name               = "` + name + `"
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ` + action + `, Principal = { AWS = "arn:aws:iam::111122223333:role/` + caller + `" } }] })
}
`
	}
	const both, one = `["sts:AssumeRole", "sts:TagSession"]`, `"sts:AssumeRole"`
	atDeploy := association("deploy", "AmazonEKSClusterAdminPolicy", `type = "cluster"`)
	atLast := association("last", "AmazonEKSClusterAdminPolicy", `type = "cluster"`)
	for _, tt := range []struct {
		name      string
		edit      []string // pairs of old and new text
		terraform string
		want      []string
	}{
		{"allowed", nil, atDeploy, []string{deploy, botRole, bot}},
		{"refused", []string{admits, refuses}, atDeploy, []string{deploy}},
		{"the association turns the tags off", []string{admits, refuses, untag, untag + "  disable_session_tags = true\n"}, atDeploy, []string{deploy, botRole, bot}},
		{"it is not known whether the association does", []string{admits, refuses, untag, untag + "  disable_session_tags = var.untagged\n"}, atDeploy, []string{deploy, botRole, bot}},
		{"no association is known", []string{admits, refuses, "aws_eks_pod_identity_association", "another_kind"}, atDeploy, []string{deploy, botRole}},
		{"the first role does not allow tags itself", []string{admits, refuses, podOnly, `Action = "sts:AssumeRole", Principal = { Service = "pods.eks.amazonaws.com" }`}, atDeploy, []string{deploy, botRole, bot}},
		{"another role gets the first one without tags", []string{admits, refuses, podOnly + " }", podOnly + ` }, { Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = "arn:aws:iam::111122223333:role/ci" } }`}, atDeploy + role("ci", one, "nobody"),
			[]string{deploy, botRole, "IAMRole/ci: assume-role IAMRole/bot, assume-role IAMRole/deploy, full-control cluster-admin"}},
		{"refused only by the last role", nil, atLast + role("last", one, "deploy"), []string{"IAMRole/last: full-control cluster-admin", "IAMRole/deploy: assume-role IAMRole/last, full-control cluster-admin"}},
		{"allowed by both", nil, atLast + role("last", both, "deploy"), []string{
			"IAMRole/last: full-control cluster-admin", "IAMRole/deploy: assume-role IAMRole/last, full-control cluster-admin",
			"IAMRole/bot: assume-role IAMRole/deploy, assume-role IAMRole/last, full-control cluster-admin",
			"ServiceAccount/agents/bot: iam-role IAMRole/bot, assume-role IAMRole/deploy, assume-role IAMRole/last, full-control cluster-admin",
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			terraform := accessTerraform
			for i := 0; i < len(tt.edit); i += 2 {
				if strings.Count(terraform, tt.edit[i]) != 1 {
					t.Fatalf("%q is not once in the Terraform", tt.edit[i])
				}
				terraform = strings.Replace(terraform, tt.edit[i], tt.edit[i+1], 1)
			}
			const account = "{apiVersion: v1, kind: ServiceAccount, metadata: {name: bot, namespace: agents}}\n"
			snap, iam := loadAccess(t, account, terraform+tt.terraform)
			got, want := wayTexts(mustPaths(t, snap, iam, PathOptions{Goal: GoalClusterAdmin}).Paths), slices.Clone(tt.want)
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("paths = %q\nwant %q", got, want)
			}
		})
	}
}

// An administrator role that the pod does not get is not listed either.
func TestPaths_AnAdministratorRoleThatRefusesTheTagsIsLeftOut(t *testing.T) {
	const account = "{apiVersion: v1, kind: ServiceAccount, metadata: {name: bot, namespace: agents}}\n"
	terraform := strings.Replace(accessTerraform, `["sts:AssumeRole", "sts:TagSession"], Principal = { AWS`, `"sts:AssumeRole", Principal = { AWS`, 1)
	snap, iam := loadAccess(t, account, terraform+rolePolicy("deploy", "*"))
	for _, goal := range []string{GoalClusterAdmin, GoalAWSAdmin} {
		if got := wayTexts(mustPaths(t, snap, iam, PathOptions{Goal: goal}).Paths); len(got) > 0 {
			t.Errorf("to %s: paths = %q, want none", goal, got)
		}
	}
}

// The pod does not get the administrator role, but whoever else gets the role of the pod does.
func TestPaths_AnAdministratorRoleIsListedIfASessionWithoutTagsGetsIt(t *testing.T) {
	const (
		account = "{apiVersion: v1, kind: ServiceAccount, metadata: {name: bot, namespace: agents}}\n"
		podOnly = `Principal = { Service = "pods.eks.amazonaws.com" } }`
	)
	terraform := strings.Replace(accessTerraform, `["sts:AssumeRole", "sts:TagSession"], Principal = { AWS`, `"sts:AssumeRole", Principal = { AWS`, 1)
	terraform = strings.Replace(terraform, podOnly, podOnly+`, { Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = "arn:aws:iam::111122223333:root" } }`, 1)
	snap, iam := loadAccess(t, account, terraform+rolePolicy("deploy", "*"))
	want := []string{"IAMRole/bot: assume-role IAMRole/deploy, iam-policy aws-admin", "IAMRole/deploy: iam-policy aws-admin"}
	got := wayTexts(mustPaths(t, snap, iam, PathOptions{Goal: GoalAWSAdmin}).Paths)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("paths = %q, want %q", got, want)
	}
}

// The output of "aws iam get-role-policy" has no trust policy, so it says nothing about the tags.
func TestPaths_ARecordOfAPolicyAloneChangesNothingAboutTheTags(t *testing.T) {
	const account = "{apiVersion: v1, kind: ServiceAccount, metadata: {name: bot, namespace: agents}}\n"
	terraform := strings.Replace(accessTerraform, `["sts:AssumeRole", "sts:TagSession"], Principal = { AWS`, `"sts:AssumeRole", Principal = { AWS`, 1)
	for _, name := range []string{"bot", "deploy"} {
		dir := t.TempDir()
		for file, text := range map[string]string{
			"app/main.tf":  terraform + association("deploy", "AmazonEKSClusterAdminPolicy", `type = "cluster"`),
			"extra/x.json": `{"RoleName": "` + name + `", "PolicyName": "read", "PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}}`,
		} {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(file)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		iam, err := eks.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		snap, _ := loadAccess(t, account, "")
		if got := wayTexts(mustPaths(t, snap, iam, PathOptions{Goal: GoalClusterAdmin}).Paths); !slices.Equal(got, []string{"IAMRole/deploy: full-control cluster-admin"}) {
			t.Errorf("a policy of %s: paths = %q", name, got)
		}
	}
}

func TestPaths_AskedAboutARoleThatRefusesTheTags(t *testing.T) {
	const account = "{apiVersion: v1, kind: ServiceAccount, metadata: {name: bot, namespace: agents}}\n"
	atDeploy := association("deploy", "AmazonEKSViewPolicy", `type = "cluster"`)
	terraform := strings.Replace(accessTerraform, `["sts:AssumeRole", "sts:TagSession"], Principal = { AWS`, `"sts:AssumeRole", Principal = { AWS`, 1)
	for _, tt := range []struct {
		terraform string
		want      []string
	}{
		{accessTerraform, []string{"IAMRole/bot: assume-role IAMRole/deploy", "ServiceAccount/agents/bot: iam-role IAMRole/bot, assume-role IAMRole/deploy"}},
		{terraform, []string{}},
	} {
		snap, iam := loadAccess(t, account, tt.terraform+atDeploy)
		if got := wayTexts(mustPaths(t, snap, iam, PathOptions{Goal: "iamrole:deploy"}).Paths); !slices.Equal(got, tt.want) {
			t.Errorf("paths = %q, want %q", got, tt.want)
		}
	}
}

// A pod that mounts no token of its ServiceAccount still has the IAM role, with the tags.
func TestComparePaths_ANewPodWithOnlyAnIAMRoleHasTheTags(t *testing.T) {
	const (
		admin = "{apiVersion: v1, kind: ServiceAccount, metadata: {name: bot, namespace: agents}}\n---\n" +
			"{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: bot}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}, subjects: [{kind: ServiceAccount, name: bot, namespace: agents}]}\n"
		pod = "{apiVersion: v1, kind: Pod, metadata: {name: new, namespace: agents}, spec: {serviceAccountName: bot, automountServiceAccountToken: false}}"
	)
	refusing := strings.Replace(accessTerraform, `["sts:AssumeRole", "sts:TagSession"], Principal = { AWS`, `"sts:AssumeRole", Principal = { AWS`, 1)
	for want, terraform := range []string{refusing, accessTerraform} {
		snap, iam := loadAccess(t, admin, terraform+association("deploy", "AmazonEKSClusterAdminPolicy", `type = "cluster"`))
		after, both, err := snap.With([]string{"-"}, strings.NewReader(pod), "")
		if err != nil {
			t.Fatal(err)
		}
		c, err := ComparePaths(snap, after, both, iam, PathOptions{Goal: GoalClusterAdmin})
		if err != nil {
			t.Fatal(err)
		}
		if len(c.AddedForPods) != want {
			t.Errorf("added for pods = %+v, want %d", c.AddedForPods, want)
		}
	}
}
