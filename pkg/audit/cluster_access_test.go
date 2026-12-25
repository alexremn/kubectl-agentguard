package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

const accessTerraform = `
resource "aws_iam_role" "bot" {
  name               = "bot"
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ["sts:AssumeRole", "sts:TagSession"], Principal = { Service = "pods.eks.amazonaws.com" } }] })
}
resource "aws_iam_role_policy" "bot" {
  role   = aws_iam_role.bot.name
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.deploy.arn }] })
}
resource "aws_iam_role" "deploy" {
  name               = "deploy"
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ["sts:AssumeRole", "sts:TagSession"], Principal = { AWS = aws_iam_role.bot.arn } }] })
}
resource "aws_eks_pod_identity_association" "bot" {
  cluster_name    = "prod"
  namespace       = "agents"
  service_account = "bot"
  role_arn        = aws_iam_role.bot.arn
}
`

const accessManifest = `
apiVersion: v1
kind: List
items:
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: bot, namespace: agents}}
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: strong, namespace: shop}}
- {apiVersion: v1, kind: ServiceAccount, metadata: {name: irsa, namespace: agents, annotations: {eks.amazonaws.com/role-arn: "arn:aws:iam::111122223333:role/elsewhere"}}}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: strong}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}, subjects: [{kind: ServiceAccount, name: strong, namespace: shop}]}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: ops}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}, subjects: [{kind: Group, name: ops}, {kind: User, name: ann}]}
`

func awsAuth(lines string) string {
	return "\n---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: aws-auth, namespace: kube-system}\ndata:\n  mapRoles: |\n" + lines
}

func association(role, policy, scope string) string {
	return `
resource "aws_eks_access_policy_association" "` + role + policy + `" {
  cluster_name  = "prod"
  principal_arn = "arn:aws:iam::111122223333:role/` + role + `"
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/` + policy + `"
  access_scope {
    ` + scope + `
  }
}
`
}

func loadAccess(t *testing.T, manifest, terraform string) (*kube.Snapshot, *eks.Inventory) {
	t.Helper()
	snap, err := kube.LoadFiles([]string{"-"}, strings.NewReader(manifest), "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(terraform), 0o600); err != nil {
		t.Fatal(err)
	}
	iam, err := eks.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return snap, iam
}

// wayTexts writes every path as "<from>: <kind> <to>, ...".
func wayTexts(paths []Path) []string {
	out := make([]string, 0, len(paths))
	for i := range paths {
		steps := make([]string, 0, len(paths[i].Steps))
		for j := range paths[i].Steps {
			steps = append(steps, paths[i].Steps[j].Kind+" "+paths[i].Steps[j].To)
		}
		out = append(out, paths[i].From.String()+": "+strings.Join(steps, ", "))
	}
	slices.Sort(out)
	return out
}

func TestPaths_FollowsIAMRolesIntoTheCluster(t *testing.T) {
	const strong = "ServiceAccount/shop/strong: full-control cluster-admin"
	known := []string{"Group/ops: full-control cluster-admin", strong, "User/ann: full-control cluster-admin"}
	for _, tt := range []struct {
		name, manifest, terraform string
		want                      []string // besides known
	}{
		{"no access", "", "", nil},
		{"a policy for the whole cluster", "", association("ci", "AmazonEKSClusterAdminPolicy", `type = "cluster"`), []string{"IAMRole/ci: full-control cluster-admin"}},
		{"a policy for a harmless namespace", "", association("ci", "AmazonEKSClusterAdminPolicy", "type = \"namespace\"\n namespaces = [\"dev\"]"), nil},
		{"a policy for the namespace of a strong account", "", association("ci", "AmazonEKSEditPolicy", "type = \"namespace\"\n namespaces = [\"sh*\"]"),
			[]string{"IAMRole/ci: run-as ServiceAccount/shop/strong, full-control cluster-admin"}},
		{"a policy for namespaces with other names", "", association("ci", "AmazonEKSEditPolicy", "type = \"namespace\"\n namespaces = [\"dev-*\"]"), nil},
		{"a policy that only reads", "", association("ci", "AmazonEKSViewPolicy", `type = "cluster"`), nil},
		{"system:masters in aws-auth", awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', groups: ['system:masters']}\n"), "", []string{"IAMRole/ci: eks-access cluster-admin"}},
		{"a group that has a binding", awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', groups: [ops]}\n"), "", []string{"IAMRole/ci: eks-access Group/ops, full-control cluster-admin"}},
		{"a username that has a binding", awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', username: ann}\n"), "", []string{"IAMRole/ci: eks-access User/ann, full-control cluster-admin"}},
		{"a username that whoever signs in chooses", awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', username: '{{SessionName}}'}\n"), "", []string{"IAMRole/ci: eks-access User/ann, full-control cluster-admin"}},
		{"a username of which another part is fixed", awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', username: 'ci:{{SessionName}}'}\n"), "", nil},
		{"a group that whoever signs in chooses", awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', groups: ['{{SessionName}}']}\n"), "", []string{"IAMRole/ci: eks-access Group/ops, full-control cluster-admin"}},
		{"a group that can become system:masters", awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', groups: ['system:{{SessionNameRaw}}']}\n"), "", []string{"IAMRole/ci: eks-access cluster-admin"}},
		{"a username with the account", awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', username: 'ann-{{AccountID}}'}\n") +
			"\n---\n{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: acc}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}, subjects: [{kind: User, name: ann-111122223333}]}" +
			"\n---\n{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: acc2}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}, subjects: [{kind: User, name: ann-111122223333}]}", "",
			[]string{"IAMRole/ci: eks-access User/ann-111122223333, full-control cluster-admin", "User/ann-111122223333: full-control cluster-admin"}},
		{"a username with the account, next to one of another account", awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', username: 'ann-{{AccountID}}'}\n") +
			"\n---\n{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: acc}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}, subjects: [{kind: User, name: ann-999999999999}]}", "",
			[]string{"User/ann-999999999999: full-control cluster-admin"}},
		{"a username with an ID that AWS sets", awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', username: 'a{{AccessKeyID}}'}\n"), "", []string{"IAMRole/ci: eks-access User/ann, full-control cluster-admin"}},
		{"roles of two accounts with the same name", awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/elsewhere', groups: [none]}\n    - {rolearn: 'arn:aws:iam::999999999999:role/elsewhere', groups: [ops]}\n"), "",
			[]string{"IAMRole/999999999999:elsewhere: eks-access Group/ops, full-control cluster-admin"}},
		{"aws-auth without its namespace", strings.Replace(awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', groups: [ops]}\n"), ", namespace: kube-system", "", 1), "", []string{"IAMRole/ci: eks-access Group/ops, full-control cluster-admin"}},
		{"aws-auth with a list where a text belongs", strings.Replace(awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', groups: [ops]}\n"), "mapRoles: |", "mapRoles:", 1), "", []string{"IAMRole/ci: eks-access Group/ops, full-control cluster-admin"}},
		{"a role in capital letters, which AWS does not tell apart", awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/BOT', groups: ['system:masters']}\n"), "", []string{
			"IAMRole/bot: eks-access cluster-admin", "ServiceAccount/agents/bot: iam-role IAMRole/bot, eks-access cluster-admin"}},
		{"a pod with the role, by its annotation", "", association("elsewhere", "AmazonEKSClusterAdminPolicy", `type = "cluster"`), []string{
			"IAMRole/elsewhere: full-control cluster-admin", "ServiceAccount/agents/irsa: iam-role IAMRole/elsewhere, full-control cluster-admin"}},
		{"a pod with a role that can assume the role", "", association("deploy", "AmazonEKSClusterAdminPolicy", `type = "cluster"`), []string{
			"IAMRole/bot: assume-role IAMRole/deploy, full-control cluster-admin", "IAMRole/deploy: full-control cluster-admin",
			"ServiceAccount/agents/bot: iam-role IAMRole/bot, assume-role IAMRole/deploy, full-control cluster-admin"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			snap, iam := loadAccess(t, accessManifest+tt.manifest, accessTerraform+tt.terraform)
			report := mustPaths(t, snap, iam, PathOptions{Goal: GoalClusterAdmin})
			want := append(slices.Clone(known), tt.want...)
			slices.Sort(want)
			if got := wayTexts(report.Paths); !slices.Equal(got, want) {
				t.Errorf("paths = %q\nwant %q\nwarnings %q", got, want, report.Warnings)
			}
		})
	}
}

// Whoever signs in is in system:authenticated. A role that only leads to another one does not sign in.
func TestPaths_AnIAMRoleThatGetsInHasWhatEverybodyHas(t *testing.T) {
	const everybody = "\n---\n{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: all}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}, subjects: [{kind: Group, name: 'system:authenticated'}]}"
	snap, iam := loadAccess(t, accessManifest+everybody, accessTerraform+association("deploy", "AmazonEKSViewPolicy", `type = "cluster"`))
	got := wayTexts(mustPaths(t, snap, iam, PathOptions{Goal: GoalClusterAdmin}).Paths)
	for _, want := range []string{"IAMRole/deploy: full-control cluster-admin", "IAMRole/bot: assume-role IAMRole/deploy, full-control cluster-admin"} {
		if !slices.Contains(got, want) {
			t.Errorf("paths = %q, want %q", got, want)
		}
	}
}

func TestPaths_SystemMastersLeadsWhereverFullControlDoes(t *testing.T) {
	snap, iam := loadAccess(t, accessManifest+awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', groups: ['system:masters']}\n"), "")
	for _, goal := range []string{GoalClusterAdmin, GoalSecrets, "shop/strong", "user:ann", "group:ops"} {
		got := wayTexts(mustPaths(t, snap, iam, PathOptions{Goal: goal}).Paths)
		if !slices.ContainsFunc(got, func(way string) bool { return strings.HasPrefix(way, "IAMRole/ci: eks-access ") }) {
			t.Errorf("to %s: paths = %q, want one from IAMRole/ci", goal, got)
		}
	}
}

func TestPaths_NamesTheSourceOfAnIAMRolesAccess(t *testing.T) {
	snap, iam := loadAccess(t, accessManifest+awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/bot', groups: ['system:masters']}\n"), accessTerraform)
	report := mustPaths(t, snap, iam, PathOptions{From: &Subject{Kind: KindServiceAccount, Namespace: "agents", Name: "bot"}, Goal: GoalClusterAdmin})
	if len(report.Paths) != 1 || len(report.Paths[0].Steps) != 2 {
		t.Fatalf("paths = %q", wayTexts(report.Paths))
	}
	first, second := report.Paths[0].Steps[0], report.Paths[0].Steps[1]
	if first.Evidence.Summary != "Pod Identity association with IAM role bot" || first.Evidence.Source == nil {
		t.Errorf("first step = %+v", first)
	}
	if second.Evidence.Summary != "group system:masters, through aws-auth" || second.Evidence.Source == nil {
		t.Errorf("second step = %+v", second)
	}
}

func TestPaths_StartsAtAndEndsAtAnIAMRole(t *testing.T) {
	snap, iam := loadAccess(t, accessManifest, accessTerraform+association("deploy", "AmazonEKSClusterAdminPolicy", `type = "cluster"`))
	role, err := ParseSubject("iamrole:deploy")
	if err != nil {
		t.Fatal(err)
	}
	if got := wayTexts(mustPaths(t, snap, iam, PathOptions{From: &role, Goal: GoalClusterAdmin}).Paths); !slices.Equal(got, []string{"IAMRole/deploy: full-control cluster-admin"}) {
		t.Errorf("from the role = %q", got)
	}
	got := wayTexts(mustPaths(t, snap, iam, PathOptions{Goal: "iamrole:deploy"}).Paths)
	if !slices.Contains(got, "ServiceAccount/agents/bot: iam-role IAMRole/bot, assume-role IAMRole/deploy") {
		t.Errorf("to the role = %q", got)
	}
}

// who-can has no --iam-dir and answers from RBAC alone, as before.
func TestPaths_AskedAboutAPermissionLeavesOutIAMRoles(t *testing.T) {
	access, _, err := ParseAccess("get", "secrets", "", "")
	if err != nil {
		t.Fatal(err)
	}
	snap, _ := loadAccess(t, accessManifest+awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', groups: ['system:masters']}\n"), "")
	for _, way := range wayTexts(mustPaths(t, snap, nil, PathOptions{Access: access}).Paths) {
		if strings.HasPrefix(way, KindIAMRole) {
			t.Errorf("path %s", way)
		}
	}
}

func TestComparePaths_SeesAChangeOfAWSAuth(t *testing.T) {
	const nodes = "    - {rolearn: 'arn:aws:iam::111122223333:role/node', groups: ['system:nodes']}\n"
	const ci = "    - {rolearn: 'arn:aws:iam::111122223333:role/ci', groups: ['system:masters']}\n"
	for _, tt := range []struct {
		name, before, change string
		added, removed       []string
	}{
		{"a new line", nodes, nodes + ci, []string{"IAMRole/ci: eks-access cluster-admin"}, []string{}},
		{"the same again", nodes + ci, nodes + ci, []string{}, []string{}},
		{"a line that goes", nodes + ci, nodes, []string{}, []string{"IAMRole/ci: eks-access cluster-admin"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before, err := kube.LoadFiles([]string{"-"}, strings.NewReader(accessManifest+awsAuth(tt.before)), "")
			if err != nil {
				t.Fatal(err)
			}
			after, both, err := before.With([]string{"-"}, strings.NewReader(awsAuth(tt.change)), "")
			if err != nil {
				t.Fatal(err)
			}
			c, err := ComparePaths(before, after, both, nil, PathOptions{Goal: GoalClusterAdmin})
			if err != nil {
				t.Fatal(err)
			}
			if added, removed := wayTexts(c.Added), wayTexts(c.Removed); !slices.Equal(added, tt.added) || !slices.Equal(removed, tt.removed) {
				t.Errorf("added = %q, removed = %q", added, removed)
			}
		})
	}
}

// EKS mounts the token for the role also when the pod does not want that of the ServiceAccount, and the way over the role
// need not be the shortest one.
func TestComparePaths_ANewPodWithoutATokenGetsInWithItsIAMRole(t *testing.T) {
	const direct = "\n---\n{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: bot}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}, subjects: [{kind: ServiceAccount, name: bot, namespace: agents}]}"
	const pod = "{apiVersion: v1, kind: Pod, metadata: {name: new, namespace: agents}, spec: {serviceAccountName: bot, automountServiceAccountToken: false}}"
	for _, manifest := range []string{"", direct} {
		snap, iam := loadAccess(t, accessManifest+manifest, accessTerraform+association("bot", "AmazonEKSClusterAdminPolicy", `type = "cluster"`))
		after, both, err := snap.With([]string{"-"}, strings.NewReader(pod), "")
		if err != nil {
			t.Fatal(err)
		}
		c, err := ComparePaths(snap, after, both, iam, PathOptions{Goal: GoalClusterAdmin})
		if err != nil {
			t.Fatal(err)
		}
		if len(c.AddedForPods) != 1 || len(c.AddedForPods[0].Steps) != 2 || c.AddedForPods[0].Steps[0].Kind != "iam-role" {
			t.Errorf("added for pods = %+v, want the way over the IAM role", c.AddedForPods)
		}
	}
}

// openRoles writes roles that trust their account and may assume every role.
func openRoles(names ...string) string {
	var out strings.Builder
	for _, name := range names {
		out.WriteString(`
resource "aws_iam_role" "` + name + `" {
  name               = "` + name + `"
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = "arn:aws:iam::111122223333:root" } }] })
}
resource "aws_iam_role_policy" "` + name + `" {
  role   = aws_iam_role.` + name + `.name
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = "*" }] })
}
`)
	}
	return out.String()
}

func TestPaths_FollowsRolesThatMayAssumeEveryRole(t *testing.T) {
	snap, iam := loadAccess(t, accessManifest, openRoles("a", "b")+association("a", "AmazonEKSClusterAdminPolicy", `type = "cluster"`))
	report := mustPaths(t, snap, iam, PathOptions{From: &Subject{Kind: KindIAMRole, Name: "b"}, Goal: GoalClusterAdmin})
	if got := wayTexts(report.Paths); !slices.Equal(got, []string{"IAMRole/b: assume-role IAMRole/a, full-control cluster-admin"}) {
		t.Fatalf("paths = %q", got)
	}
	if got := report.Paths[0].Steps[0].Evidence.Summary; got != "sts:AssumeRole on IAM role a" {
		t.Errorf("evidence = %q", got)
	}
}

// Every pair of the roles is a step; written down one by one, they would take gigabytes.
func TestPaths_ManyRolesThatMayAssumeEachOtherStaySmall(t *testing.T) {
	names := make([]string, 600)
	for i := range names {
		names[i] = fmt.Sprintf("role%d", i)
	}
	snap, iam := loadAccess(t, accessManifest, openRoles(names...)+association("role0", "AmazonEKSClusterAdminPolicy", `type = "cluster"`))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	mustPaths(t, snap, iam, PathOptions{Goal: GoalClusterAdmin})
	runtime.ReadMemStats(&after)
	const limit = 50 << 20
	if used := after.TotalAlloc - before.TotalAlloc; used > limit {
		t.Errorf("allocated %d MiB, want at most %d", used>>20, limit>>20)
	}
}

func TestPaths_RolesWithTheSameNameGiveTheSameOutputEveryTime(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"a": openRoles("ci"), "b": openRoles("ci"), "entry": openRoles("target") + association("target", "AmazonEKSClusterAdminPolicy", `type = "cluster"`),
	} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, "main.tf"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap, _ := loadAccess(t, accessManifest, "")
	for range 60 {
		iam, err := eks.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		report := mustPaths(t, snap, iam, PathOptions{From: &Subject{Kind: KindIAMRole, Name: "ci"}, Goal: GoalClusterAdmin})
		if len(report.Paths) != 1 || !strings.HasSuffix(report.Paths[0].Steps[0].Evidence.Source.File, "a/main.tf") {
			t.Fatalf("paths = %+v, want one that begins in a/main.tf", report.Paths)
		}
	}
}

func TestPaths_SaysWhenARoleWithoutAKnownNameCouldBeTheOneThatGetsIn(t *testing.T) {
	masters := func(role string) string {
		return accessManifest + awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/"+role+"', groups: ['system:masters']}\n")
	}
	computed := strings.Replace(accessTerraform, `"bot"
  assume`, `"${var.env}-bot"
  assume`, 1)
	for _, tt := range []struct {
		name, manifest, terraform string
		want                      bool
	}{
		{"the name fits", masters("prod-bot"), computed, true},
		{"the name does not fit", masters("prod-ci"), computed, false},
		{"another role has the name", masters("prod-bot"), computed + openRoles("prod-bot"), false},
		{"the name is known", masters("prod-bot"), accessTerraform, false},
	} {
		snap, iam := loadAccess(t, tt.manifest, tt.terraform)
		report := mustPaths(t, snap, iam, PathOptions{Goal: GoalClusterAdmin})
		if got := strings.Contains(strings.Join(report.Warnings, "\n"), "could be prod-bot"); got != tt.want {
			t.Errorf("%s: warnings = %q, want one: %t", tt.name, report.Warnings, tt.want)
		}
	}
}

func TestPaths_NotesThatAUsernameDependsOnTheSession(t *testing.T) {
	snap, iam := loadAccess(t, accessManifest+awsAuth("    - {rolearn: 'arn:aws:iam::111122223333:role/ci', username: '{{SessionName}}'}\n"), "")
	report := mustPaths(t, snap, iam, PathOptions{From: &Subject{Kind: KindIAMRole, Name: "ci"}, Goal: GoalClusterAdmin})
	if len(report.Paths) != 1 || !strings.Contains(report.Paths[0].Steps[0].Note, "session") {
		t.Errorf("paths = %+v, want a note about the session", report.Paths)
	}
}

func TestPaths_RefusesAccessPoliciesThatWouldTakeTooMuchMemory(t *testing.T) {
	arns, namespaces := make([]string, 400), make([]string, 500)
	for i := range arns {
		arns[i] = fmt.Sprintf(`"arn:aws:iam::111122223333:role/r%d"`, i)
	}
	for i := range namespaces {
		namespaces[i] = fmt.Sprintf(`"n%d"`, i)
	}
	snap, iam := loadAccess(t, accessManifest, `
resource "aws_eks_access_policy_association" "all" {
  for_each      = toset([`+strings.Join(arns, ", ")+`])
  cluster_name  = "prod"
  principal_arn = each.value
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy"
  access_scope {
    type       = "namespace"
    namespaces = [`+strings.Join(namespaces, ", ")+`]
  }
}
`)
	if _, err := Paths(snap, iam, PathOptions{Goal: GoalClusterAdmin}); err == nil || !strings.Contains(err.Error(), "access policies") {
		t.Errorf("Paths() error = %v, want one about the access policies", err)
	}
	if _, err := ComparePaths(snap, snap, snap, iam, PathOptions{Goal: GoalClusterAdmin}); err == nil {
		t.Error("ComparePaths() error = nil")
	}
}

// Whoever writes a change can name a role of another account like one that has access already.
func TestComparePaths_SeesARoleOfAnotherAccount(t *testing.T) {
	line := func(account, role string) string {
		return "    - {rolearn: 'arn:aws:iam::" + account + ":role/" + role + "', groups: ['system:masters']}\n"
	}
	const own, other = "111122223333", "999999999999"
	reference := `
resource "aws_eks_access_policy_association" "bot" {
  cluster_name  = "prod"
  principal_arn = aws_iam_role.bot.arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"
  access_scope { type = "cluster" }
}
`
	for _, tt := range []struct {
		name, before, change, terraform string
		want                            []string
	}{
		{"next to that of the own account", line(own, "ci"), line(own, "ci") + line(other, "ci"), "", []string{"IAMRole/999999999999:ci: eks-access cluster-admin"}},
		{"instead of it", line(own, "ci"), line(other, "ci"), "", []string{"IAMRole/999999999999:ci: eks-access cluster-admin"}},
		{"next to an access entry by reference", "    []\n", line(other, "bot"), accessTerraform + reference, []string{"IAMRole/999999999999:bot: eks-access cluster-admin"}},
		{"next to a role that leads to one with access", "    []\n", line(other, "bot"), accessTerraform + association("deploy", "AmazonEKSClusterAdminPolicy", `type = "cluster"`),
			[]string{"IAMRole/999999999999:bot: eks-access cluster-admin"}},
		{"a role of Terraform gets in for the first time", "    []\n", line(own, "bot"), accessTerraform,
			[]string{"IAMRole/111122223333:bot: eks-access cluster-admin", "IAMRole/bot: eks-access cluster-admin", "ServiceAccount/agents/bot: iam-role IAMRole/bot, eks-access cluster-admin"}},
		{"two new roles with the same name", "    []\n", line(own, "ci") + line(other, "ci"), "", []string{"IAMRole/999999999999:ci: eks-access cluster-admin", "IAMRole/ci: eks-access cluster-admin"}},
		{"the same account", line(own, "ci"), line(own, "CI"), "", []string{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before, iam := loadAccess(t, accessManifest+awsAuth(tt.before), tt.terraform)
			after, both, err := before.With([]string{"-"}, strings.NewReader(awsAuth(tt.change)), "")
			if err != nil {
				t.Fatal(err)
			}
			c, err := ComparePaths(before, after, both, iam, PathOptions{Goal: GoalClusterAdmin})
			if err != nil {
				t.Fatal(err)
			}
			if got := wayTexts(c.Added); !slices.Equal(got, tt.want) {
				t.Errorf("added = %q, want %q", got, tt.want)
			}
		})
	}
}
