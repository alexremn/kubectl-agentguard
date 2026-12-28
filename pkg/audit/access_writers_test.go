package audit

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// writer returns the ServiceAccount ops/sync with the rules in kube-system, or everywhere without a namespace.
func writer(namespace, rules string) string {
	const subjects = "subjects: [{kind: ServiceAccount, name: sync, namespace: ops}]}\n"
	account := "\n---\n{apiVersion: v1, kind: ServiceAccount, metadata: {name: sync, namespace: ops}}\n---\n"
	if namespace == "" {
		return account + "{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: sync}, rules: " + rules + "}\n---\n" +
			"{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: sync}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: sync}, " + subjects
	}
	return account + "{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: sync, namespace: " + namespace + "}, rules: " + rules + "}\n---\n" +
		"{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: sync, namespace: " + namespace + "}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: sync}, " + subjects
}

const (
	awsNode    = "\n---\n{apiVersion: v1, kind: ServiceAccount, metadata: {name: aws-node, namespace: kube-system}}\n"
	configMaps = "[{apiGroups: [''], resources: [configmaps], verbs: [get, update]}]"
	syncPath   = "ServiceAccount/ops/sync: edit-aws-auth cluster-admin"
)

func TestPaths_WhoMayChangeAWSAuthGetsTheCluster(t *testing.T) {
	for _, tt := range []struct {
		name, manifest, terraform string
		want                      []string
	}{
		{"with aws-auth in the input", writer("kube-system", configMaps) + awsAuth("    []\n"), "", []string{syncPath}},
		{"with the ServiceAccount of the network plugin of EKS", writer("kube-system", configMaps) + awsNode, "", []string{syncPath}},
		{"with a Pod Identity association", writer("kube-system", configMaps), accessTerraform, []string{syncPath}},
		{"by patch, cluster-wide", writer("", "[{apiGroups: [''], resources: ['*'], verbs: [patch], resourceNames: [aws-auth]}]") + awsNode, "", []string{syncPath}},
		{"by delete and create", writer("kube-system", "[{apiGroups: [''], resources: [configmaps], verbs: [create]}, {apiGroups: [''], resources: [configmaps], verbs: [delete], resourceNames: [aws-auth]}]") + awsNode, "",
			[]string{syncPath}},
		{"with all rights in kube-system", writer("kube-system", "[{apiGroups: ['*'], resources: ['*'], verbs: ['*']}]") + awsNode, "", []string{"ServiceAccount/ops/sync: full-control cluster-admin"}},
		{"with the right to give itself all rights there", writer("kube-system", "[{apiGroups: [rbac.authorization.k8s.io], resources: [roles], verbs: [escalate, update]}]") + awsNode, "",
			[]string{"ServiceAccount/ops/sync: rbac-escalate cluster-admin"}},
		{"with that right in every namespace", writer("", "[{apiGroups: [rbac.authorization.k8s.io], resources: [roles], verbs: [escalate, update]}]") + awsNode, "",
			[]string{"ServiceAccount/ops/sync: rbac-escalate cluster-admin"}},
		{"with an access entry that cannot be read", writer("kube-system", configMaps), `
resource "aws_eks_access_entry" "x" {
  cluster_name  = "prod"
  principal_arn = var.arn
}
`, []string{syncPath}},
		{"not on another cluster", writer("kube-system", configMaps), "", nil},
		{"not in another namespace", writer("shop", configMaps) + awsNode, "", nil},
		{"not for a ConfigMap of another name", writer("kube-system", "[{apiGroups: [''], resources: [configmaps], verbs: [update, delete], resourceNames: [lock]}, {apiGroups: [''], resources: [configmaps], verbs: [create]}]") + awsNode, "", nil},
		{"not with create alone", writer("kube-system", "[{apiGroups: [''], resources: [configmaps], verbs: [create, get]}]") + awsNode, "", nil},
		{"not with delete alone", writer("kube-system", "[{apiGroups: [''], resources: [configmaps], verbs: [delete]}]") + awsNode, "", nil},
		{"not with read rights", writer("kube-system", "[{apiGroups: [''], resources: [configmaps], verbs: [get, list, watch]}]") + awsNode, "", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			snap, iam := loadAccess(t, tt.manifest, tt.terraform)
			report := mustPaths(t, snap, iam, PathOptions{Goal: GoalClusterAdmin})
			if got := wayTexts(report.Paths); !slices.Equal(got, tt.want) && len(got)+len(tt.want) > 0 {
				t.Fatalf("paths = %q, want %q", got, tt.want)
			}
			for i := range report.Paths {
				if note := report.Paths[i].Steps[0].Note; note != "if the cluster still reads aws-auth" {
					t.Errorf("note = %q", note)
				}
			}
		})
	}
}

// So does whoever may write an Application, if a project allows the ConfigMaps of kube-system.
func TestPaths_AnApplicationChangesAWSAuth(t *testing.T) {
	const argoCD = `
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: argocd, namespace: argocd}}
---
{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: c, namespace: argocd}, spec: {template: {spec: {serviceAccountName: argocd, containers: [{name: c, args: [argocd-application-controller]}]}}}}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: argocd}, rules: [{apiGroups: ['*'], resources: ['*'], verbs: ['*']}]}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: argocd}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: argocd}, subjects: [{kind: ServiceAccount, name: argocd, namespace: argocd}]}
---
{apiVersion: argoproj.io/v1alpha1, kind: AppProject, metadata: {name: default, namespace: argocd}, spec: {destinations: [{server: '*', namespace: kube-system}], namespaceResourceWhitelist: [{%s}]}}
`
	from := Subject{Kind: KindServiceAccount, Namespace: "ops", Name: "sync"}
	for _, tt := range []struct{ name, kind, more, want string }{
		{"ConfigMaps", "group: '', kind: ConfigMap", awsNode, "argocd-app cluster-admin"},
		{"RoleBindings, with which it can give itself the right", "group: rbac.authorization.k8s.io, kind: RoleBinding", awsNode, "argocd-app cluster-admin"},
		{"not with a pod there, which leads elsewhere", "group: apps, kind: Deployment", awsNode, "argocd-app ServiceAccount/argocd/argocd > full-control cluster-admin"},
		{"not with other kinds", "group: '', kind: Service", awsNode, ""},
		{"not on another cluster", "group: '', kind: ConfigMap", "", ""},
	} {
		manifest := strings.ReplaceAll(writer("kube-system", "[{apiGroups: [argoproj.io], resources: [applications], verbs: [create]}]"), "namespace: kube-system", "namespace: argocd")
		snap, iam := loadAccess(t, manifest+fmt.Sprintf(argoCD, tt.kind)+tt.more, "")
		report := mustPaths(t, snap, iam, PathOptions{From: &from, Goal: GoalClusterAdmin})
		if got := route(report, from, GoalClusterAdmin); got != tt.want {
			t.Errorf("%s: route = %q, want %q", tt.name, got, tt.want)
			continue
		}
		if tt.want != "argocd-app cluster-admin" {
			continue
		}
		if note := report.Paths[0].Steps[0].Note; !strings.Contains(note, "what a project (AppProject) allows") || !strings.Contains(note, awsAuthNote) {
			t.Errorf("%s: note = %q", tt.name, note)
		}
	}
}

// Somebody with an access policy for kube-system can change it too.
func TestPaths_AnIAMRoleThatMayChangeAWSAuthGetsTheCluster(t *testing.T) {
	snap, iam := loadAccess(t, awsNode, association("ci", "AmazonEKSEditPolicy", "type = \"namespace\"\n namespaces = [\"kube-system\"]"))
	if got := wayTexts(mustPaths(t, snap, iam, PathOptions{Goal: GoalClusterAdmin}).Paths); !slices.Equal(got, []string{"IAMRole/ci: edit-aws-auth cluster-admin"}) {
		t.Errorf("paths = %q", got)
	}
}

func rolePolicy(role, action string) string {
	return `
resource "aws_iam_role_policy" "` + role + `-extra" {
  name   = "extra"
  role   = "` + role + `"
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "` + action + `", Resource = "*" }] })
}
`
}

func TestPaths_WhoAdministersAWSGetsTheCluster(t *testing.T) {
	const accounts = "\n---\n{apiVersion: v1, kind: ServiceAccount, metadata: {name: bot, namespace: agents}}\n"
	direct := []string{"IAMRole/bot: grant-access cluster-admin", "ServiceAccount/agents/bot: iam-role IAMRole/bot, grant-access cluster-admin"}
	for _, tt := range []struct {
		name, terraform string
		want            []string
	}{
		{"nothing of the kind", accessTerraform, nil},
		{"a pod with a role that may create access entries", accessTerraform + rolePolicy("bot", "eks:CreateAccessEntry"), direct},
		{"a pod with a role that may change its own policies", accessTerraform + rolePolicy("bot", "iam:PutRolePolicy"), direct},
		{"a pod with a role that can assume such a role", accessTerraform + rolePolicy("deploy", "*"), []string{
			"IAMRole/bot: assume-role IAMRole/deploy, grant-access cluster-admin", "IAMRole/deploy: grant-access cluster-admin",
			"ServiceAccount/agents/bot: iam-role IAMRole/bot, assume-role IAMRole/deploy, grant-access cluster-admin"}},
		{"a role that no pod gets", accessTerraform + openRoles("admin") + rolePolicy("admin", "*"), nil},
		{"a role that somebody with access gets", openRoles("admin", "ci") + rolePolicy("admin", "*") + association("ci", "AmazonEKSViewPolicy", `type = "cluster"`), []string{
			"IAMRole/admin: grant-access cluster-admin", "IAMRole/ci: assume-role IAMRole/admin, grant-access cluster-admin"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			snap, iam := loadAccess(t, accounts, tt.terraform)
			report := mustPaths(t, snap, iam, PathOptions{Goal: GoalClusterAdmin})
			if got := wayTexts(report.Paths); !slices.Equal(got, tt.want) && len(got)+len(tt.want) > 0 {
				t.Fatalf("paths = %q, want %q", got, tt.want)
			}
			for i := range report.Paths {
				steps := report.Paths[i].Steps
				if last := steps[len(steps)-1]; !strings.Contains(last.Evidence.Summary, " allows ") || last.Note != "" {
					t.Errorf("last step = %+v", last)
				}
			}
		})
	}
}

// Both ways have one step, and only that over aws-auth may no longer work.
func TestPaths_PrefersTheAccessEntryToAWSAuth(t *testing.T) {
	snap, iam := loadAccess(t, awsNode, accessTerraform+rolePolicy("bot", "*")+association("bot", "AmazonEKSEditPolicy", "type = \"namespace\"\n namespaces = [\"kube-system\"]"))
	role := Subject{Kind: KindIAMRole, Name: "bot"}
	if got := wayTexts(mustPaths(t, snap, iam, PathOptions{From: &role, Goal: GoalClusterAdmin}).Paths); !slices.Equal(got, []string{"IAMRole/bot: grant-access cluster-admin"}) {
		t.Errorf("paths = %q", got)
	}
}

func TestPaths_AnAdministratorRoleIsOneByItsOwnPolicy(t *testing.T) {
	const accounts = "\n---\n{apiVersion: v1, kind: ServiceAccount, metadata: {name: bot, namespace: agents}}\n"
	snap, iam := loadAccess(t, accounts, accessTerraform+rolePolicy("deploy", "*"))
	want := []string{"IAMRole/bot: assume-role IAMRole/deploy, iam-policy aws-admin", "IAMRole/deploy: iam-policy aws-admin", "ServiceAccount/agents/bot: iam-role aws-admin"}
	if got := wayTexts(mustPaths(t, snap, iam, PathOptions{Goal: GoalAWSAdmin}).Paths); !slices.Equal(got, want) {
		t.Errorf("paths = %q, want %q", got, want)
	}
}

func TestComparePaths_SeesNewRightsToChangeAWSAuth(t *testing.T) {
	const annotated = "\n---\n{apiVersion: v1, kind: ServiceAccount, metadata: {name: new, namespace: shop, annotations: {eks.amazonaws.com/role-arn: 'arn:aws:iam::111122223333:role/x'}}}\n"
	for _, tt := range []struct {
		name, before, change string
		want                 []string
	}{
		{"a new right", awsNode, writer("kube-system", configMaps), []string{syncPath}},
		{"a right that was there", awsNode + writer("kube-system", configMaps), writer("kube-system", configMaps), []string{}},
		{"the first sign that this is EKS adds no right", writer("kube-system", configMaps), annotated, []string{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before, err := kube.LoadFiles([]string{"-"}, strings.NewReader(tt.before), "")
			if err != nil {
				t.Fatal(err)
			}
			after, both, err := before.With([]string{"-"}, strings.NewReader(tt.change), "")
			if err != nil {
				t.Fatal(err)
			}
			c, err := ComparePaths(before, after, both, nil, PathOptions{Goal: GoalClusterAdmin})
			if err != nil {
				t.Fatal(err)
			}
			if got := wayTexts(c.Added); !slices.Equal(got, tt.want) {
				t.Errorf("added = %q, want %q", got, tt.want)
			}
		})
	}
}

// who-can answers from RBAC alone, as for the access of IAM roles.
func TestPaths_AskedAboutAPermissionLeavesOutAWSAuth(t *testing.T) {
	access, _, err := ParseAccess("get", "nodes", "", "")
	if err != nil {
		t.Fatal(err)
	}
	snap, _ := loadAccess(t, writer("kube-system", configMaps)+awsNode, "")
	if got := wayTexts(mustPaths(t, snap, nil, PathOptions{Access: access}).Paths); len(got) > 0 {
		t.Errorf("paths = %q", got)
	}
}

// A cluster may no longer read aws-auth. So a way over it must not hide a new one that always works.
func TestComparePaths_AWSAuthDoesNotHideAWayThatAlwaysWorks(t *testing.T) {
	const (
		admin    = "\n---\n{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: more}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}, subjects: [{kind: ServiceAccount, name: sync, namespace: ops}]}\n"
		webhooks = "\n---\n{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: hooks}, rules: [{apiGroups: [admissionregistration.k8s.io], resources: [mutatingwebhookconfigurations], verbs: [create]}]}\n" +
			"---\n{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: hooks}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: hooks}, subjects: [{kind: ServiceAccount, name: sync, namespace: ops}]}\n"
		pod        = "\n---\n{apiVersion: v1, kind: Pod, metadata: {name: new, namespace: ops}, spec: {serviceAccountName: sync}}\n"
		everything = "[{apiGroups: ['*'], resources: ['*'], verbs: ['*']}]"
	)
	for _, tt := range []struct {
		name, before, change string
		added, pods          []string
	}{
		{"next to a right on aws-auth", writer("kube-system", configMaps), admin, []string{"ServiceAccount/ops/sync: full-control cluster-admin"}, nil},
		{"next to all rights in its namespace", writer("kube-system", everything), webhooks, []string{"ServiceAccount/ops/sync: admission-control cluster-admin"}, nil},
		{"both at once are one path", "", writer("kube-system", configMaps) + admin, []string{"ServiceAccount/ops/sync: full-control cluster-admin"}, nil},
		{"with a pod that was there", writer("kube-system", configMaps) + pod, admin, []string{"ServiceAccount/ops/sync: full-control cluster-admin"}, nil},
		{"a new pod with only the right on aws-auth", writer("kube-system", configMaps), pod, nil, []string{"edit-aws-auth"}},
		{"a new pod together with the right", writer("kube-system", configMaps), admin + pod, []string{"ServiceAccount/ops/sync: full-control cluster-admin"}, nil},
		{"nothing new", writer("kube-system", configMaps) + admin, admin, nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before, err := kube.LoadFiles([]string{"-"}, strings.NewReader(awsNode+tt.before), "")
			if err != nil {
				t.Fatal(err)
			}
			after, both, err := before.With([]string{"-"}, strings.NewReader(tt.change), "")
			if err != nil {
				t.Fatal(err)
			}
			c, err := ComparePaths(before, after, both, nil, PathOptions{Goal: GoalClusterAdmin})
			if err != nil {
				t.Fatal(err)
			}
			var pods []string
			for i := range c.AddedForPods {
				pods = append(pods, c.AddedForPods[i].Steps[0].Kind)
			}
			if got := wayTexts(c.Added); !slices.Equal(got, tt.added) || !slices.Equal(pods, tt.pods) {
				t.Errorf("added = %q, for pods = %q; want %q and %q", got, pods, tt.added, tt.pods)
			}
		})
	}
}
