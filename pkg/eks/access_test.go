package eks

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func loadFile(t *testing.T, name, content string) *Inventory {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	inv, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

// accessTexts writes every access as "cluster kind/name groups policy namespaces".
func accessTexts(access []ClusterAccess) []string {
	out := make([]string, 0, len(access))
	for i := range access {
		a := &access[i]
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s/%s %s %s %s", a.Cluster, a.Principal.Kind, a.Principal.Name,
			strings.Join(a.Groups, ","), a.Policy, strings.Join(a.Namespaces, ","))))
	}
	slices.Sort(out)
	return out
}

func TestLoad_ReadsWhoGetsIntoAnEKSCluster(t *testing.T) {
	for _, tt := range []struct {
		name, file, content string
		want                []string
		warning             string
	}{
		{"Terraform with references", "main.tf", `
resource "aws_eks_cluster" "main" { name = "prod" }
resource "aws_iam_role" "ci" {
  name               = "ci"
  assume_role_policy = jsonencode({ Statement = [] })
}
resource "aws_iam_user" "ann" { name = "ann" }
resource "aws_eks_access_entry" "ci" {
  cluster_name      = aws_eks_cluster.main.name
  principal_arn     = aws_iam_role.ci.arn
  kubernetes_groups = ["deployers"]
}
resource "aws_eks_access_policy_association" "ann" {
  cluster_name  = "prod"
  principal_arn = aws_iam_user.ann.arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy"
  access_scope {
    type       = "namespace"
    namespaces = ["dev-*"]
  }
}
`, []string{"prod role/ci deployers", "prod user/ann  AmazonEKSEditPolicy dev-*"}, ""},
		{"Terraform with for_each", "main.tf", `
resource "aws_eks_access_entry" "all" {
  for_each          = toset(["arn:aws:iam::111122223333:role/a", "arn:aws:iam::111122223333:role/team/b"])
  cluster_name      = "prod"
  principal_arn     = each.value
  kubernetes_groups = ["ops"]
}
`, []string{"prod role/a ops", "prod role/b ops"}, ""},
		{"a cluster whose name Terraform computes", "main.tf", `
resource "aws_eks_cluster" "main" { name = var.name }
resource "aws_eks_access_entry" "x" {
  cluster_name  = aws_eks_cluster.main.name
  principal_arn = "arn:aws:iam::111122223333:role/x"
}
`, []string{"role/x"}, ""},
		{"a username that Terraform computes", "main.tf", `
resource "aws_eks_access_entry" "x" {
  cluster_name  = "prod"
  principal_arn = "arn:aws:iam::111122223333:role/x"
  user_name     = var.username
}
`, []string{"prod role/x"}, "aws_eks_access_entry.x: user_name"},
		{"an entry of a node", "main.tf", `
resource "aws_eks_access_entry" "node" {
  cluster_name  = "prod"
  principal_arn = "arn:aws:iam::111122223333:role/node"
  type          = "EC2_LINUX"
}
`, []string{}, ""},
		{"a principal that Terraform computes", "main.tf", `
resource "aws_eks_access_entry" "x" {
  cluster_name  = "prod"
  principal_arn = var.arn
}
`, []string{}, "aws_eks_access_entry.x: principal_arn"},
		{"groups that Terraform computes", "main.tf", `
resource "aws_eks_access_entry" "x" {
  cluster_name      = "prod"
  principal_arn     = "arn:aws:iam::111122223333:role/x"
  kubernetes_groups = var.groups
}
`, []string{"prod role/x"}, "aws_eks_access_entry.x: kubernetes_groups"},
		{"a scope that Terraform computes counts as the cluster", "main.tf", `
resource "aws_eks_access_policy_association" "x" {
  cluster_name  = "prod"
  principal_arn = "arn:aws:iam::111122223333:role/x"
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
  access_scope {
    type       = "namespace"
    namespaces = var.namespaces
  }
}
`, []string{"prod role/x  AmazonEKSViewPolicy"}, "access_scope"},
		{"a policy that is not in the list", "main.tf", `
resource "aws_eks_access_policy_association" "x" {
  cluster_name  = "prod"
  principal_arn = "arn:aws:iam::111122223333:role/x"
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSNewPolicy"
  access_scope { type = "cluster" }
}
`, []string{"prod role/x  AmazonEKSNewPolicy"}, "AmazonEKSNewPolicy"},
		{"aws-auth in Terraform", "main.tf", `
resource "kubernetes_config_map" "auth" {
  metadata {
    name      = "aws-auth"
    namespace = "kube-system"
  }
  data = { mapRoles = yamlencode([]) }
}
`, []string{}, "aws-auth"},
		{"a plan", "plan.json", `{"planned_values": {"root_module": {"resources": [
{"type": "aws_eks_access_entry", "address": "e", "values": {"cluster_name": "prod", "principal_arn": "arn:aws:iam::111122223333:role/a", "kubernetes_groups": ["ops"], "type": "STANDARD"}},
{"type": "aws_eks_access_policy_association", "address": "p", "values": {"cluster_name": "prod", "principal_arn": "arn:aws:iam::111122223333:role/a",
  "policy_arn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy", "access_scope": [{"type": "namespace", "namespaces": ["shop"]}]}},
{"type": "kubernetes_config_map_v1", "address": "m", "values": {"metadata": [{"name": "aws-auth", "namespace": "kube-system"}], "data": {"mapUsers": "[{userarn: 'arn:aws:iam::111122223333:user/ann', groups: ['system:masters']}]"}}}
]}}}`, []string{"prod role/a  AmazonEKSAdminPolicy shop", "prod role/a ops", "user/ann system:masters"}, ""},
		{"a plan that does not know the principal", "plan.json", `{"planned_values": {"root_module": {"resources": [
{"type": "aws_eks_access_entry", "address": "e", "values": {"cluster_name": "prod", "kubernetes_groups": ["ops"]}}]}}}`, []string{}, "e: principal_arn"},
		{"a plan that knows only a part of aws-auth", "plan.json", `{"planned_values": {"root_module": {"resources": [
{"type": "kubernetes_config_map_v1_data", "address": "m", "values": {"metadata": [{"name": "aws-auth", "namespace": "kube-system"}], "data": {"mapUsers": "[]"}}}]}},
"resource_changes": [{"address": "m", "change": {"after_unknown": {"data": {"mapRoles": true}}}}]}`, []string{}, "m: data"},
		{"a plan that does not know aws-auth", "plan.json", `{"planned_values": {"root_module": {"resources": [
{"type": "kubernetes_config_map_v1_data", "address": "m", "values": {"metadata": [{"name": "aws-auth", "namespace": "kube-system"}]}}]}},
"resource_changes": [{"address": "m", "change": {"after_unknown": {"data": true}}}]}`, []string{}, "m: data"},
		{"aws eks describe-access-entry", "entry.json", `{"accessEntry": {"clusterName": "prod", "principalArn": "arn:aws:iam::111122223333:role/a", "kubernetesGroups": ["ops"], "username": "u", "type": "STANDARD"}}`,
			[]string{"prod role/a ops"}, ""},
		{"aws eks list-associated-access-policies", "policies.json", `{"clusterName": "prod", "principalArn": "arn:aws:iam::111122223333:role/a", "associatedAccessPolicies": [
{"policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy", "accessScope": {"type": "cluster", "namespaces": []}}]}`,
			[]string{"prod role/a  AmazonEKSClusterAdminPolicy"}, ""},
		{"kubectl get configmap aws-auth", "auth.json", `{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "aws-auth", "namespace": "kube-system"}, "data": {"mapRoles": "- rolearn: arn:aws:iam::111122223333:role/a\n  username: a\n  groups: [ops]\n"}}`,
			[]string{"role/a ops"}, ""},
		{"an aws-auth of another namespace", "auth.json", `{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "aws-auth", "namespace": "sandbox"}, "data": {"mapRoles": "- rolearn: arn:aws:iam::111122223333:role/a\n  groups: [ops]\n"}}`,
			[]string{}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inv := loadFile(t, tt.file, tt.content)
			if got := accessTexts(inv.Access); !slices.Equal(got, tt.want) {
				t.Errorf("access = %q, want %q", got, tt.want)
			}
			warnings := strings.Join(inv.AccessWarnings, "\n")
			if (tt.warning == "") != (warnings == "") || !strings.Contains(warnings, tt.warning) {
				t.Errorf("access warnings = %q, want one with %q", warnings, tt.warning)
			}
			if len(inv.Warnings) > 0 { // audit --strict fails on these
				t.Errorf("warnings = %q, want none", inv.Warnings)
			}
		})
	}
}

func TestAWSAuth_WarnsAboutWhatItCannotFollow(t *testing.T) {
	for _, tt := range []struct {
		name    string
		data    map[string]string
		want    []string
		warning string
	}{
		{"roles and users", map[string]string{
			"mapRoles": "- {rolearn: 'arn:aws:iam::1:role/a', username: 'x:{{SessionName}}', groups: [ops, dev]}",
			"mapUsers": "- {userarn: 'arn:aws:iam::1:user/ann', username: ann}",
		}, []string{"role/a ops,dev", "user/ann"}, ""},
		{"the root user of an account", map[string]string{"mapUsers": "- {userarn: 'arn:aws:iam::111122223333:root', groups: [ops]}"}, []string{"user/root ops"}, ""},
		{"not YAML", map[string]string{"mapRoles": "a: ["}, []string{}, "mapRoles"},
		{"no ARN of a role", map[string]string{"mapRoles": "- {rolearn: nonsense, groups: [ops]}"}, []string{}, "nonsense"},
		{"a group with a variable", map[string]string{"mapRoles": "- {rolearn: 'arn:aws:iam::1:role/a', groups: ['{{SessionName}}', ops]}"}, []string{"role/a {{SessionName}},ops"}, ""},
		{"ARNs in other letters", map[string]string{"mapRoles": "- {rolearn: 'ARN:aws:IAM::1:Role/a', groups: [ops]}", "mapUsers": "- {userarn: 'arn:aws:iam::1:USER/ann', groups: [ops]}"},
			[]string{"role/a ops", "user/ann ops"}, ""},
		{"a session of a role", map[string]string{"mapRoles": "- {rolearn: 'arn:aws:sts::1:assumed-role/a/me', groups: [ops]}"}, []string{"role/a ops"}, ""},
		{"another principal", map[string]string{"mapUsers": "- {userarn: 'arn:aws:sts::1:federated-user/bob', groups: [ops]}"}, []string{"user/federated-user/bob ops"}, ""},
		{"whole accounts", map[string]string{"mapAccounts": "- '111122223333'"}, []string{}, "mapAccounts"},
		{"nothing in it", map[string]string{"mapAccounts": "[]", "mapRoles": ""}, []string{}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			access, warnings := AWSAuth(tt.data, Source{File: "auth.yaml", Line: 1})
			if got := accessTexts(access); !slices.Equal(got, tt.want) {
				t.Errorf("access = %q, want %q", got, tt.want)
			}
			if all := strings.Join(warnings, "\n"); (tt.warning == "") != (all == "") || !strings.Contains(all, tt.warning) {
				t.Errorf("warnings = %q, want one with %q", all, tt.warning)
			}
		})
	}
}

func TestSelectCluster(t *testing.T) {
	entry := func(cluster string) ClusterAccess {
		return ClusterAccess{Cluster: cluster, Principal: Principal{Kind: "role", Name: "r" + cluster}}
	}
	for _, tt := range []struct {
		name     string
		clusters []string
		choice   string
		want     int
		err      string
	}{
		{"one", []string{"a", "a"}, "", 2, ""},
		{"none has a name", []string{"", ""}, "", 2, ""},
		{"several without a choice", []string{"b", "a"}, "", 0, "a, b"},
		{"several with a choice, and one without a name", []string{"b", "a", ""}, "a", 2, ""},
		{"a choice that is not there", []string{"b"}, "a", 0, `"a"`},
	} {
		inv := &Inventory{}
		for _, cluster := range tt.clusters {
			inv.Access = append(inv.Access, entry(cluster))
		}
		err := inv.SelectCluster(tt.choice)
		if tt.err != "" {
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("%s: error = %v, want one with %q", tt.name, err, tt.err)
			}
			continue
		}
		if err != nil || len(inv.Access) != tt.want {
			t.Errorf("%s: %d left, want %d; error = %v", tt.name, len(inv.Access), tt.want, err)
		}
	}
}

func TestSelectCluster_LeavesOutThePodsOfOtherClusters(t *testing.T) {
	inv := &Inventory{Associations: []Association{{ClusterName: "prod"}, {ClusterName: "staging"}, {}}}
	if err := inv.SelectCluster(""); err != nil || len(inv.Associations) != 3 {
		t.Errorf("without a name: %d associations left, want 3; error = %v", len(inv.Associations), err)
	}
	if err := inv.SelectCluster("other"); err == nil {
		t.Error("a name that no association has: want an error")
	}
	if err := inv.SelectCluster("prod"); err != nil || len(inv.Associations) != 2 {
		t.Errorf("with a name: %d associations left, want 2; error = %v", len(inv.Associations), err)
	}
}

func TestLoad_KnowsTheUsernameOfEachInstance(t *testing.T) {
	inv := loadFile(t, "main.tf", `
resource "aws_eks_access_entry" "all" {
  for_each      = { "arn:aws:iam::111122223333:role/a" = "ann", "arn:aws:iam::111122223333:role/b" = "bob" }
  cluster_name  = "prod"
  principal_arn = each.key
  user_name     = each.value
}
`)
	names := map[string]string{}
	for i := range inv.Access {
		names[inv.Access[i].Principal.Name] = inv.Access[i].Username
	}
	if len(names) != 2 || names["a"] != "ann" || names["b"] != "bob" || len(inv.AccessWarnings) > 0 {
		t.Errorf("usernames = %q, warnings = %q", names, inv.AccessWarnings)
	}
}
