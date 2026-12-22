package eks

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func mustLoad(t *testing.T, dir string) *Inventory {
	t.Helper()
	inv, err := Load(dir)
	if err != nil {
		t.Fatalf("Load(%q): %v", dir, err)
	}
	return inv
}

// writeFiles creates a directory with the given files (path -> content).
func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// summary is a violation on one line: role policy sid actions missing trust file:line.
func summary(v *Violation) string {
	role := "-"
	if v.Role != nil {
		role = v.Role.Name + "(" + v.Role.Address + ")"
	}
	return fmt.Sprintf("%s %s sid=%s %s missing=%s trust=%s %s:%d", role, v.Policy, v.Sid,
		strings.Join(v.Actions, ","), strings.Join(v.Missing, ","), v.Trust, v.Source.File, v.Source.Line)
}

func summaries(violations []Violation) []string {
	out := make([]string, 0, len(violations))
	for i := range violations {
		out = append(out, summary(&violations[i]))
	}
	return out
}

const bothTags = "eks-cluster-name,kubernetes-namespace"

func TestLoadAndCheck_ReportTheUnpinnedStatementsOfEachFixture(t *testing.T) {
	tests := []struct {
		fixture  string
		want     []string
		warnings []string // substrings, in order; there must be no other warning
	}{
		{
			fixture: "pod-identity-unpinned",
			want: []string{
				"agent(aws_iam_role.agent) aws_iam_role_policy.deploy sid=PassRoles iam:PassRole missing=" + bothTags + " trust=pod-identity testdata/pod-identity-unpinned/main.tf:23",
			},
		},
		{fixture: "pinned-by-policy"},
		{fixture: "pinned-by-variable"},
		{fixture: "pinned-by-trust"},
		{
			fixture: "one-tag-missing",
			want: []string{
				"agent(aws_iam_role.agent) aws_iam_role_policy.deploy sid= iam:PassRole missing=kubernetes-namespace trust=pod-identity testdata/one-tag-missing/policy.tf:2",
			},
		},
		{
			fixture: "irsa",
			want: []string{
				"any-namespace(aws_iam_role.any_namespace) aws_iam_policy.pass sid= iam:PassRole missing=" + bothTags + " trust=irsa testdata/irsa/main.tf:53",
				"- aws_iam_policy.pass sid= iam:PassRole missing=" + bothTags + " trust=none testdata/irsa/main.tf:53",
			},
			warnings: []string{"aws_iam_role_policy_attachment.both: role is not statically resolvable"},
		},
		{fixture: "other-trust"},
		{
			fixture: "mixed-trust",
			want: []string{
				"mixed(aws_iam_role.mixed) aws_iam_role.mixed sid= iam:PassRole missing=" + bothTags + " trust=other testdata/mixed-trust/main.tf:32",
			},
		},
		{
			fixture: "templated-arn",
			want: []string{
				"agent(aws_iam_role.agent) aws_iam_role.agent sid= iam:PassRole missing=" + bothTags + " trust=pod-identity testdata/templated-arn/main.tf:14",
			},
			warnings: []string{"aws_eks_pod_identity_association.unknown_name: role_arn does not name a role of this directory; association ignored"},
		},
		{
			fixture: "jsonencode",
			want: []string{
				"(aws_iam_role.worker) aws_iam_role_policy.references sid=Pass iam:PassRole missing=" + bothTags + " trust=none testdata/jsonencode/main.tf:8",
				"(aws_iam_role.worker) aws_iam_role_policy.heredoc sid=Heredoc iam:PassRole missing=" + bothTags + " trust=none testdata/jsonencode/main.tf:30",
			},
			warnings: []string{
				"main.tf:1: aws_iam_role.worker: policy is not statically resolvable (value is only known at plan time); not audited; a role with this trust policy is audited as not pinned",
				"aws_iam_role_policy.broken_by_interpolation: policy is not statically resolvable (",
				"aws_iam_role_policy.from_file: policy is not statically resolvable (function file is not evaluated); not audited",
				"aws_iam_role_policy.from_local: policy is not statically resolvable (value is only known at plan time); not audited",
				"aws_iam_role_policy.references: statement 2 (UnknownAction): 1 of 1 Action entries not statically known; not audited",
				"aws_iam_role_policy.references: statement 3: not statically known; statement not audited",
			},
		},
		{
			fixture: "dynamic",
			want: []string{
				"- data.aws_iam_policy_document.mixed sid=Literal iam:PassRole missing=" + bothTags + " trust=none testdata/dynamic/main.tf:4",
			},
			warnings: []string{
				`data.aws_iam_policy_document.mixed: not statically resolvable: dynamic "condition", dynamic "statement", source_policy_documents; only the literal parts are audited`,
				"module.consumer: modules are not resolved",
			},
		},
		{
			fixture: "association",
			warnings: []string{
				"aws_eks_pod_identity_association.unknown_namespace: namespace or service_account is not statically resolvable",
				"aws_eks_pod_identity_association.unknown_role: role_arn does not name a role",
			},
		},
		{
			fixture: "attachments",
			want: []string{
				"- aws_iam_policy.unattached sid= iam:PassRole missing=" + bothTags + " trust=none testdata/attachments/main.tf:3",
				"- aws_iam_role_policy.unknown_role sid= iam:PassRole missing=" + bothTags + " trust=none testdata/attachments/main.tf:8",
				"- arn:aws:iam::aws:policy/AdministratorAccess sid= eks:CreatePodIdentityAssociation,iam:PassRole missing=" + bothTags + " trust=none testdata/attachments/main.tf:11",
			},
			warnings: []string{
				"aws_iam_role_policy_attachment.managed: role is not statically resolvable",
				"aws_iam_role_policy.unknown_role: role is not statically resolvable",
			},
		},
		{
			fixture: "two-dirs",
			want: []string{
				"agent-a(aws_iam_role.agent) aws_iam_role_policy.agent sid= iam:PassRole missing=" + bothTags + " trust=pod-identity testdata/two-dirs/a/main.tf:11",
				"- aws_iam_role_policy.elsewhere sid= iam:PassRole missing=" + bothTags + " trust=none testdata/two-dirs/c/main.tf:3",
			},
			warnings: []string{"two-dirs/c/main.tf:1: aws_iam_role_policy.elsewhere: role is not statically resolvable"},
		},
		{
			fixture: "json-policy",
			want: []string{
				"- testdata/json-policy/policy.json#$ sid=Raw iam:PassRole missing=" + bothTags + " trust=none testdata/json-policy/policy.json:1",
			},
		},
		{
			fixture: "account-details",
			want: []string{
				"- testdata/account-details/details.json#$.Policies[0].PolicyVersionList[0].Document sid=Managed eks:CreatePodIdentityAssociation missing=" + bothTags + " trust=none testdata/account-details/details.json:1",
				"object-role() testdata/account-details/details.json#$.RoleDetailList[0].RolePolicyList[0].PolicyDocument sid=Object iam:PassRole missing=" + bothTags + " trust=pod-identity testdata/account-details/details.json:1",
				"string-role() testdata/account-details/details.json#$.RoleDetailList[1].RolePolicyList[0].PolicyDocument sid=String iam:PassRole missing=" + bothTags + " trust=irsa testdata/account-details/details.json:1",
			},
		},
		{
			fixture: "plan",
			want: []string{
				"agent() testdata/plan/plan.json#$.planned_values.root_module.child_modules[0].resources[1].values.policy sid=Planned iam:PassRole missing=" + bothTags + " trust=pod-identity testdata/plan/plan.json:1",
			},
			warnings: []string{"aws_iam_policy.computed: policy is not statically resolvable"},
		},
		{fixture: "split-files"},
		{
			fixture:  "policy-versions",
			warnings: []string{"testdata/policy-versions/details.json: 2 policy versions that are not the default version were skipped"},
			want: []string{
				"- testdata/policy-versions/details.json#$.Policies[1].PolicyVersionList[0].Document sid=BrokenNow iam:PassRole missing=" + bothTags + " trust=none testdata/policy-versions/details.json:1",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			inv := mustLoad(t, filepath.Join("testdata", tt.fixture))

			if got := summaries(Check(inv)); !reflect.DeepEqual(got, append([]string{}, tt.want...)) {
				t.Errorf("violations:\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(tt.want, "\n     "))
			}
			if len(inv.Warnings) != len(tt.warnings) {
				t.Fatalf("got %d warnings, want %d:\n%s", len(inv.Warnings), len(tt.warnings), strings.Join(inv.Warnings, "\n"))
			}
			for i, want := range tt.warnings {
				if !strings.Contains(inv.Warnings[i], want) {
					t.Errorf("warning %d = %q, want it to contain %q", i, inv.Warnings[i], want)
				}
			}
		})
	}
}

func TestCheck_ReportsThePinnedFixturesOnceTheirPinsAreGone(t *testing.T) {
	for _, fixture := range []string{"pinned-by-policy", "pinned-by-variable", "pinned-by-trust", "split-files"} {
		t.Run(fixture, func(t *testing.T) {
			inv := mustLoad(t, filepath.Join("testdata", fixture))
			for _, role := range inv.Roles {
				role.Trust = nil
				for _, policy := range role.Policies {
					for i := range policy.Statements {
						policy.Statements[i].Conditions, policy.Statements[i].Resources = nil, nil
					}
				}
			}

			if got := Check(inv); len(got) != 1 || got[0].Role == nil || got[0].Role.Name != "agent" {
				t.Errorf("violations = %q, want one of the role agent", summaries(got))
			}
		})
	}
}

func TestLoad_LinksPodIdentityAssociationsToTheirRoles(t *testing.T) {
	for fixture, want := range map[string][]string{
		"association":   {"/agents/ai-agent agent", "prod/ops/deployer agent"},
		"plan":          {"prod/agents/ai-agent agent"},
		"templated-arn": {"prod/agents/whole agent", "prod/agents/with-path agent"},
	} {
		t.Run(fixture, func(t *testing.T) {
			inv := mustLoad(t, filepath.Join("testdata", fixture))

			var got []string
			for _, a := range inv.Associations {
				got = append(got, fmt.Sprintf("%s/%s/%s %s", a.ClusterName, a.Namespace, a.ServiceAccount, a.Role.Name))
				if a.Role != inv.Roles[0] {
					t.Errorf("association of %s does not point to the role of the inventory", a.ServiceAccount)
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("associations = %q, want %q", got, want)
			}
		})
	}
}

func TestLoad_WarnsAboutATargetRoleOfAnAssociationThatItCannotAssess(t *testing.T) {
	const roles = `resource "aws_iam_role" "first" {
  name               = "first"
  assume_role_policy = "{\"Statement\": []}"
}
resource "aws_iam_role" "target" {
  name               = "target"
  assume_role_policy = "{\"Statement\": []}"
}
`
	association := func(target string) map[string]string {
		return map[string]string{"main.tf": roles + `resource "aws_eks_pod_identity_association" "a" {
  cluster_name    = "prod"
  namespace       = "agents"
  service_account = "agent"
  role_arn        = aws_iam_role.first.arn
` + target + "\n}\n"}
	}
	plan := func(target string) map[string]string {
		return map[string]string{"plan.json": `{"format_version": "1.2", "planned_values": {"root_module": {"resources": [
  {"address": "aws_iam_role.first", "type": "aws_iam_role", "values": {"name": "first", "assume_role_policy": "{\"Statement\":[]}"}},
  {"address": "aws_iam_role.target", "type": "aws_iam_role", "values": {"name": "target", "assume_role_policy": "{\"Statement\":[]}"}},
  {"address": "aws_eks_pod_identity_association.a", "type": "aws_eks_pod_identity_association",
   "values": {"cluster_name": "prod", "namespace": "agents", "service_account": "agent", "role_arn": "arn:aws:iam::1:role/first"` + target + `}}
]}}}`}
	}
	const notAssessed = "target_role_arn is not statically known or names no role of --iam-dir; the target role is not assessed"
	tests := []struct {
		name    string
		files   map[string]string
		warning string
	}{
		{"no target", association(""), ""},
		{"null target", association("target_role_arn = null"), ""},
		{"target by reference", association("target_role_arn = aws_iam_role.target.arn"), ""},
		{"target by ARN", association(`target_role_arn = "arn:aws:iam::2:role/target"`), ""},
		{"target of another directory", association(`target_role_arn = "arn:aws:iam::2:role/other"`), notAssessed},
		{"target unknown", association("target_role_arn = var.target"), notAssessed},
		{"target of the same name in another account", association(`target_role_arn = "arn:aws:iam::2:role/first"`), notAssessed},
		{"plan, no target", plan(`, "target_role_arn": null`), ""},
		{"plan, target", plan(`, "target_role_arn": "arn:aws:iam::2:role/target"`), ""},
		{"plan, target of another directory", plan(`, "target_role_arn": "arn:aws:iam::2:role/other"`), notAssessed},
		{"plan, target known after apply", plan(""), ""}, // made in the same plan, so its trust policy leads to it
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, tt.files))

			var got []string
			for _, a := range inv.Associations {
				got = append(got, a.ServiceAccount+" "+a.Role.Name)
			}
			if want := []string{"agent first"}; !reflect.DeepEqual(got, want) { // EKS assumes the target from the role
				t.Errorf("associations = %q, want %q", got, want)
			}
			if warnings := strings.Join(inv.Warnings, "\n"); !strings.Contains(warnings, tt.warning) || tt.warning == "" && warnings != "" {
				t.Errorf("warnings = %q, want %q", warnings, tt.warning)
			}
		})
	}
}

func TestCheckAdmin_ReachesTheTargetRoleOfAnAssociationThroughItsRole(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": `resource "aws_iam_role" "first" {
  name               = "first"
  assume_role_policy = "{\"Statement\": [{\"Effect\": \"Allow\", \"Principal\": {\"Service\": \"pods.eks.amazonaws.com\"}, \"Action\": [\"sts:AssumeRole\", \"sts:TagSession\"]}]}"
}
resource "aws_iam_role" "target" {
  name               = "target"
  assume_role_policy = "{\"Statement\": [{\"Effect\": \"Allow\", \"Principal\": {\"AWS\": \"arn:aws:iam::1:role/first\"}, \"Action\": [\"sts:AssumeRole\", \"sts:TagSession\"]}]}"
}
resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.target.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
resource "aws_eks_pod_identity_association" "a" {
  cluster_name    = "prod"
  namespace       = "agents"
  service_account = "agent"
  role_arn        = aws_iam_role.first.arn
  target_role_arn = aws_iam_role.target.arn
}
`}))

	var got []string
	for _, v := range CheckAdmin(inv) {
		for _, role := range v.Via {
			got = append(got, v.Role.Name+" via "+role.Name)
		}
	}
	if want := []string{"target via first"}; !reflect.DeepEqual(got, want) || inv.Associations[0].Role.Name != "first" {
		t.Errorf("ways = %q, want %q; warnings %q", got, want, inv.Warnings)
	}
}

// EKS assumes the target for the pod, so the association proves the step also where the files do not show the policy that
// allows it. A trust policy that names another role still refuses it.
func TestCheckAdmin_FollowsTheTargetOfAnAssociationWithoutThePolicyThatAllowsIt(t *testing.T) {
	const both = `\"sts:AssumeRole\", \"sts:TagSession\"`
	files := func(principal, actions, target string) map[string]string {
		return map[string]string{"main.tf": `resource "aws_iam_role" "first" {
  name               = "first"
  assume_role_policy = "{\"Statement\": [{\"Effect\": \"Allow\", \"Principal\": {\"Service\": \"pods.eks.amazonaws.com\"}, \"Action\": [\"sts:AssumeRole\", \"sts:TagSession\"]}]}"
}
resource "aws_iam_role" "target" {
  name               = "target"
  assume_role_policy = "{\"Statement\": [{\"Effect\": \"Allow\", \"Principal\": {\"AWS\": \"` + principal + `\"}, \"Action\": [` + actions + `]}]}"
}
resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.target.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
resource "aws_eks_pod_identity_association" "a" {
  cluster_name    = "prod"
  namespace       = "agents"
  service_account = "agent"
  role_arn        = aws_iam_role.first.arn
` + target + `
}
`}
	}
	const account, target = "arn:aws:iam::1:root", "target_role_arn = aws_iam_role.target.arn"
	denying := func(resource string) string { // also closes the association
		return `
}
resource "aws_iam_role_policy" "deny" {
  role   = aws_iam_role.first.name
  policy = "{\"Statement\": [{\"Effect\": \"Deny\", \"Action\": \"sts:AssumeRole\", \"Resource\": \"` + resource + `\"}]}"`
	}
	for _, tt := range []struct {
		name, principal, actions, target string
		want                             bool
	}{
		{"a Deny in another policy, which may not be deployed", account, both, target + denying("*"), true},
		{"a target that trusts the account", account, both, target, true},
		{"by its ARN", account, both, `target_role_arn = "arn:aws:iam::1:role/target"`, true},
		{"no target", account, both, "", false},
		{"a target that trusts another role", "arn:aws:iam::1:role/other", both, target, false},
		{"a target that refuses the session tags", account, `\"sts:AssumeRole\"`, target, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, files(tt.principal, tt.actions, tt.target)))
			got := false
			for _, v := range CheckAdmin(inv) {
				got = got || v.Role.Name == "target" && len(v.Via) == 1 && v.Via[0].Name == "first"
			}
			if got != tt.want {
				t.Errorf("reached = %v, want %v; warnings %q", got, tt.want, inv.Warnings)
			}
		})
	}
}

func TestLoad_TellsTheTargetOfAnotherAccountFromARoleOfTheSameName(t *testing.T) {
	state := func(account string) string {
		return `{"format_version": "1.0", "values": {"root_module": {"resources": [
  {"address": "aws_iam_role.first", "type": "aws_iam_role", "values": {"name": "first", "arn": "arn:aws:iam::111111111111:role/first", "assume_role_policy": "{\"Statement\":[]}"}},
  {"address": "aws_iam_role.deployer", "type": "aws_iam_role", "values": {"name": "deployer", "arn": "arn:aws:iam::` + account + `:role/deployer", "assume_role_policy": "{\"Statement\":[]}"}},
  {"address": "aws_eks_pod_identity_association.a", "type": "aws_eks_pod_identity_association",
   "values": {"cluster_name": "prod", "namespace": "agents", "service_account": "agent", "role_arn": "arn:aws:iam::111111111111:role/first", "target_role_arn": "arn:aws:iam::222222222222:role/deployer"}}
]}}}`
	}
	for account, want := range map[string]int{"111111111111": 1, "222222222222": 0} {
		if inv := mustLoad(t, writeFiles(t, map[string]string{"state.json": state(account)})); len(inv.Warnings) != want {
			t.Errorf("a role of account %s: warnings = %q, want %d", account, inv.Warnings, want)
		}
	}
}

func TestLoad_WarnsAboutATargetThatCouldBeAPowerfulRoleOfAnotherDirectory(t *testing.T) {
	role := func(policy string) string {
		return `resource "aws_iam_role" "deploy" {
  name               = "deploy"
  assume_role_policy = "{\"Statement\": [{\"Effect\": \"Allow\", \"Principal\": {\"AWS\": \"arn:aws:iam::222222222222:root\"}, \"Action\": [\"sts:AssumeRole\", \"sts:TagSession\"]}]}"
}
resource "aws_iam_role_policy" "p" {
  role   = aws_iam_role.deploy.name
  policy = "{\"Statement\": [{\"Effect\": \"Allow\", \"Action\": \"` + policy + `\", \"Resource\": \"*\"}]}"
}
`
	}
	const association = `resource "aws_iam_role" "agent" {
  name               = "agent"
  assume_role_policy = "{\"Statement\": [{\"Effect\": \"Allow\", \"Principal\": {\"Service\": \"pods.eks.amazonaws.com\"}, \"Action\": [\"sts:AssumeRole\", \"sts:TagSession\"]}]}"
}
resource "aws_eks_pod_identity_association" "a" {
  cluster_name    = "prod"
  namespace       = "agents"
  service_account = "agent"
  role_arn        = aws_iam_role.agent.arn
  target_role_arn = "arn:aws:iam::222222222222:role/deploy"
}
`
	for policy, want := range map[string]int{"*": 1, "s3:GetObject": 0} {
		inv := mustLoad(t, writeFiles(t, map[string]string{"app/main.tf": association + role("s3:GetObject"), "prod/main.tf": role(policy)}))
		if len(inv.Warnings) != want || want > 0 && !strings.Contains(inv.Warnings[0], `could be role "deploy" of another directory`) {
			t.Errorf("a role with %s: warnings = %q, want %d", policy, inv.Warnings, want)
		}
	}
}

func TestLoad_WarnsAboutATargetThatAPlanKnowsOnlyAfterApply(t *testing.T) {
	for unknown, want := range map[string]int{`{"target_role_arn": true}`: 1, `{"association_arn": true}`: 0} {
		inv := mustLoad(t, writeFiles(t, map[string]string{"plan.json": `{"format_version": "1.2", "planned_values": {"root_module": {"resources": [
  {"address": "aws_iam_role.first", "type": "aws_iam_role", "values": {"name": "first", "assume_role_policy": "{\"Statement\":[]}"}},
  {"address": "aws_eks_pod_identity_association.a", "type": "aws_eks_pod_identity_association",
   "values": {"cluster_name": "prod", "namespace": "agents", "service_account": "agent", "role_arn": "arn:aws:iam::1:role/first"}}
]}}, "resource_changes": [{"address": "aws_eks_pod_identity_association.a", "change": {"after_unknown": ` + unknown + `}}]}`}))
		if len(inv.Warnings) != want || want > 0 && !strings.Contains(inv.Warnings[0], "target_role_arn") {
			t.Errorf("%s: warnings = %q, want %d", unknown, inv.Warnings, want)
		}
	}
}

func TestLoad_AuditsTheKnownActionsOfAPartlyKnownStatement(t *testing.T) {
	const unknownEntry = "statement 1 (S): 1 of 2 Action entries not statically known; not audited"
	hcl := func(attributes string) map[string]string {
		return map[string]string{"main.tf": "data \"aws_iam_policy_document\" \"p\" {\n  statement {\n    sid = \"S\"\n    resources = [\"*\"]\n" + attributes + "\n  }\n}\n"}
	}
	jsonPolicy := func(members string) map[string]string {
		return map[string]string{"p.json": `{"Statement": [{"Sid": "S", "Resource": "*", ` + members + `}]}`}
	}
	tests := []struct {
		name    string
		files   map[string]string
		want    []string // allowed dangerous actions
		warning string
	}{
		{"HCL, dangerous", hcl(`actions = ["iam:PassRole", var.x]`), []string{passRole}, unknownEntry},
		{"HCL, harmless", hcl(`actions = ["s3:GetObject", var.x]`), nil, unknownEntry},
		{"HCL, NotAction", hcl(`not_actions = ["s3:*", var.x]`), nil, "statement 1 (S): NotAction is not statically known; statement not audited"},
		{"HCL, Effect", hcl("actions = [\"iam:PassRole\"]\neffect = var.x"), nil, "statement 1 (S): the Effect is neither"},
		{"JSON, dangerous", jsonPolicy(`"Effect": "Allow", "Action": ["iam:PassRole", {"Ref": "X"}]`), []string{passRole}, unknownEntry},
		{"JSON, harmless", jsonPolicy(`"Effect": "Allow", "Action": [{"Ref": "X"}, "s3:GetObject"]`), nil, unknownEntry},
		{"JSON, NotAction", jsonPolicy(`"Effect": "Allow", "NotAction": ["s3:*", {"Ref": "X"}]`), nil, "statement 1 (S): NotAction is not statically known; statement not audited"},
		{"JSON, Effect", jsonPolicy(`"Effect": {"Ref": "X"}, "Action": "iam:PassRole"`), nil, "statement 1 (S): the Effect is neither"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, tt.files))

			var got []string
			for _, v := range Check(inv) {
				got = append(got, v.Actions...)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("actions = %q, want %q", got, tt.want)
			}
			if len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], tt.warning) {
				t.Errorf("warnings = %q, want one with %q", inv.Warnings, tt.warning)
			}
		})
	}
}

func TestLoad_NeedsLittleMemoryForDeeplyNestedLongKeys(t *testing.T) {
	const depth, keyLength, limit = 800, 400, 20 << 20
	opening := strings.Repeat(`{"`+strings.Repeat("k", keyLength)+`": `, depth)
	for name, leaf := range map[string]string{
		"nothing inside":       "1",
		"many policies inside": "[" + strings.Repeat(`{"Statement": []},`, 500) + "1]",
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeFiles(t, map[string]string{"deep.json": opening + leaf + strings.Repeat("}", depth)})
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)

			mustLoad(t, dir)

			runtime.ReadMemStats(&after)
			if allocated := after.TotalAlloc - before.TotalAlloc; allocated > limit {
				t.Errorf("Load allocated %d MiB, want at most %d", allocated>>20, limit>>20)
			}
		})
	}
}

func TestLoad_KeepsRolesOfFilesWithDifferentTrustPoliciesApart(t *testing.T) {
	role := func(condition string) string {
		return `{"RoleName": "agent",
			"AssumeRolePolicyDocument": {"Statement": {"Effect": "Allow", "Action": "sts:AssumeRole",
				"Principal": {"Service": "pods.eks.amazonaws.com"}, "Condition": ` + condition + `}},
			"RolePolicyList": [{"PolicyDocument": {"Statement": {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}}}]}`
	}
	dir := writeFiles(t, map[string]string{
		"dev.json":  role(`{"StringEquals": {"aws:RequestTag/kubernetes-namespace": "a", "aws:RequestTag/eks-cluster-name": "dev"}}`),
		"prod.json": role(`{}`),
	})

	got := Check(mustLoad(t, dir))

	if len(got) != 1 || filepath.Base(got[0].Source.File) != "prod.json" {
		t.Errorf("violations = %q, want only the one of prod.json", summaries(got))
	}
}

func TestLoad_FailsOnInputThatCannotBeAudited(t *testing.T) {
	big := writeFiles(t, map[string]string{"big.json": ""})
	if err := os.Truncate(filepath.Join(big, "big.json"), maxFileSize+1); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, dir, want string
	}{
		{"malformed JSON", "testdata/malformed-json", "testdata/malformed-json/bad.json"},
		{"malformed Terraform", "testdata/malformed-tf", "testdata/malformed-tf/bad.tf:4"},
		{"missing directory", "testdata/no-such-dir", "no-such-dir"},
		{"a file instead of a directory", "testdata/plan/plan.json", "not a directory"},
		{"empty directory", t.TempDir(), "no *.tf, *.tofu or *.json files"},
		{"only the cache of Terraform", writeFiles(t, map[string]string{".terraform/x.json": "{}", "readme.txt": ""}), "no *.tf, *.tofu or *.json files"},
		{"oversized file", big, "big.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(tt.dir)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Load error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestLoad_CountsOpenBracketsAfterUnbalancedClosers(t *testing.T) {
	for name, content := range map[string]string{
		"closers first":     "a = " + strings.Repeat(")", 200_000) + "\nb = " + strings.Repeat("(", 200_000),
		"mismatched closer": "a = " + strings.Repeat("(]", 200_000),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeFiles(t, map[string]string{"main.tf": content})); err == nil || !strings.Contains(err.Error(), "main.tf:1: ") {
				t.Errorf("Load error = %.200v", err)
			}
		})
	}
}

func TestLoad_AcceptsBracketsAndTemplatesOfEveryKind(t *testing.T) {
	if inv := mustLoad(t, "testdata/brackets"); len(inv.Warnings) != 0 {
		t.Errorf("warnings = %q", inv.Warnings)
	}
}

func TestLoad_RejectsNestingThatWouldOverflowTheStack(t *testing.T) {
	const repeats = maxOperators + 1
	for _, nesting := range []string{"[", "(", "{a=", "f(", `"${`, "!", "-", "1+", "1?1:", `"%{if a}`} {
		t.Run(nesting, func(t *testing.T) {
			dir := writeFiles(t, map[string]string{
				"main.tf": "resource \"aws_iam_policy\" \"p\" {\n  policy = " + strings.Repeat(nesting, repeats) + "1\n}\n",
			})
			if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "main.tf:2: nested too deeply") {
				t.Errorf("Load error = %.200v", err)
			}
		})
	}
}

func TestLoad_AcceptsALongOperatorChainBelowTheLimit(t *testing.T) {
	for _, chain := range []string{"!", "1+", "1?1:"} {
		dir := writeFiles(t, map[string]string{
			"main.tf": "resource \"aws_iam_policy\" \"p\" {\n  policy = " + strings.Repeat(chain, maxOperators-1) + "1\n}\n",
		})
		if inv := mustLoad(t, dir); len(inv.Warnings) != 1 {
			t.Errorf("%q: warnings = %.300q, want one for the policy", chain, inv.Warnings)
		}
	}
}

func TestLoad_NamesWhatAPlanLeavesUnknownUntilApply(t *testing.T) {
	dir := writeFiles(t, map[string]string{"plan.json": `{"planned_values": {"resources": [
		{"address": "aws_iam_role.nameless", "type": "aws_iam_role", "values": {"name_prefix": "agent-",
			"inline_policy": [{"policy": "{\"Statement\": {\"Effect\": \"Allow\", \"Action\": \"iam:PassRole\", \"Resource\": \"*\"}}"}]}},
		{"address": "aws_eks_pod_identity_association.a", "type": "aws_eks_pod_identity_association",
			"values": {"service_account": "a", "role_arn": "arn:aws:iam::123456789012:role/agent"}}
	]}}`})

	inv := mustLoad(t, dir)

	if got := Check(inv); len(got) != 1 || got[0].Role == nil || got[0].Role.Address != "aws_iam_role.nameless" {
		t.Errorf("violations = %q, want one of the role without a known name", summaries(got))
	}
	if len(inv.Associations) != 0 {
		t.Errorf("an association without a known namespace was kept: %+v", inv.Associations)
	}
	if len(inv.Warnings) != 2 ||
		!strings.Contains(inv.Warnings[0], "aws_iam_role.nameless: policy is not statically resolvable") ||
		!strings.Contains(inv.Warnings[1], "aws_eks_pod_identity_association.a: namespace or service_account is not statically resolvable") {
		t.Errorf("warnings = %q", inv.Warnings)
	}
}

func TestLoad_ReadsHiddenDirectoriesExceptTheCachesOfTools(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{
		"a/.hidden/policy.json": passRoleJSON,
		".terraform/x.json":     passRoleJSON,
		"a/.terraform/x.json":   passRoleJSON,
		".git/x.json":           passRoleJSON,
	}))

	if len(inv.Unattached) != 1 || !strings.Contains(inv.Unattached[0].Name, "a/.hidden/policy.json") {
		t.Errorf("got %d policies, want only the one in .hidden", len(inv.Unattached))
	}
}

func TestLoad_DoesNotFollowSymlinks(t *testing.T) {
	outside := writeFiles(t, map[string]string{"secret.json": `{"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}`})
	dir := writeFiles(t, map[string]string{"empty.json": "{}"})
	for name, target := range map[string]string{"file.json": filepath.Join(outside, "secret.json"), "dir": outside} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}

	inv := mustLoad(t, dir)

	if len(inv.Unattached) != 0 {
		t.Errorf("a policy outside the directory was read: %+v", inv.Unattached[0])
	}
	if len(inv.Warnings) != 2 || !strings.Contains(inv.Warnings[0], "symlinks are not followed") {
		t.Errorf("warnings = %q, want one for each symlink", inv.Warnings)
	}
}

func TestLoad_RefusesASymlinkHoweverItsPathIsWritten(t *testing.T) {
	dir := writeFiles(t, map[string]string{"policy.json": passRoleJSON})
	link := filepath.Join(t.TempDir(), "l")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{link, link + "/", link + "/."} {
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "symlinks are not followed") {
			t.Errorf("Load(%q) error = %v, want a refusal", path, err)
		}
	}
	if inv := mustLoad(t, dir+"/"); len(inv.Unattached) != 1 {
		t.Errorf("got %d policies from a directory written with a trailing slash, want 1", len(inv.Unattached))
	}
}

func TestLoad_DoesNotTakeAnEmptyPathForTheWorkingDirectory(t *testing.T) {
	t.Chdir(writeFiles(t, map[string]string{"policy.json": passRoleJSON}))

	if _, err := Load(""); err == nil {
		t.Error("Load of an empty path succeeded")
	}
}

func TestLoad_WarnsThatTerraformJSONSyntaxIsNotRead(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf.json": `{"resource": {}}`, "main.tofu.json": "{}"}))

	if len(inv.Warnings) != 2 || !strings.Contains(inv.Warnings[0], "main.tf.json: Terraform JSON syntax is not supported") {
		t.Errorf("warnings = %q", inv.Warnings)
	}
}

func TestLoad_DoesNotTakeAnIncompleteTrustPolicyForPinned(t *testing.T) {
	const notPinned = "; a role with this trust policy is audited as not pinned"
	terraform := func(trustBody string) map[string]string {
		return map[string]string{"main.tf": `
data "aws_iam_policy_document" "trust" {` + trustBody + `
}
resource "aws_iam_role" "agent" {
  name               = "agent"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}
resource "aws_iam_role_policy" "pass" {
  role   = aws_iam_role.agent.id
  policy = jsonencode({ Statement = { Effect = "Allow", Action = "iam:PassRole", Resource = "*" } })
}
`}
	}
	with := func(files map[string]string, name, content string) map[string]string {
		files[name] = content
		return files
	}
	role := func(trust string) string {
		return `{"RoleName": "agent", "AssumeRolePolicyDocument": ` + trust + `, "RolePolicyList": [{"PolicyDocument": ` + passRoleJSON + `}]}`
	}
	tests := []struct {
		name     string
		files    map[string]string
		warnings []string // substrings; nil: complete and pinned
	}{
		{"complete Terraform", terraform(pinnedStatementHCL), nil},
		{"complete JSON", map[string]string{"a.json": role(`{"Statement": [` + pinnedStatementJSON + `]}`)}, nil},
		{"dynamic statement", terraform(pinnedStatementHCL + `
  dynamic "statement" {
    for_each = var.more
    content {}
  }`), []string{`dynamic "statement"; only the literal parts are audited` + notPinned}},
		{"dynamic principals", terraform(strings.Replace(pinnedStatementHCL, "actions =", `dynamic "principals" {
      for_each = var.more
      content {}
    }
    actions =`, 1)), []string{`dynamic "principals"; only the literal parts are audited` + notPinned}},
		{"source documents", terraform("\nsource_policy_documents = [var.more]\n" + pinnedStatementHCL),
			[]string{"source_policy_documents; only the literal parts are audited" + notPinned}},
		{"a second definition in an override file", with(terraform(pinnedStatementHCL), "override.tf", `data "aws_iam_policy_document" "trust" {}`),
			[]string{"override.tf:1; all definitions are audited together, without their Deny statements" + notPinned}},
		{"undecodable JSON statement", map[string]string{"a.json": role(`{"Statement": [` + pinnedStatementJSON + `, {"Effect": {"Ref": "X"}}]}`)},
			[]string{"statement 2: the Effect is neither Allow nor Deny, or only known at plan time; statement not audited" + notPinned}},
		{"a second trust policy in the file", map[string]string{"a.json": `[` + role(`{"Statement": [`+pinnedStatementJSON+`]}`) + `, ` + role(`{"Statement": [`+openStatementJSON+`]}`) + `]`},
			[]string{`role "agent" has more than one trust policy in this file; only the first one is used` + notPinned}},
		{"a second trust policy that cannot be read", map[string]string{"a.json": `[` + role(`{"Statement": [`+pinnedStatementJSON+`]}`) + `, ` + role(`"%7B%7D"`) + `]`},
			[]string{"not audited" + notPinned}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, tt.files))

			if got := Check(inv); (len(got) > 0) != (tt.warnings != nil) {
				t.Errorf("violations = %q", summaries(got))
			}
			if len(inv.Warnings) != len(tt.warnings) {
				t.Fatalf("warnings = %q, want %d", inv.Warnings, len(tt.warnings))
			}
			for i, want := range tt.warnings {
				if !strings.HasSuffix(inv.Warnings[i], want) {
					t.Errorf("warning %d = %q, want it to end in %q", i, inv.Warnings[i], want)
				}
			}
		})
	}
}

func TestLoad_AuditsARolePartUnderEveryRoleOfThatName(t *testing.T) {
	role := func(statement string) string {
		return `{"RoleName": "agent", "AssumeRolePolicyDocument": {"Statement": [` + statement + `]}}`
	}
	pinned, open := role(pinnedStatementJSON), role(openStatementJSON)
	part := `{"RoleName": "agent", "PolicyName": "pass", "PolicyDocument": ` + passRoleJSON + `}`
	denying := `{"RoleName": "agent", "PolicyName": "deny", "PolicyDocument": {"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}}}`
	const ambiguous = `role "agent" is ambiguous: 2 roles of this directory have that name; its policies are audited under each of them`
	tests := []struct {
		name  string
		files []string // contents, in file order
		want  int      // violations
		warns int      // warnings about the ambiguous name
	}{
		{"pinned, part", []string{pinned, part}, 0, 0},
		{"part, pinned", []string{part, pinned}, 0, 0},
		{"pinned, open, part", []string{pinned, open, part}, 1, 1},
		{"pinned, part, open", []string{pinned, part, open}, 1, 1},
		{"open, pinned, part", []string{open, pinned, part}, 1, 1},
		{"open, part, pinned", []string{open, part, pinned}, 1, 1},
		{"part, pinned, open", []string{part, pinned, open}, 1, 1},
		{"part, open, pinned", []string{part, open, pinned}, 1, 1},
		{"two pinned roles", []string{pinned, part, pinned}, 0, 1},
		{"a Deny from another file", []string{open, part, denying}, 1, 0},
		{"a Deny that may be for the other role", []string{open, part, denying, pinned}, 1, 2},
		{"no trust policy", []string{part}, 1, 0},
		{"a Deny from another file, no trust policy", []string{denying, part}, 1, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string]string{}
			for i, content := range tt.files {
				files[fmt.Sprintf("%d.json", i)] = content
			}

			inv := mustLoad(t, writeFiles(t, files))

			if got := Check(inv); len(got) != tt.want {
				t.Errorf("violations = %q, want %d", summaries(got), tt.want)
			}
			if len(inv.Warnings) != tt.warns {
				t.Fatalf("warnings = %q, want %d", inv.Warnings, tt.warns)
			}
			for _, warning := range inv.Warnings {
				if !strings.HasSuffix(warning, ambiguous) {
					t.Errorf("warning = %q", warning)
				}
			}
		})
	}
}

func TestLoad_DoesNotLetARoleReadFromJSONVouchForAnUnresolvedTerraformTrust(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{
		"main.tf": `resource "aws_iam_role" "agent" {
  name               = "agent"
  assume_role_policy = var.trust
}
resource "aws_iam_role_policy" "pass" {
  role   = aws_iam_role.agent.id
  policy = jsonencode({ Statement = { Effect = "Allow", Action = "iam:PassRole", Resource = "*" } })
}`,
		"role.json": `{"RoleName": "agent", "AssumeRolePolicyDocument": {"Statement": [` + pinnedStatementJSON + `]}}`,
	}))

	if got := Check(inv); len(got) != 1 || got[0].Trust != "none" {
		t.Errorf("violations = %q, want the one of the Terraform role", summaries(got))
	}
}

func TestLoad_WarnsThatAnUnknownTagPatternCouldBeAWildcard(t *testing.T) {
	const suffix = "is not statically known and could be a wildcard; it is accepted as a pin"
	policy := func(operator, value string) map[string]string {
		return map[string]string{"main.tf": `resource "aws_iam_policy" "p" {
  policy = jsonencode({ Statement = { Sid = "S", Effect = "Allow", Action = "iam:PassRole", Resource = "*", Condition = {
    ` + operator + ` = { "aws:PrincipalTag/eks-cluster-name" = ` + value + `, "aws:PrincipalTag/kubernetes-namespace" = "n", "aws:PrincipalTag/team" = var.team }
  } } })
}`}
	}
	inJSON := map[string]string{"p.json": `{"Statement": {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*", "Condition": {"StringLike": {
		"aws:PrincipalTag/eks-cluster-arn": {"Ref": "X"}, "aws:PrincipalTag/kubernetes-namespace": "n"}}}}`}
	tests := []struct {
		name  string
		files map[string]string
		want  string // the warning; "" for none
	}{
		{"StringEquals", policy("StringEquals", "var.cluster"), ""},
		{"StringLike", policy("StringLike", "var.cluster"),
			"main.tf:1: aws_iam_policy.p: statement 1 (S): the StringLike value of aws:PrincipalTag/eks-cluster-name " + suffix},
		{"StringLike with a literal part", policy("StringLike", `"prod-${var.cluster}"`), ""},
		{"StringLike in JSON", inJSON, "p.json#$: statement 1: the StringLike value of aws:PrincipalTag/eks-cluster-arn " + suffix},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, tt.files))

			if got := Check(inv); len(got) != 0 {
				t.Errorf("violations = %q, want none", summaries(got))
			}
			if tt.want == "" && len(inv.Warnings) == 0 {
				return
			}
			if tt.want == "" || len(inv.Warnings) != 1 || !strings.HasSuffix(inv.Warnings[0], tt.want) {
				t.Errorf("warnings = %q, want %q", inv.Warnings, tt.want)
			}
		})
	}
}

func TestLoad_DoesNotTrustALiteralPinNextToADynamicCondition(t *testing.T) {
	policy := func(extra string) map[string]string {
		return map[string]string{"main.tf": `
data "aws_iam_policy_document" "pass" {
  statement {
    actions   = ["iam:PassRole"]
    resources = ["*"]` + strings.ReplaceAll(pinnedConditionsHCL, "RequestTag", "PrincipalTag") + extra + `
  }
}`}
	}

	if inv := mustLoad(t, writeFiles(t, policy(""))); len(Check(inv)) != 0 || len(inv.Warnings) != 0 {
		t.Errorf("literal pins: violations = %q, warnings = %q, want none", summaries(Check(inv)), inv.Warnings)
	}

	inv := mustLoad(t, writeFiles(t, policy(`
    dynamic "condition" {
      for_each = var.more
      content {}
    }`)))
	if got := Check(inv); len(got) != 1 || strings.Join(got[0].Missing, ",") != bothTags {
		t.Errorf("violations = %q, want one that misses both tags", summaries(got))
	}
	if len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], `not statically resolvable: dynamic "condition"`) {
		t.Errorf("warnings = %q", inv.Warnings)
	}
}

func TestLoad_KeepsAPinInEveryResourceNextToAnUnknownCondition(t *testing.T) {
	for name, content := range map[string]string{
		"dynamic condition": `
data "aws_iam_policy_document" "pass" {
  statement {
    actions = ["iam:PassRole"]
    resources = [
      "arn:aws:iam::1:role/&{aws:PrincipalTag/eks-cluster-name}/&{aws:PrincipalTag/kubernetes-namespace}/*",
      "arn:aws:iam::2:role/&{aws:PrincipalTag/eks-cluster-name}/&{aws:PrincipalTag/kubernetes-namespace}/*",
    ]
    dynamic "condition" {
      for_each = var.more
      content {}
    }
  }
}`,
		"unknown Condition": `
resource "aws_iam_policy" "pass" {
  policy = jsonencode({ Statement = {
    Effect    = "Allow"
    Action    = "iam:PassRole"
    Resource  = "arn:aws:iam::1:role/$${aws:PrincipalTag/eks-cluster-name}/$${aws:PrincipalTag/kubernetes-namespace}/*"
    Condition = var.x
  } })
}`,
	} {
		t.Run(name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": content}))

			if len(inv.Unattached) != 1 || len(inv.Unattached[0].Statements) != 1 {
				t.Fatalf("the statement was not loaded: %+v", inv.Unattached)
			}
			if got := Check(inv); len(got) != 0 {
				t.Errorf("violations = %q, want none", summaries(got))
			}
		})
	}
}

func TestLoad_WarnsThatAnUnknownSubjectNamespaceCouldBeAWildcard(t *testing.T) {
	for operator, want := range map[string]string{
		"StringEquals": "",
		"StringLike":   "aws_iam_role.agent: statement 1: the StringLike value of (unknown):sub is not statically known and could be a wildcard; it is accepted as a pin",
	} {
		t.Run(operator, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": `
resource "aws_iam_role" "agent" {
  assume_role_policy = jsonencode({ Statement = {
    Effect    = "Allow"
    Action    = "sts:AssumeRoleWithWebIdentity"
    Principal = { Federated = aws_iam_openid_connect_provider.eks.arn }
    Condition = { ` + operator + ` = { "${local.oidc}:sub" = "system:serviceaccount:${var.namespace}:agent" } }
  } })
}
resource "aws_iam_role_policy" "pass" {
  role   = aws_iam_role.agent.id
  policy = jsonencode({ Statement = { Effect = "Allow", Action = "iam:PassRole", Resource = "*" } })
}`}))

			if got := Check(inv); len(got) != 0 {
				t.Errorf("violations = %q, want none", summaries(got))
			}
			if got := strings.Join(inv.Warnings, "|"); (want == "") != (got == "") || !strings.HasSuffix(got, want) {
				t.Errorf("warnings = %q, want %q", got, want)
			}
		})
	}
}
