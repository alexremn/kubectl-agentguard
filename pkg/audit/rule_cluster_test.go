package audit

import (
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

const (
	certGroup      = "certificates.k8s.io"
	approvals      = "certificatesigningrequests/approval"
	clientSigner   = "kubernetes.io/kube-apiserver-client"
	kubeletSigner  = "kubernetes.io/kube-apiserver-client-kubelet"
	kubernetesSign = "kubernetes.io/*"
)

func approveFor(signers ...string) rbacv1.PolicyRule {
	return rule(certGroup, "signers", "approve", signers...)
}

func TestAG011_KubeletAPIThroughNodesProxy(t *testing.T) {
	runRuleCases(t, "AG011", []ruleCase{
		{"get is enough", []option{clusterGrant(agent, rule("", "nodes/proxy", "get"))}, []string{"*: get on nodes/proxy.core"}},
		{"every verb of an HTTP method", []option{clusterGrant(agent, rule("", "nodes/proxy", "create,delete,get,patch,update"))}, []string{"*: create,delete,get,patch,update on nodes/proxy.core"}},
		{"one named node", []option{clusterGrant(agent, rule("", "nodes/proxy", "create", "node-1"))}, []string{"*: create on nodes/proxy.core named node-1"}},
		{"any proxy subresource", []option{clusterGrant(agent, rule("", "*/proxy", "get"))}, []string{"*: get on */proxy.core"}},
		{"wildcard verb", []option{clusterGrant(agent, rule("", "nodes/proxy", "*"))}, []string{"*: * on nodes/proxy.core"}},
		{"the kubelet never asks about list and watch", []option{clusterGrant(agent, rule("", "nodes/proxy", "list,watch"))}, nil},
		{"the narrow subresources", []option{clusterGrant(agent, rule("", "nodes/metrics,nodes/stats,nodes/log,nodes/healthz,nodes/configz,nodes/pods", "get"))}, nil},
		{"reading nodes", []option{clusterGrant(agent, rule("", "nodes", "get,list,watch"))}, nil},
		{"proxy of pods and services", []option{clusterGrant(agent, rule("", "pods/proxy,services/proxy", "get,create"))}, nil},
		{"through a RoleBinding", []option{clusterRoleIn("agents", agent, rule("", "nodes/proxy", "get"))}, nil},
		{"in another group", []option{clusterGrant(agent, rule("metrics.k8s.io", "nodes/proxy", "get"))}, nil},
		{"full wildcard belongs to AG003", []option{clusterGrant(agent, fullWildcard)}, nil},
		{"inherited through a group", []option{clusterGrant(group("system:authenticated"), rule("", "nodes/proxy", "get"))}, []string{"*: get on nodes/proxy.core via Group/system:authenticated"}},
	})
}

func TestAG012_ApprovingClientCertificatesTakesBothPermissions(t *testing.T) {
	update := rule(certGroup, approvals, "update")
	both := []string{"*: update on " + approvals + "." + certGroup, "*: approve on signers." + certGroup}
	runRuleCases(t, "AG012", []ruleCase{
		{"both in one role", []option{clusterGrant(agent, update, approveFor())}, both},
		{"in two roles", []option{clusterGrant(agent, update), clusterGrant(agent, approveFor())}, both},
		{"one of them through a group", []option{clusterGrant(agent, update), clusterGrant(group("system:authenticated"), approveFor())}, []string{both[0], both[1] + " via Group/system:authenticated"}},
		{"patch instead of update", []option{clusterGrant(agent, rule(certGroup, approvals, "patch"), approveFor())}, []string{"*: patch on " + approvals + "." + certGroup, both[1]}},
		{"a named request", []option{clusterGrant(agent, rule(certGroup, approvals, "update", "mine"), approveFor())}, []string{both[0] + " named mine", both[1]}},
		{"the signer for clients", []option{clusterGrant(agent, update, approveFor(clientSigner))}, []string{both[0], both[1] + " named " + clientSigner}},
		{"the signer for kubelets as clients", []option{clusterGrant(agent, update, approveFor(kubeletSigner))}, []string{both[0], both[1] + " named " + kubeletSigner}},
		{"every signer of Kubernetes", []option{clusterGrant(agent, update, approveFor(kubernetesSign))}, []string{both[0], both[1] + " named " + kubernetesSign}},
		{"everything in the API group", []option{clusterGrant(agent, rule(certGroup, "*", "*"))}, []string{"*: * on *." + certGroup}},
		{"a signer of one's own is no evidence", []option{clusterGrant(agent, update, approveFor("example.com/x")), clusterGrant(agent, approveFor(clientSigner))}, []string{both[0], both[1] + " named " + clientSigner}},

		{"without a signer", []option{clusterGrant(agent, update)}, nil},
		{"without the approval", []option{clusterGrant(agent, approveFor(), rule(certGroup, "certificatesigningrequests", "create,update"))}, nil},
		{"a signer of one's own", []option{clusterGrant(agent, update, approveFor("example.com/x", "example.com/*"))}, nil},
		{"the signer for serving certificates", []option{clusterGrant(agent, update, approveFor("kubernetes.io/kubelet-serving"))}, nil},
		{"RBAC knows no other wildcard in a name", []option{clusterGrant(agent, update, approveFor("*", "kubernetes.io/kube-*", ""))}, nil},
		{"signing takes the key of the CA", []option{clusterGrant(agent, rule(certGroup, "certificatesigningrequests/status", "update"), rule(certGroup, "signers", "sign"))}, nil},
		{"the approval through a RoleBinding", []option{clusterRoleIn("agents", agent, update), clusterGrant(agent, approveFor())}, nil},
		{"the signer through a RoleBinding", []option{clusterGrant(agent, update), clusterRoleIn("agents", agent, approveFor())}, nil},
		{"full wildcard belongs to AG003", []option{clusterGrant(agent, fullWildcard)}, nil},
	})
}

func TestAG013_ChangingNodes(t *testing.T) {
	runRuleCases(t, "AG013", []ruleCase{
		{"every verb that changes one", []option{clusterGrant(agent, rule("", "nodes", "create,delete,deletecollection,get,patch,update"))}, []string{"*: delete,deletecollection,patch,update on nodes.core"}},
		{"one named node", []option{clusterGrant(agent, rule("", "nodes", "deletecollection,patch", "node-1"))}, []string{"*: patch on nodes.core named node-1"}},
		{"wildcard verb", []option{clusterGrant(agent, rule("", "nodes", "*"))}, []string{"*: * on nodes.core"}},
		{"reading and creating", []option{clusterGrant(agent, rule("", "nodes", "create,get,list,watch"))}, nil},
		{"the status of nodes", []option{clusterGrant(agent, rule("", "nodes/status", "patch,update"))}, nil},
		{"through a RoleBinding", []option{clusterRoleIn("agents", agent, rule("", "nodes", "patch"))}, nil},
		{"nodes of the metrics API", []option{clusterGrant(agent, rule("metrics.k8s.io", "nodes", "patch"))}, nil},
		{"full wildcard belongs to AG003", []option{clusterGrant(agent, fullWildcard)}, nil},
	})
}

func TestAG011ToAG013_MessagesSayWhatTheSubjectCanDo(t *testing.T) {
	const through = " cluster-wide, through ClusterRoleBinding/binding-0 to ClusterRole/role-0"
	assertMessage(t, "can use the kubelet API of nodes: get on nodes/proxy"+through, "AG011", clusterGrant(agent, rule("", "nodes/proxy", "get")))
	assertMessage(t, "can approve client certificates for the API server: update on "+approvals+" (API group certificates.k8s.io)"+through+" (and 1 more grant)",
		"AG012", clusterGrant(agent, rule(certGroup, approvals, "update"), approveFor(clientSigner)))
	assertMessage(t, "can change or delete nodes: patch on nodes"+through, "AG013", clusterGrant(agent, rule("", "nodes", "patch")))
}

func TestAG008AndAG010_CountTheRulesAboutNodesAndCertificates(t *testing.T) {
	for id, rules := range map[string][]rbacv1.PolicyRule{
		"AG011": {rule("", "nodes/proxy", "get")},
		"AG012": {rule(certGroup, approvals, "update"), approveFor()},
		"AG013": {rule("", "nodes", "patch")},
	} {
		snap := snapshot(serviceAccount(agent, nil), clusterGrant(admin, rules...), workload("Pod", "a", admin, nil, nil), grantIn("agents", agent, runDeployments))
		findings := mustAudit(t, snap, Options{AllSubjects: true}).Findings
		if f := findingOf(findings, "AG008", admin); f == nil || !strings.Contains(f.Message, "the permissions behind "+id) {
			t.Errorf("%s: AG008 = %+v, want it to name the rule", id, f)
		}
		want, _ := RuleByID(id)
		if f := findingOf(findings, "AG010", agent); f == nil || !strings.Contains(f.Message, "get its "+id) || f.Severity != want.Severity {
			t.Errorf("%s: AG010 = %+v, want it to name the rule and have its severity", id, f)
		}
	}
}

func TestRules_TheTextOfAG008AndAG010NamesEveryRuleTheyRestOn(t *testing.T) {
	for _, custom := range [][]Rule{nil, {{ID: "OWN-1"}}} {
		for _, r := range RulesWith(custom) {
			want := map[string]string{"AG008": "from AG001 to AG006 or AG011 to AG013 ", "AG010": "from AG001 to AG007, AG009 or AG011 to AG013 "}[r.ID]
			if custom != nil {
				want = map[string]string{"AG008": "from AG001 to AG006, AG011 to AG013 or your own rules ", "AG010": "from AG001 to AG007, AG009, AG011 to AG013 or your own rules "}[r.ID]
			}
			if !strings.Contains(r.Rationale, want) {
				t.Errorf("%s with %d own rules: %q does not say %q", r.ID, len(custom), r.Rationale, want)
			}
		}
	}
}

func TestExplain_ShowsTheRulesAboutNodesAndCertificates(t *testing.T) {
	snap := snapshot(clusterGrant(agent, rule("", "nodes/proxy", "get"), rule("", "nodes", "patch"), rule(certGroup, approvals, "update"), approveFor()))
	e := mustExplain(t, snap, agent)
	if got, want := ruleIDs(e.Findings, agent), []string{"AG011", "AG012", "AG013"}; !slices.Equal(got, want) || e.BlastRadius != SeverityCritical {
		t.Errorf("rules = %v, blast radius %s; want %v, CRITICAL", got, e.BlastRadius, want)
	}
}

func TestAG010_ComparesAdmissionPoliciesApartFromTheRestOfAG004(t *testing.T) {
	policies, everyAdmission := rule(admissionGroup, "validatingadmissionpolicies", "create"), rule(admissionGroup, "*", "create")
	webhooks, bind := rule(admissionGroup, "mutatingwebhookconfigurations", "create"), rule(rbacGroup, "clusterroles", "bind")
	for _, tt := range []struct {
		name         string
		own, reached rbacv1.PolicyRule
		want         bool
	}{
		{"policies do not cover bind", policies, bind, true},
		{"webhooks do not cover policies", webhooks, policies, true},
		{"policies cover policies", policies, policies, false},
		{"bind covers webhooks, as before", bind, webhooks, false},
		{"everything in the API group covers both", everyAdmission, rule(admissionGroup, "mutatingwebhookconfigurations,mutatingadmissionpolicies", "create"), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			snap := snapshot(serviceAccount(agent, nil), clusterGrant(agent, tt.own), grantIn("agents", agent, runDeployments), clusterGrant(admin, tt.reached))
			f := findingOf(mustAudit(t, snap, Options{Subjects: []Subject{agent}}).Findings, "AG010", agent)
			if got := f != nil && strings.Contains(f.Message, "get its AG004"); got != tt.want {
				t.Errorf("AG010 for AG004 = %v, want %v: %+v", got, tt.want, f)
			}
		})
	}
}

func TestSuggest_KeepsTheApprovalForASignerOfOnesOwn(t *testing.T) {
	update, both := rule(certGroup, approvals, "get,update"), approveFor("example.com/x", clientSigner, kubernetesSign)
	const own, updates = "*: approve on signers." + certGroup + " named example.com/x", approvals + "." + certGroup
	everyone := group("system:authenticated")
	runSuggestCases(t, []suggestCase{
		{"both are the subject's", []option{clusterGrant(agent, update, both)}, []string{"*: get,update on " + updates, own}, []string{
			"AG012 *: approve on signers." + certGroup + " named example.com/x," + kubernetesSign + "," + clientSigner + " => approve on signers named example.com/x",
		}},
		{"the approval is inherited", []option{clusterGrant(agent, both), clusterGrant(everyone, update)}, []string{own}, []string{
			"AG012 *: approve on signers." + certGroup + " named example.com/x," + kubernetesSign + "," + clientSigner + " => approve on signers named example.com/x",
		}},
		{"in rules of their own", []option{clusterGrant(agent, update, approveFor("example.com/x"), approveFor(clientSigner))}, []string{"*: get,update on " + updates, own}, []string{
			"AG012 *: approve on signers." + certGroup + " named " + clientSigner,
		}},
		{"a client signer is inherited too", []option{clusterGrant(agent, update, both), clusterGrant(everyone, approveFor(clientSigner))}, []string{"*: get on " + updates, own}, []string{
			"AG012 *: update on " + updates,
			"AG012 *: approve on signers." + certGroup + " named example.com/x," + kubernetesSign + "," + clientSigner + " => approve on signers named example.com/x",
		}},
	})
}
