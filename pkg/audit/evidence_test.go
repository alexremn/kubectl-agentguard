package audit

import (
	"slices"
	"strings"
	"testing"
)

// The suggester subtracts APIGroups x Resources x Verbs of an evidence entry from the role rule, so an entry must not
// cover a combination that the rule would not flag on its own.
func TestEvidence_CoversOnlyCombinationsThatAreFlaggedOnTheirOwn(t *testing.T) {
	everything := rule(
		strings.Join([]string{"", "apps", "acme.io", "postgresql.cnpg.io", "apiextensions.k8s.io", "admissionregistration.k8s.io", rbacGroup, authnGroup}, ","),
		"pods,pods/exec,*/attach,pods/portforward,pods/dynamic,*/ephemeralcontainers,secrets,configmaps,serviceaccounts,serviceaccounts/token,users,groups,nodes,nodes/proxy,"+
			"roles,clusterroles,statefulsets,deployments,persistentvolumeclaims,namespaces,databases,clusters,redisclusters,customresourcedefinitions,"+
			"mutatingwebhookconfigurations,validatingwebhookconfigurations,mutatingadmissionpolicies,validatingadmissionpolicybindings",
		"get,list,watch,create,update,patch,delete,deletecollection,bind,escalate,impersonate,impersonate:user-info,impersonate:serviceaccount,impersonate:arbitrary-node",
	)
	findings := mustAudit(t, snapshot(clusterGrant(agent, everything)), Options{Subjects: []Subject{agent}}).Findings
	if got, want := ruleIDs(findings, agent), []string{"AG001", "AG002", "AG004", "AG011", "AG005", "AG006", "AG013"}; !slices.Equal(got, want) {
		t.Fatalf("rules = %v, want %v", got, want)
	}
	for _, f := range findings {
		for i := range f.Evidence {
			e := &f.Evidence[i]
			if e.Context {
				continue
			}
			for _, g := range e.APIGroups {
				for _, r := range e.Resources {
					for _, v := range e.Verbs {
						alone := mustAudit(t, snapshot(clusterGrant(agent, rule(g, r, v))), Options{Subjects: []Subject{agent}})
						if findingOf(alone.Findings, f.RuleID, agent) == nil {
							t.Errorf("%s evidence covers %s on %s in group %q, which is harmless", f.RuleID, v, r, g)
						}
					}
				}
			}
		}
	}
}
