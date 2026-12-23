package audit

import (
	"encoding/json"
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

func mustSuggest(t *testing.T, snap *kube.Snapshot, subject Subject) *Suggestion {
	t.Helper()
	suggestion, err := Suggest(snap, nil, subject)
	if err != nil {
		t.Fatalf("Suggest(%s) error = %v", subject, err)
	}
	return suggestion
}

func workloadReading(name string, runsAs Subject, secrets ...string) option {
	return func(s *kube.Snapshot) {
		workload("Deployment", name, runsAs, nil, nil)(s)
		s.Workloads[len(s.Workloads)-1].SecretNames = secrets
	}
}

func urlRule(url string, verbs ...string) rbacv1.PolicyRule {
	return rbacv1.PolicyRule{NonResourceURLs: []string{url}, Verbs: verbs}
}

// suggested shows every rule of the suggested roles, as brief writes evidence.
func suggested(s *Suggestion) []string {
	var out []string
	show := func(scope string, rules []rbacv1.PolicyRule) {
		for _, r := range rules {
			if len(r.NonResourceURLs) > 0 {
				out = append(out, scope+": "+strings.Join(r.Verbs, ",")+" on "+strings.Join(r.NonResourceURLs, ","))
				continue
			}
			out = append(out, brief(&Evidence{Scope: scope, APIGroups: r.APIGroups, Resources: r.Resources, Verbs: r.Verbs, ResourceNames: r.ResourceNames}))
		}
	}
	for i := range s.Roles {
		show(s.Roles[i].Namespace, s.Roles[i].Rules)
	}
	for i := range s.ClusterRoles {
		show(clusterScope, s.ClusterRoles[i].Rules)
	}
	return out
}

func removals(s *Suggestion) []string {
	out := make([]string, 0, len(s.Removed))
	for i := range s.Removed {
		r := &s.Removed[i]
		line := r.RuleID + " " + brief(&Evidence{Scope: r.Scope, APIGroups: r.APIGroups, Resources: r.Resources, Verbs: r.Verbs, ResourceNames: r.ResourceNames})
		if r.Replacement != "" {
			line += " => " + r.Replacement
		}
		out = append(out, line)
	}
	return out
}

type suggestCase struct {
	name        string
	grants      []option
	wantRules   []string
	wantRemoved []string
}

func runSuggestCases(t *testing.T, cases []suggestCase) {
	t.Helper()
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			s := mustSuggest(t, snapshot(append(tt.grants, serviceAccount(agent, nil))...), agent)
			assertLines(t, suggested(s), tt.wantRules)
			assertLines(t, removals(s), tt.wantRemoved)
		})
	}
}

func TestSuggest_RemovesExactlyWhatTheFindingsName(t *testing.T) {
	runSuggestCases(t, []suggestCase{
		{
			"exec next to other pod permissions",
			[]option{grantIn("agents", agent, rule("", "pods,pods/exec,pods/log", "create,get"), rule("", "secrets", "get", "llm-key"))},
			[]string{"agents: create,get on pods,pods/log.core", "agents: get on secrets.core named llm-key"},
			[]string{"AG002 agents: create,get on pods/exec.core"},
		},
		{
			"one entry of every list",
			[]option{grantIn("agents", agent, rule(",apps", "pods,statefulsets", "delete,get"))},
			[]string{
				"agents: delete,get on pods,statefulsets.core", "agents: delete,get on pods.apps", "agents: get on statefulsets.apps",
			},
			[]string{"AG006 agents: delete on statefulsets.apps"},
		},
		{
			"two findings in one rule",
			[]option{grantIn("agents", agent, rule("", "persistentvolumeclaims,pods,pods/dynamic", "delete,get,patch"))},
			[]string{
				"agents: get,patch on persistentvolumeclaims.core", "agents: delete,get,patch on pods.core", "agents: delete,get on pods/dynamic.core",
			},
			[]string{"AG001 agents: patch on pods/dynamic.core", "AG006 agents: delete on persistentvolumeclaims.core"},
		},
		{
			"two evidence entries from one rule",
			[]option{clusterGrant(agent, rule(rbacGroup, "clusterroles,roles", "bind,escalate,get"))},
			[]string{"*: get on clusterroles,roles.rbac.authorization.k8s.io"},
			[]string{
				"AG004 *: bind on clusterroles,roles.rbac.authorization.k8s.io", "AG004 *: escalate on clusterroles,roles.rbac.authorization.k8s.io",
			},
		},
		{
			"a finding that rests on two namespaces",
			[]option{
				grantIn("agents", agent, rule("", "pods/exec", "create"), rule("", "pods", "get")),
				grantIn("shop", agent, rule("", "pods/exec", "create"), rule("", "services", "get")),
			},
			[]string{"agents: get on pods.core", "shop: get on services.core"},
			[]string{"AG002 agents: create on pods/exec.core", "AG002 shop: create on pods/exec.core"},
		},
		{
			"the same rule through two bindings is one rule",
			[]option{
				grantIn("agents", agent, rule("", "persistentvolumeclaims", "delete,get")),
				grantIn("agents", agent, rule("", "persistentvolumeclaims", "get,delete")),
			},
			[]string{"agents: get on persistentvolumeclaims.core"},
			[]string{"AG006 agents: delete on persistentvolumeclaims.core"},
		},
		{
			"nodes and certificates",
			[]option{clusterGrant(agent, rule("", "nodes,nodes/metrics,nodes/proxy", "get,patch"),
				rule("certificates.k8s.io", "certificatesigningrequests,certificatesigningrequests/approval", "get,update"), rule("certificates.k8s.io", "signers", "approve"))},
			[]string{
				"*: get on nodes.core", "*: get,patch on nodes/metrics.core",
				"*: get,update on certificatesigningrequests.certificates.k8s.io", "*: get on certificatesigningrequests/approval.certificates.k8s.io",
			},
			[]string{
				"AG011 *: get,patch on nodes/proxy.core", "AG012 *: update on certificatesigningrequests/approval.certificates.k8s.io",
				"AG012 *: approve on signers.certificates.k8s.io", "AG013 *: patch on nodes.core",
			},
		},
		{
			"nothing flagged: rules that differ only in resources are merged",
			[]option{
				grantIn("agents", agent, rule("", "pods", "get,list"), rule("", "configmaps", "list,get"), rule("", "configmaps", "get", "settings")),
				clusterGrant(agent, rule("", "nodes", "get"), urlRule("/metrics", "get"), urlRule("/healthz", "get")),
			},
			[]string{
				"agents: get on configmaps.core named settings", "agents: get,list on configmaps,pods.core",
				"*: get on /healthz", "*: get on /metrics", "*: get on nodes.core",
			},
			nil,
		},
	})
}

func TestSuggest_ScopesSecretsToThoseTheWorkloadsOfTheSubjectRead(t *testing.T) {
	reading := []option{
		workloadReading("worker", agent, "llm-key", "vector-db"), workloadReading("cron", agent, "git-token", "llm-key"),
		workloadReading("foreign", account("shop", "ai-agent"), "stripe"), workloadReading("other", account("agents", "other"), "other-key"),
	}
	const named = "get on secrets named git-token, llm-key, vector-db in namespace agents"
	with := func(grants ...option) []option { return append(grants, reading...) }
	runSuggestCases(t, []suggestCase{
		{
			"in its own namespace",
			with(grantIn("agents", agent, rule("", "configmaps,secrets", "get,list"))),
			[]string{"agents: get,list on configmaps.core", "agents: get on secrets.core named git-token,llm-key,vector-db"},
			[]string{"AG005 agents: get,list on secrets.core => " + named},
		},
		{
			"cluster-wide: moved to its own namespace",
			with(clusterGrant(agent, rule("", "nodes,secrets", "get"))),
			[]string{"agents: get on secrets.core named git-token,llm-key,vector-db", "*: get on nodes.core"},
			[]string{"AG005 *: get on secrets.core => " + named},
		},
		{
			"in a namespace where it runs nothing: removed",
			with(grantIn("shop", agent, rule("", "secrets", "get,watch"))),
			nil,
			[]string{"AG005 shop: get,watch on secrets.core"},
		},
		{
			"list alone does not become get",
			with(grantIn("agents", agent, rule("", "secrets", "list"))),
			nil,
			[]string{"AG005 agents: list on secrets.core"},
		},
		{
			"writing is kept and still separate from reading",
			with(grantIn("agents", agent, rule("", "secrets", "create,get"))),
			[]string{"agents: create on secrets.core", "agents: get on secrets.core named git-token,llm-key,vector-db"},
			[]string{"AG005 agents: get on secrets.core => " + named},
		},
		{
			"no workload reads a secret: removed",
			[]option{grantIn("agents", agent, rule("", "secrets", "get")), workload("Deployment", "worker", agent, nil, nil)},
			nil,
			[]string{"AG005 agents: get on secrets.core"},
		},
	})
}

func TestSuggest_ReplacesWildcardsWithReading(t *testing.T) {
	const reading = "what ClusterRole system:aggregate-to-view allows of it (read-only, without secrets)"
	runSuggestCases(t, []suggestCase{
		{
			"verbs",
			[]option{grantIn("agents", agent, rule("", "configmaps,pods", "*"))},
			[]string{"agents: get,list,watch on configmaps,pods.core"},
			[]string{"AG003 agents: * on configmaps,pods.core => get, list, watch on the same resources"},
		},
		{
			"verbs, names kept",
			[]option{grantIn("agents", agent, rule("", "configmaps", "*", "settings"))},
			[]string{"agents: get,list,watch on configmaps.core named settings"},
			[]string{"AG003 agents: * on configmaps.core named settings => get, list, watch on the same resources"},
		},
		{
			"resources of one API group: nothing from other groups is added",
			[]option{grantIn("agents", agent, rule("batch", "*", "get,create"))},
			[]string{"agents: get on cronjobs,cronjobs/status,jobs,jobs/status.batch"},
			[]string{"AG003 agents: create,get on *.batch => " + reading},
		},
		{
			"API groups: no other resource and no other name is added",
			[]option{clusterGrant(agent, rule("*", "configmaps,widgets", "list,delete", "settings"))},
			[]string{"*: list on configmaps.core named settings"},
			[]string{"AG003 *: delete,list on configmaps,widgets.* named settings => " + reading},
		},
		{
			"a group that the read-only role does not know: removed",
			[]option{clusterGrant(agent, rule("acme.io", "*", "get"))},
			nil,
			[]string{"AG003 *: get on *.acme.io"},
		},
		{
			"a wildcard verb on secrets is first narrowed to reading and then scoped",
			[]option{grantIn("agents", agent, rule("", "secrets", "*")), workloadReading("worker", agent, "llm-key")},
			[]string{"agents: get on secrets.core named llm-key"},
			[]string{
				"AG003 agents: * on secrets.core => get, list, watch on the same resources",
				"AG005 agents: get,list,watch on secrets.core => get on secrets named llm-key in namespace agents",
			},
		},
	})
}

func TestSuggest_ReplacesClusterAdminWithTheWholeReadOnlyRole(t *testing.T) {
	s := mustSuggest(t, snapshot(offline, clusterBinding("admin", clusterAdmin, agent)), agent)
	if len(s.ClusterRoles) != 1 || len(s.Roles) != 0 {
		t.Fatalf("want one ClusterRole, got %d and %d Roles", len(s.ClusterRoles), len(s.Roles))
	}
	builtins, err := builtinClusterRoles()
	if err != nil {
		t.Fatal(err)
	}
	view := slices.IndexFunc(builtins, func(r rbacv1.ClusterRole) bool { return r.Name == "system:aggregate-to-view" })
	want := permissionSet(append([]rbacv1.PolicyRule{urlRule("*", "get")}, builtins[view].Rules...))
	if got := permissionSet(s.ClusterRoles[0].Rules); !slices.Equal(got, want) {
		t.Errorf("permissions = %v\nwant %v", got, want)
	}
}

// permissionSet writes out every combination that rules allow.
func permissionSet(rules []rbacv1.PolicyRule) []string {
	var out []string
	for _, r := range rules {
		for _, verb := range r.Verbs {
			for _, url := range r.NonResourceURLs {
				out = append(out, verb+" "+url)
			}
			for _, group := range r.APIGroups {
				for _, resource := range r.Resources {
					out = append(out, verb+" "+resource+"."+group+" "+strings.Join(r.ResourceNames, ","))
				}
			}
		}
	}
	return sortedUnique(out)
}

var awkwardGrants = []struct {
	name   string
	grants []option
}{
	{"cluster-admin", []option{clusterBinding("b", clusterAdmin, agent)}},
	{"cluster-admin in one namespace", []option{bindingIn("shop", "b", rbacv1.RoleRef{Kind: "ClusterRole", Name: clusterAdmin}, agent)}},
	{"edit in its own namespace", []option{bindingIn("agents", "b", rbacv1.RoleRef{Kind: "ClusterRole", Name: "edit"}, agent)}},
	{"edit in two namespaces", []option{
		bindingIn("agents", "b", rbacv1.RoleRef{Kind: "ClusterRole", Name: "edit"}, agent),
		bindingIn("shop", "b", rbacv1.RoleRef{Kind: "ClusterRole", Name: "edit"}, agent),
	}},
	{"admin everywhere", []option{clusterBinding("b", "admin", agent)}},
	{"*/exec", []option{clusterGrant(agent, rule("", "*/exec,*/attach,pods", "create,get"))}},
	{"*/ephemeralcontainers and */token", []option{clusterGrant(agent, rule("", "*/ephemeralcontainers,*/token", "create,patch,get"))}},
	{"every verb on secrets", []option{grantIn("agents", agent, rule("", "secrets", "*")), clusterGrant(agent, rule("", "secrets", "*"))}},
	{"every verb on pods/exec in two namespaces", []option{
		grantIn("agents", agent, rule("", "pods/exec", "*")), grantIn("shop", agent, rule("", "pods/exec", "*")),
	}},
	{"every verb and more", []option{clusterGrant(agent, rule("", "serviceaccounts,users,groups", "*,impersonate"))}},
	{"every resource with writing verbs", []option{clusterGrant(agent, rule("", "*", "create,delete"), rule(",apps", "*,secrets", "get,patch"))}},
	{"every group", []option{clusterGrant(agent, rule("*", "secrets,statefulsets,databases", "get,delete"))}},
	{"named objects", []option{
		grantIn("agents", agent, rule("", "secrets", "get,list", "a"), rule("", "pods/exec", "create", "p"), rule("apps", "statefulsets", "delete", "db")),
		clusterGrant(agent, rule(rbacGroup, "clusterroles", "bind", "edit", "viewer"), rule("", "users", "impersonate", "jane")),
	}},
	{"named full wildcard", []option{clusterGrant(agent, rule("*", "*", "*", "one"))}},
	{"webhooks, CRDs and databases", []option{clusterGrant(agent,
		rule("admissionregistration.k8s.io,apiextensions.k8s.io", "customresourcedefinitions,mutatingwebhookconfigurations,validatingwebhookconfigurations", "delete,get,patch"),
		rule("acme.io,postgresql.cnpg.io", "clusters,databases,widgets", "delete,deletecollection,get"),
	)}},
	{"constrained impersonation", []option{clusterGrant(agent, rule(authnGroup, "users,serviceaccounts,nodes", "impersonate:user-info,impersonate:serviceaccount,impersonate:arbitrary-node"))}},
	{"nodes, certificates and admission policies", []option{clusterGrant(agent,
		rule(",certificates.k8s.io", "*/proxy,*/approval,nodes,signers", "approve,get,update"), rule("admissionregistration.k8s.io", "*", "get,delete"),
	)}},
	{"nonResourceURLs", []option{clusterGrant(agent, urlRule("*", "*")), clusterRoleIn("agents", agent, urlRule("/metrics", "get"))}},
	{"rules that grant nothing", []option{grantIn("agents", agent,
		rbacv1.PolicyRule{Verbs: []string{"*"}, Resources: []string{"pods"}}, rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}},
	)}},
}

func TestSuggest_SuggestedRolesAuditWithoutFindings(t *testing.T) {
	for _, tt := range awkwardGrants {
		t.Run(tt.name, func(t *testing.T) {
			snap := snapshot(append(tt.grants, offline, workloadReading("worker", agent, "llm-key"))...)
			s := mustSuggest(t, snap, agent)
			report := mustAudit(t, rebound(s, workloadReading("worker", agent, "llm-key")), Options{Subjects: []Subject{agent}})
			for i := range report.Findings {
				t.Errorf("%s: %s", report.Findings[i].RuleID, report.Findings[i].Message)
			}
		})
	}
}

// rebound returns a snapshot in which the suggested roles are all that the subject is bound to.
func rebound(s *Suggestion, more ...option) *kube.Snapshot {
	snap := snapshot(offline)
	snap.Roles, snap.ClusterRoles = s.Roles, s.ClusterRoles
	if s.Subject.Kind == KindServiceAccount {
		serviceAccount(s.Subject, nil)(snap)
	}
	for i := range s.Roles {
		bindingIn(s.Roles[i].Namespace, "new", rbacv1.RoleRef{Kind: "Role", Name: s.Roles[i].Name}, s.Subject)(snap)
	}
	for i := range s.ClusterRoles {
		clusterBinding("new", s.ClusterRoles[i].Name, s.Subject)(snap)
	}
	for _, o := range more {
		o(snap)
	}
	return snap
}

func TestSuggest_NeverGrantsWhatTheSubjectDoesNotHold(t *testing.T) {
	for _, tt := range awkwardGrants {
		t.Run(tt.name, func(t *testing.T) {
			snap := snapshot(append(tt.grants, offline, workloadReading("worker", agent, "llm-key"))...)
			held := mustExplain(t, snap, agent).Permissions
			s := mustSuggest(t, snap, agent)
			check := func(scope string, rules []rbacv1.PolicyRule) {
				for _, r := range rules {
					for _, verb := range r.Verbs {
						for _, group := range r.APIGroups {
							for _, resource := range r.Resources {
								if !isHeld(held, scope, verb, group, resource, r.ResourceNames) {
									t.Errorf("%s: %s on %s in group %q named %v is new", scope, verb, resource, group, r.ResourceNames)
								}
							}
						}
					}
				}
			}
			for i := range s.Roles {
				check(s.Roles[i].Namespace, s.Roles[i].Rules)
			}
			for i := range s.ClusterRoles {
				check(clusterScope, s.ClusterRoles[i].Rules)
			}
		})
	}
}

func isHeld(held []Permission, scope, verb, group, resource string, names []string) bool {
	return slices.ContainsFunc(held, func(p Permission) bool {
		return (p.Scope == clusterScope || p.Scope == scope) &&
			(len(p.ResourceNames) == 0 || slices.Equal(p.ResourceNames, names)) &&
			slices.ContainsFunc(p.Verbs, func(entry string) bool { return verbMatches(entry, verb) }) &&
			slices.ContainsFunc(p.APIGroups, func(entry string) bool { return apiGroupMatches(entry, group) }) &&
			slices.ContainsFunc(p.Resources, func(entry string) bool { return resourceMatches(entry, resource) })
	})
}

func TestSuggest_KeepsNonResourceURLsOnlyWhereTheyHaveAnEffect(t *testing.T) {
	s := mustSuggest(t, snapshot(clusterGrant(agent, urlRule("/metrics", "get")), clusterRoleIn("agents", agent, urlRule("/logs", "get"))), agent)
	assertLines(t, suggested(s), []string{"*: get on /metrics"})
	if !slices.ContainsFunc(s.Notes, func(n string) bool {
		return strings.Contains(n, "/logs") && strings.Contains(n, "namespace agents") && strings.Contains(n, "no effect")
	}) {
		t.Errorf("no note about the rule that was left out: %q", s.Notes)
	}
}

// The names are spelled out, so they cannot change between two runs or two versions unnoticed.
func TestSuggest_NamesAndLabelsTheRoles(t *testing.T) {
	long := strings.Repeat("a", 60)
	for _, tt := range []struct {
		subject                   Subject
		wantRole, wantClusterRole string
	}{
		{agent, "ai-agent-7affdb57-least-privilege", "agents-ai-agent-7affdb57-least-privilege"},
		{account("agents", "v1.bot"), "v1-bot-e3ea4a71-least-privilege", "agents-v1-bot-e3ea4a71-least-privilege"},
		{user("Jane@Acme.io"), "jane-acme-io-e502c7ec-least-privilege", "jane-acme-io-e502c7ec-least-privilege"},
		{group("system:authenticated"), "system-authenticated-b20a2cfa-least-privilege", "system-authenticated-b20a2cfa-least-privilege"},
		{user("*"), "e724658d-least-privilege", "e724658d-least-privilege"},
		{account("agents", long), long[:38] + "-b67d9167-least-privilege", "agents-" + long[:31] + "-b67d9167-least-privilege"},
	} {
		t.Run(tt.subject.String(), func(t *testing.T) {
			s := mustSuggest(t, snapshot(grantIn("shop", tt.subject, rule("", "pods", "get")), clusterGrant(tt.subject, rule("", "nodes", "get"))), tt.subject)
			if len(s.Roles) != 1 || len(s.ClusterRoles) != 1 {
				t.Fatalf("got %d Roles and %d ClusterRoles, want one of each", len(s.Roles), len(s.ClusterRoles))
			}
			role, clusterRole := s.Roles[0].ObjectMeta, s.ClusterRoles[0].ObjectMeta
			if role.Name != tt.wantRole || role.Namespace != "shop" || clusterRole.Name != tt.wantClusterRole || clusterRole.Namespace != "" {
				t.Errorf("got Role %s/%s and ClusterRole %s, want shop/%s and %s", role.Namespace, role.Name, clusterRole.Name, tt.wantRole, tt.wantClusterRole)
			}
			for _, labels := range []map[string]string{role.Labels, clusterRole.Labels} {
				if labels["app.kubernetes.io/managed-by"] != "kubectl-agentguard" {
					t.Errorf("labels = %v", labels)
				}
			}
		})
	}
}

// Applying the proposal for one subject must not replace the role of another.
func TestSuggest_NoTwoSubjectsShareARoleName(t *testing.T) {
	long := strings.Repeat("a", 60)
	for _, tt := range []struct {
		name string
		a, b Subject
	}{
		{"the same name in two namespaces", account("team-a", "bot"), account("team-b", "bot")},
		{"namespace and name that join to the same text", account("a-b", "c"), account("a", "b-c")},
		{"a User and a ServiceAccount", user("bot"), account("agents", "bot")},
		{"a User and a Group", user("bot"), group("bot")},
		{"names that are equal after the cut", account("agents", long+"1"), account("agents", long+"2")},
		{"names of invalid characters only", user("*"), user("@@")},
		{"names that differ in replaced characters", user("jane@acme"), user("jane.acme")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			names := func(subject Subject) (role, clusterRole string) {
				s := mustSuggest(t, snapshot(grantIn("shared", subject, getPods), clusterGrant(subject, getPods)), subject)
				return s.Roles[0].Name, s.ClusterRoles[0].Name
			}
			roleA, clusterRoleA := names(tt.a)
			roleB, clusterRoleB := names(tt.b)
			if roleA == roleB || clusterRoleA == clusterRoleB {
				t.Errorf("%s and %s share Role %s or ClusterRole %s", tt.a, tt.b, roleA, clusterRoleA)
			}
			for _, name := range []string{roleA, clusterRoleA, roleB, clusterRoleB} {
				if problems := validation.IsDNS1123Label(name); len(problems) > 0 {
					t.Errorf("%q: %v", name, problems)
				}
			}
		})
	}
}

func TestSuggest_NotesNameTheBindingsToReplace(t *testing.T) {
	snap := snapshot(offline,
		grantIn("agents", agent, rule("", "pods", "get")),
		clusterRole("reader", rule("", "nodes", "get")),
		clusterBinding("readers", "reader", agent, user("jane")),
		clusterBinding("cluster-admin", clusterAdmin, group(groupMasters), agent),
		clusterBinding("unrelated", "reader", user("jane")),
	)
	assertLines(t, mustSuggest(t, snap, agent).Notes, []string{
		"Replaced by this proposal: ClusterRoleBinding/cluster-admin (to ClusterRole/cluster-admin). It also names other subjects: take this subject out of it instead of deleting it.",
		"Replaced by this proposal: ClusterRoleBinding/readers (to ClusterRole/reader). It also names other subjects: take this subject out of it instead of deleting it.",
		"Replaced by this proposal: RoleBinding/agents/binding-0 (to Role/agents/role-0). Delete it.",
		"Narrowed: * on nonResourceURLs * became get.",
	})
}

func TestSuggest_LeavesInheritedPermissionsToTheirGroups(t *testing.T) {
	snap := snapshot(
		grantIn("agents", agent, rule("", "pods", "get")),
		grantIn("agents", group("system:serviceaccounts:agents"), rule("", "secrets", "list")),
		clusterGrant(group(groupAuthenticated), rule("", "nodes", "get")),
	)
	s := mustSuggest(t, snap, agent)
	assertLines(t, suggested(s), []string{"agents: get on pods.core"})
	assertLines(t, removals(s), nil)
	const want = "The subject also inherits permissions from Group/system:authenticated, Group/system:serviceaccounts:agents. " +
		"Replacing its bindings does not change them: see the suggestions for the groups. With them, the audit still reports AG005 for the subject."
	if !slices.Contains(s.Notes, want) {
		t.Errorf("notes = %q, want one to be %q", s.Notes, want)
	}
}

func TestSuggest_WithoutDirectGrantsSaysSo(t *testing.T) {
	s := mustSuggest(t, snapshot(serviceAccount(agent, nil)), agent)
	assertLines(t, s.Notes, []string{"No binding that names the subject grants it anything, so there is nothing to narrow."})
	if s.Roles == nil || s.ClusterRoles == nil || s.Removed == nil || s.Warnings == nil || len(s.Roles)+len(s.ClusterRoles)+len(s.Removed) != 0 {
		t.Errorf("want empty lists, got %+v", s)
	}
}

func TestSuggest_UnknownSubjectIsAnError(t *testing.T) {
	_, err := Suggest(snapshot(serviceAccount(agent, nil)), nil, account("agents", "nobody"))
	if !errors.Is(err, ErrSubjectNotFound) || !strings.Contains(err.Error(), "ServiceAccount/agents/nobody") {
		t.Errorf("error = %v, want ErrSubjectNotFound naming the subject", err)
	}
}

func TestSuggest_CarriesTheWarningsOfTheSnapshotAndTheResolver(t *testing.T) {
	snap := snapshot(clusterBinding("b", "gone", agent))
	snap.Warnings = []string{"from the loader"}
	assertLines(t, mustSuggest(t, snap, agent).Warnings,
		[]string{"ClusterRoleBinding b references ClusterRole gone, which was not found: its grants are unknown", "from the loader"})
}

func TestSuggest_DoesNotDependOnTheOrderOfItsInput(t *testing.T) {
	build := func() *kube.Snapshot {
		return snapshot(offline, workloadReading("worker", agent, "llm-key"),
			bindingIn("agents", "edit", rbacv1.RoleRef{Kind: "ClusterRole", Name: "edit"}, agent, user("jane")),
			bindingIn("shop", "edit", rbacv1.RoleRef{Kind: "ClusterRole", Name: "edit"}, agent),
			clusterGrant(agent, rule(",apps", "*,secrets", "get,patch"), urlRule("/metrics", "get")),
			grantIn("agents", agent, rule("", "pods/dynamic,pods", "patch,get"), rule(rbacGroup, "roles", "bind,get")),
		)
	}
	want := ""
	for i := range 20 {
		snap := build()
		rand.Shuffle(len(snap.RoleBindings), func(i, j int) {
			snap.RoleBindings[i], snap.RoleBindings[j] = snap.RoleBindings[j], snap.RoleBindings[i]
		})
		rand.Shuffle(len(snap.ClusterRoles[0].Rules), func(i, j int) {
			rules := snap.ClusterRoles[0].Rules
			rules[i], rules[j] = rules[j], rules[i]
		})
		got, err := json.Marshal(mustSuggest(t, snap, agent))
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			want = string(got)
		} else if string(got) != want {
			t.Fatalf("run %d differs:\n%s\nwant\n%s", i, got, want)
		}
	}
}

func TestSuggest_EverySubjectOfTheVulnerableExampleCanBeFixed(t *testing.T) {
	snap, err := kube.LoadFiles([]string{"../../examples/vulnerable-agent.yaml"}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	narrowed := 0
	for _, subject := range mustAudit(t, snap, Options{AllSubjects: true}).Subjects {
		s := mustSuggest(t, snap, subject.Subject)
		narrowed += min(len(s.Removed), 1)
		after := rebound(s, func(after *kube.Snapshot) { after.Workloads = snap.Workloads })
		if findings := mustAudit(t, after, Options{Subjects: []Subject{subject.Subject}}).Findings; len(findings) > 0 {
			t.Errorf("%s still has %v", subject.Subject, ruleIDs(findings, subject.Subject))
		}
	}
	if narrowed != 7 {
		t.Errorf("narrowed %d subjects, want the 7 with RBAC findings or AG010", narrowed)
	}
}

func TestSuggest_RemovesTheWorkloadAccessThatAG010Flags(t *testing.T) {
	shopAdmin := account("shop", "admin")
	snap := snapshot(serviceAccount(agent, nil), clusterGrant(agent, rule("apps", "statefulsets", "create,get")),
		grantIn("agents", agent, createPods), clusterGrant(shopAdmin, everything))

	s := mustSuggest(t, snap, agent)

	removed := make([]string, 0, len(s.Removed))
	for _, r := range s.Removed {
		removed = append(removed, r.RuleID+" "+r.Scope+" "+strings.Join(r.Verbs, ",")+" "+strings.Join(r.Resources, ","))
	}
	assertLines(t, removed, []string{"AG010 * create statefulsets"})
	if !slices.ContainsFunc(s.Roles, func(r rbacv1.Role) bool { return r.Namespace == "agents" }) {
		t.Error("creating pods in agents, which reaches nothing, must stay")
	}
	if f := mustAudit(t, rebound(s, clusterGrant(shopAdmin, everything)), Options{Subjects: []Subject{agent}}).Findings; len(f) > 0 {
		t.Errorf("the suggested roles still have %v", ruleIDs(f, agent))
	}
}

func TestSuggest_RemovesTheWorkloadAccessThatReachesAnIAMRole(t *testing.T) {
	const roleARN = "arn:aws:iam::123456789012:role/admin"
	iam := &eks.Inventory{Roles: []*eks.Role{{Name: "admin", Trust: onlyAgent(), Policies: []*eks.Document{adminPolicy("p")}}}}
	aws := serviceAccount(account("agents", "aws"), irsa(roleARN))
	grants := []option{aws, grantIn("agents", agent, rule("apps", "deployments", "get,patch"))}

	t.Run("with the IAM files", func(t *testing.T) {
		s, err := Suggest(snapshot(append(grants, serviceAccount(agent, nil))...), iam, agent)
		if err != nil {
			t.Fatal(err)
		}
		if len(s.Removed) != 1 || s.Removed[0].RuleID != "AG010" {
			t.Errorf("removed = %+v, want the patch that AG010 flags", s.Removed)
		}
		if f := auditIAM(t, rebound(s, aws), iam, Options{Subjects: []Subject{agent}}).Findings; len(f) > 0 {
			t.Errorf("the suggested roles still have %v", ruleIDs(f, agent))
		}
	})
	t.Run("a subject with the same role gains nothing", func(t *testing.T) {
		s, err := Suggest(snapshot(append(grants, serviceAccount(agent, irsa(roleARN)))...), iam, agent)
		if err != nil || len(s.Removed) != 0 {
			t.Errorf("removed = %+v, %v; want nothing", s, err)
		}
	})
	t.Run("without them, changing pods", func(t *testing.T) {
		s := mustSuggest(t, snapshot(aws, serviceAccount(agent, nil), grantIn("agents", agent, rule("", "pods", "get,patch"))), agent)
		if notes := strings.Join(s.Notes, "\n"); !strings.Contains(notes, "--iam-dir") {
			t.Errorf("notes = %s, want one that says the IAM roles were not checked", notes)
		}
	})
	t.Run("without them", func(t *testing.T) {
		s := mustSuggest(t, snapshot(append(grants, serviceAccount(agent, nil))...), agent)
		if notes := strings.Join(s.Notes, "\n"); !strings.Contains(notes, "--iam-dir") {
			t.Errorf("notes = %s, want one that says the IAM roles were not checked", notes)
		}
		if warnings := strings.Join(s.Warnings, "\n"); !strings.Contains(warnings, "agents/aws") {
			t.Errorf("warnings = %q, want one about the role of agents/aws", warnings)
		}
	})
}

func TestSuggest_NotesNameTheEscalationPathsThatRemain(t *testing.T) {
	const why = " No rule flags it on its own; remove it if the agent does not need it."
	const unchecked = why + " The IAM roles of those ServiceAccounts were not checked: give --iam-dir."
	for _, tt := range []struct {
		name   string
		grants []option
		want   []string
	}{
		{"creating pods", []option{grantIn("agents", agent, rule("", "pods", "create,get"))}, []string{
			"Still possible with these roles: can run pods as any ServiceAccount in namespace agents and mount any Secret there (create on pods)." + unchecked,
		}},
		{"one note per kind and scope, whatever the rules", []option{
			clusterGrant(agent, rule("batch", "jobs", "create")),
			grantIn("agents", agent, rule("", "pods", "create"), rule("apps", "deployments", "patch,update"), rule("", "pods/exec", "create", "debug")),
			grantIn("agents", agent, rule("apps", "deployments", "patch,update,get")),
		}, []string{
			"Still possible with these roles: can run pods as any ServiceAccount in the cluster and mount any Secret there (create on jobs)." + unchecked,
			"Still possible with these roles: can run pods as any ServiceAccount in namespace agents and mount any Secret there (create on pods; patch, update on deployments)." + unchecked,
			"Still possible with these roles: can run commands in pods in namespace agents and use their ServiceAccount tokens (create on pods/exec named debug)." + why,
		}},
		{"only what is kept counts", []option{grantIn("agents", agent, rule("", "pods/exec", "create"), rule("", "secrets", "get", "a"))}, nil},
		{"reading", []option{grantIn("agents", agent, rule("", "pods,configmaps", "get,list"))}, nil},
		{"cluster-admin, narrowed to reading", []option{offline, clusterBinding("b", clusterAdmin, agent)}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			notes := slices.DeleteFunc(mustSuggest(t, snapshot(tt.grants...), agent).Notes, func(n string) bool { return !strings.Contains(n, "possible") })
			assertLines(t, notes, tt.want)
		})
	}
}

// The members of a group have its permissions only through it, so they offer it nothing that it did not have.
func TestSuggest_KeepsTheWorkloadAccessOfAGroupWhoseMembersHaveNothingMore(t *testing.T) {
	members := group("system:serviceaccounts:agents")
	s := mustSuggest(t, snapshot(serviceAccount(agent, nil), grantIn("agents", members, readSecrets, createPods)), members)
	for _, r := range s.Removed {
		if r.RuleID != "AG005" {
			t.Errorf("removed %+v, want only the Secrets of AG005", r)
		}
	}
}

// Patch and create on one name create the pod together. When a group has one half, the other is the subject's to give up.
func TestSuggest_RemovesTheHalfOfAnApplyThatTheSubjectHasItself(t *testing.T) {
	members := group("system:serviceaccounts:agents")
	shopAdmin := account("agents", "admin")
	for _, own := range []struct {
		verb, inherited string
		grant           func(rbacv1.PolicyRule) option
	}{
		{"patch", "create", func(r rbacv1.PolicyRule) option { return grantIn("agents", agent, r) }},
		{"patch", "create", func(r rbacv1.PolicyRule) option { return clusterGrant(agent, r) }},
		{"create", "patch", func(r rbacv1.PolicyRule) option { return clusterGrant(agent, r) }},
	} {
		theirs := grantIn("agents", members, rule("", "pods", own.inherited, "x"))
		snap := snapshot(serviceAccount(agent, nil), clusterGrant(shopAdmin, everything), theirs, own.grant(rule("", "pods", own.verb+",get", "x")))
		s := mustSuggest(t, snap, agent)
		left := mustAudit(t, rebound(s, clusterGrant(shopAdmin, everything), theirs), Options{Subjects: []Subject{agent}}).Findings
		if len(s.Removed) != 1 || len(left) > 0 {
			t.Errorf("own %s: removed %+v, left %v", own.verb, s.Removed, ruleIDs(left, agent))
		}
	}
}

func TestSuggest_WarnsAboutIAMRolesThatInheritedAccessReaches(t *testing.T) {
	aws := serviceAccount(account("agents", "aws"), irsa("arn:aws:iam::123456789012:role/admin"))
	s := mustSuggest(t, snapshot(aws, serviceAccount(agent, nil), grantIn("agents", group("system:serviceaccounts:agents"), createPods)), agent)
	if warnings := strings.Join(s.Warnings, "\n"); !strings.Contains(warnings, "agents/aws") {
		t.Errorf("warnings = %q, want one about the role of agents/aws", warnings)
	}
}

func TestSuggest_RemovesItsHalfOfAnApplyNextToOtherInheritedAccess(t *testing.T) {
	members := group("system:serviceaccounts:agents")
	theirs := []option{grantIn("agents", members, rule("", "pods", "create", "x")), grantIn("b", members, createPods),
		grantIn("b", account("b", "reader"), readSecrets), clusterGrant(account("agents", "admin"), everything)}
	snap := snapshot(append(slices.Clone(theirs), serviceAccount(agent, nil), grantIn("agents", agent, rule("", "pods", "patch", "x")))...)
	if s := mustSuggest(t, snap, agent); len(s.Removed) != 1 || s.Removed[0].Scope != "agents" {
		t.Errorf("removed %+v, want the patch in agents", s.Removed)
	}
}

func TestSuggest_WarnsAboutIAMRolesThatInheritedFullControlReaches(t *testing.T) {
	aws := serviceAccount(account("agents", "aws"), irsa("arn:aws:iam::123456789012:role/admin"))
	s := mustSuggest(t, snapshot(aws, serviceAccount(agent, nil), grantIn("agents", group("system:serviceaccounts:agents"), everything)), agent)
	if warnings := strings.Join(s.Warnings, "\n"); !strings.Contains(warnings, "agents/aws") {
		t.Errorf("warnings = %q, want one about the role of agents/aws", warnings)
	}
}
