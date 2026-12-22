package audit

import (
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// ownRule is a file with one rule; fields replace the permissions.
func ownRule(severity, permissions string) string {
	return "rules:\n- {id: ACME-1, severity: " + severity + ", title: Can deploy, rationale: why, remediation: how, anyOf: [" + permissions + "]}\n"
}

func mustParseRules(t *testing.T, content string) []CustomRule {
	t.Helper()
	rules, notes, err := ParseRules([]byte(content))
	if err != nil || len(notes) > 0 {
		t.Fatalf("ParseRules() = notes %q, error %v", notes, err)
	}
	return rules
}

func auditOwn(t *testing.T, content string, grants ...option) *Report {
	t.Helper()
	report, err := Audit(snapshot(append(grants, serviceAccount(agent, nil))...), nil, Options{AllSubjects: true}, mustParseRules(t, content)...)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

const createApps = "{verbs: [create], resource: applications.argoproj.io}"

const syncApps = "{verbs: [create, patch], resource: applications.argoproj.io}"

func TestCustomRule_ReportsWhoHoldsOneOfThePermissions(t *testing.T) {
	for _, tt := range []struct {
		name, permissions string
		grants            []option
		want              []string
	}{
		{"a verb of the list", syncApps, []option{grantIn("argo", agent, rule("argoproj.io", "applications", "get,patch"))}, []string{"argo: patch on applications.argoproj.io"}},
		{"no verb of the list", syncApps, []option{clusterGrant(agent, rule("argoproj.io", "applications", "get"))}, nil},
		{"two permissions about one resource are one grant", createApps + ", " + syncApps, []option{clusterGrant(agent, rule("argoproj.io", "applications", "create,patch"))}, []string{"*: create,patch on applications.argoproj.io"}},
		{"the same type of two API groups is not one", "{verbs: [get], resource: apps.a.io}, {verbs: [list], resource: apps.b.io}", []option{clusterGrant(agent, rule("a.io,b.io", "apps", "get,list"))}, []string{"*: get on apps.a.io", "*: list on apps.b.io"}},
		{"another API group", syncApps, []option{clusterGrant(agent, rule("example.com", "applications", "create"))}, nil},
		{"a wildcard that covers it", syncApps, []option{clusterGrant(agent, rule("*", "applications", "create"))}, []string{"*: create on applications.*"}},
		{"full control belongs to AG003", syncApps, []option{clusterGrant(agent, everything)}, nil},
		{"any of two permissions", syncApps + ", {verbs: [get], resource: nodes/proxy}", []option{clusterGrant(agent, rule("", "nodes/proxy", "get"))}, []string{"*: get on nodes/proxy.core"}},
		{"a short name", "{verbs: [delete], resource: deploy}", []option{clusterGrant(agent, rule("apps", "deployments", "delete"))}, []string{"*: delete on deployments.apps"}},
		{"a subresource is another permission", "{verbs: [get], resource: nodes/proxy}", []option{clusterGrant(agent, rule("", "nodes", "get"))}, nil},
		{"named objects count", "{verbs: [get], resource: configmaps}", []option{grantIn("ops", agent, rule("", "configmaps", "get", "x"))}, []string{"ops: get on configmaps.core named x"}},
		{"create and patch of one name create it with server-side apply", createApps, []option{grantIn("argo", agent, rule("argoproj.io", "applications", "create,patch", "x"))}, []string{"argo: create,patch on applications.argoproj.io named x"}},
		{"so do two roles", createApps, []option{grantIn("argo", agent, rule("argoproj.io", "applications", "create", "x")), grantIn("argo", agent, rule("argoproj.io", "applications", "patch"))}, []string{"argo: create on applications.argoproj.io named x"}},
		{"create of one name alone does not", createApps, []option{grantIn("argo", agent, rule("argoproj.io", "applications", "create", "x"))}, nil},
		{"nor in a namespace for a type without one", "{verbs: [create], resource: nodes}", []option{clusterRoleIn("ops", agent, rule("", "nodes", "create,patch", "x"))}, nil},
		{"a RoleBinding gives nothing without a namespace", "{verbs: [get], resource: nodes}", []option{clusterRoleIn("ops", agent, rule("", "nodes", "get"))}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := findingOf(auditOwn(t, ownRule("medium", tt.permissions), tt.grants...).Findings, "ACME-1", agent)
			if got := briefs(f); !slices.Equal(got, tt.want) {
				t.Fatalf("evidence = %q, want %q", got, tt.want)
			}
			if f != nil && (f.Severity != SeverityMedium || f.Title != "Can deploy" || f.Rationale != "why" || f.Remediation != "how" || !strings.HasPrefix(f.Message, "Can deploy: ")) {
				t.Errorf("the finding does not carry the text of the rule: %+v", f)
			}
		})
	}
}

// A minor rule must not make every account that it is about a privileged one.
func TestCustomRule_CountsForTheOtherRulesFromHighUp(t *testing.T) {
	bot := account("ops", "bot")
	mounts := true
	grants := []option{
		serviceAccount(bot, func(sa *corev1.ServiceAccount) { sa.AutomountServiceAccountToken = &mounts }), workload("Deployment", "bot", bot, nil, nil),
		grantIn("ops", bot, rule("argoproj.io", "applications", "create")), grantIn("ops", agent, createPods),
	}
	for severity, want := range map[string][2]string{
		"low": {"ACME-1", ""}, "medium": {"ACME-1", ""}, "high": {"ACME-1 AG008", "AG010 HIGH"}, "critical": {"ACME-1 AG008", "AG010 CRITICAL"},
	} {
		r := auditOwn(t, ownRule(severity, syncApps), grants...)
		reached := ""
		if f := findingOf(r.Findings, "AG010", agent); f != nil {
			reached = "AG010 " + string(f.Severity)
			if !strings.Contains(f.Message, "so get its ACME-1") {
				t.Errorf("%s: message = %q", severity, f.Message)
			}
			if mounted := findingOf(r.Findings, "AG008", bot); !strings.Contains(f.Rationale, "or your own rules") || mounted == nil || !strings.Contains(mounted.Rationale, "or your own rules") {
				t.Errorf("%s: AG008 or AG010 says that only a built-in rule can be the reason", severity)
			}
		}
		ids := ruleIDs(r.Findings, bot)
		slices.Sort(ids)
		if got := [2]string{strings.Join(ids, " "), reached}; got != want {
			t.Errorf("%s: bot and agent have %q, want %q", severity, got, want)
		}
	}
}

func TestCustomRule_ExplainAndSuggestFollowIt(t *testing.T) {
	rules := mustParseRules(t, ownRule("critical", syncApps))
	snap := snapshot(serviceAccount(agent, nil), grantIn("argo", agent, rule("argoproj.io", "applications", "get,create")))
	e, err := Explain(snap, nil, agent, rules...)
	if err != nil || e.BlastRadius != SeverityCritical || findingOf(e.Findings, "ACME-1", agent) == nil {
		t.Errorf("Explain() = %+v, %v; want the finding and its severity", e, err)
	}
	s, err := Suggest(snap, nil, agent, rules...)
	if err != nil || len(s.Roles) != 1 || len(s.Roles[0].Rules) != 1 || !slices.Equal(s.Roles[0].Rules[0].Verbs, []string{"get"}) {
		t.Fatalf("Suggest() = %+v, %v; want get alone", s, err)
	}
	if len(s.Removed) != 1 || s.Removed[0].RuleID != "ACME-1" || s.Removed[0].Reason != "Can deploy" {
		t.Errorf("removed = %+v", s.Removed)
	}
}

func TestCustomRule_AnyIDLeavesTheBuiltInRulesAlone(t *testing.T) {
	admin := account("ops", "admin")
	for _, id := range []string{"all", "All", "role", "ACME-1"} {
		content := strings.Replace(ownRule("critical", "{verbs: [get], resource: configmaps}"), "ACME-1", id, 1)
		r := auditOwn(t, content, serviceAccount(admin, nil), grantIn("ops", admin, readSecrets), grantIn("ops", agent, createPods, rule("", "configmaps", "get")))
		if findingOf(r.Findings, id, agent) == nil || findingOf(r.Findings, "AG010", agent) == nil {
			t.Errorf("%s: findings = %q, want it and AG010", id, ruleIDs(r.Findings, agent))
		}
	}
}

// AG005 replaces a read of every Secret by one of the named ones, but not if an own rule flags that too.
func TestCustomRule_SuggestDoesNotProposeWhatItFlags(t *testing.T) {
	rules := mustParseRules(t, ownRule("high", "{verbs: [get], resource: secrets}, {verbs: [list], resource: configmaps}"))
	admin := account("agents", "admin")
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(admin, nil), clusterGrant(admin, everything),
		grantIn("agents", agent, rule("", "*", "*"), readSecrets, createPods), workload("Deployment", "web", agent, nil, nil))
	snap.Workloads[0].SecretNames = []string{"db"}
	s, err := Suggest(snap, nil, agent, rules...)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range s.Removed {
		if strings.Contains(r.Replacement, "secrets named") {
			t.Errorf("the proposal claims a replacement that it does not have: %+v", r)
		}
	}
	for _, role := range s.Roles {
		for _, r := range role.Rules {
			if slices.Contains(r.Resources, "secrets") || slices.Contains(r.Resources, "configmaps") && slices.Contains(r.Verbs, "list") || slices.Contains(r.Verbs, "create") {
				t.Errorf("the proposal keeps a flagged permission: %+v", r)
			}
		}
	}
}

func TestParseRules_RefusesWhatItDoesNotUnderstand(t *testing.T) {
	valid := ownRule("high", syncApps)
	for name, tt := range map[string]struct{ content, want string }{
		"no list":               {"{}", `no list "rules"`},
		"an empty list":         {"rules: []", "no rule"},
		"another field":         {valid + "extra: 1\n", `unknown field "extra"`},
		"another rule field":    {strings.Replace(valid, "title:", "Title:", 1), `unknown field "Title"`},
		"no rationale":          {strings.Replace(valid, "rationale: why, ", "", 1), "rationale"},
		"a number as title":     {strings.Replace(valid, "Can deploy", "5", 1), "title must be text"},
		"a bad severity":        {strings.Replace(valid, "high", "severe", 1), "severe"},
		"a built-in ID":         {strings.Replace(valid, "ACME-1", "AG011", 1), "AG011"},
		"a built-in ID, lower":  {strings.Replace(valid, "ACME-1", "ag1", 1), "ag1"},
		"an ID with a space":    {strings.Replace(valid, "ACME-1", "ACME 1", 1), "ACME 1"},
		"the same ID twice":     {valid + strings.TrimPrefix(valid, "rules:\n"), "twice"},
		"two documents":         {valid + "---\n" + valid, "one document"},
		"no permission":         {ownRule("high", ""), "anyOf"},
		"a permission as text":  {ownRule("high", "get secrets"), "permission 1"},
		"another field in it":   {ownRule("high", "{verbs: [get], resource: pods, namespace: x}"), `unknown field "namespace"`},
		"no verbs":              {ownRule("high", "{resource: pods}"), "verbs"},
		"verbs as text":         {ownRule("high", "{verbs: get, resource: pods}"), "verbs"},
		"every verb":            {ownRule("high", "{verbs: ['*'], resource: pods}"), "*"},
		"a verb in capitals":    {ownRule("high", "{verbs: [Get], resource: pods}"), "Get"},
		"no resource":           {ownRule("high", "{verbs: [get]}"), "resource"},
		"every resource":        {ownRule("high", "{verbs: [get], resource: '*'}"), "*"},
		"every subresource":     {ownRule("high", "{verbs: [get], resource: pods/*}"), "pods/*"},
		"every API group":       {ownRule("high", "{verbs: [get], resource: 'pods.*'}"), "pods.*"},
		"a kind":                {ownRule("high", "{verbs: [get], resource: Pod}"), "Pod"},
		"a type without group":  {ownRule("high", "{verbs: [get], resource: applications}"), "TYPE.GROUP"},
		"a misspelt core type":  {ownRule("high", "{verbs: [get], resource: secretz}"), "secretz"},
		"an empty subresource":  {ownRule("high", "{verbs: [get], resource: pods/}"), "pods/"},
		"a version":             {ownRule("high", "{verbs: [get], resource: applications.argoproj.io/v1alpha1}"), "v1alpha1"},
		"a name in the request": {ownRule("high", "{verbs: [get], resource: pods/exec/x}"), "pods/exec/x"},
	} {
		if rules, _, err := ParseRules([]byte(tt.content)); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: ParseRules() = %d rules, error %v; want one with %q", name, len(rules), err, tt.want)
		}
	}
}

// These can be meant: a custom verb, and a type that another API group has too. But a rule that never fires must not go unseen.
func TestParseRules_NotesWhatLooksMisspelt(t *testing.T) {
	for permissions, want := range map[string]string{
		"{verbs: [udpate], resource: pods}":                              "udpate",
		"{verbs: [create], resource: pods/exce}":                         "exce",
		"{verbs: [create], resource: pods/exec}":                         "",
		"{verbs: [get], resource: deployments.app}":                      "deployments",
		"{verbs: [bind, use, 'impersonate:user-info'], resource: roles}": "",
		"{verbs: [get], resource: limitranges}":                          "",
	} {
		_, notes, err := ParseRules([]byte(ownRule("low", permissions)))
		if err != nil || (len(notes) > 0) != (want != "") || !strings.Contains(strings.Join(notes, ""), want) {
			t.Errorf("%s: notes %q, error %v; want %q", permissions, notes, err, want)
		}
	}
}
