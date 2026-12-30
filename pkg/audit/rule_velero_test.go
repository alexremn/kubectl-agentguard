package audit

import (
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

const downloads = "downloadrequests"

func veleroRule(resources, verbs string, names ...string) rbacv1.PolicyRule {
	return rule(veleroGroup, resources, verbs, names...)
}

func TestAG014_WritingWhatVeleroActsOn(t *testing.T) {
	inVelero := func(rules ...rbacv1.PolicyRule) []option { return []option{grantIn("velero", agent, rules...)} }
	runRuleCases(t, "AG014", []ruleCase{
		{"a new Backup", inVelero(veleroRule("backups", "create")), []string{"velero: create on backups.velero.io"}},
		{"a Restore that is changed", inVelero(veleroRule("restores", "patch,update")), []string{"velero: patch,update on restores.velero.io"}},
		{"a new Schedule", inVelero(veleroRule("schedules", "create")), []string{"velero: create on schedules.velero.io"}},
		{"all three, next to reading", inVelero(veleroRule("backups,restores,schedules", "create,get,list,patch,update,watch")), []string{"velero: create,patch,update on backups,restores,schedules.velero.io"}},
		{"in every namespace", []option{clusterGrant(agent, veleroRule("backups", "create"))}, []string{"*: create on backups.velero.io"}},
		{"in a namespace where Velero need not be", []option{grantIn("agents", agent, veleroRule("backups", "create"))}, []string{"agents: create on backups.velero.io"}},
		{"everything in the API group", inVelero(veleroRule("*", "*")), []string{"velero: * on *.velero.io"}},
		{"the type in every API group", inVelero(rule("*", "backups", "create")), []string{"velero: create on backups.*"}},
		{"wildcard verb", inVelero(veleroRule("schedules", "*")), []string{"velero: * on schedules.velero.io"}},
		{"one named Backup to change", inVelero(veleroRule("backups", "create,patch", "nightly")), []string{"velero: patch on backups.velero.io named nightly"}},
		{"inherited through a group", []option{grantIn("velero", group("system:authenticated"), veleroRule("backups", "create"))}, []string{"velero: create on backups.velero.io via Group/system:authenticated"}},

		{"create under a name alone allows nothing", inVelero(veleroRule("backups,restores,schedules", "create", "nightly")), nil},
		{"reading", inVelero(veleroRule("backups,restores,schedules", "get,list,watch")), nil},
		{"deleting: Velero reads a Backup from the storage again", inVelero(veleroRule("backups,restores,schedules", "delete,deletecollection")), nil},
		{"the other types of Velero", inVelero(veleroRule("deletebackuprequests,backupstoragelocations,podvolumebackups,"+downloads, "create,patch,update")), nil},
		{"a subresource", inVelero(veleroRule("backups/status", "patch,update")), nil},
		{"the same names in another API group", inVelero(rule("example.com", "backups,restores,schedules", "create")), nil},
		{"creating everything is no sign of Velero", inVelero(rule("*", "*", "create,patch,update")), nil},
		{"full wildcard belongs to AG003", []option{clusterGrant(agent, fullWildcard)}, nil},
	})
}

func TestAG015_DownloadingABackupTakesARequestAndReadingIt(t *testing.T) {
	create, get := veleroRule(downloads, "create"), veleroRule(downloads, "get")
	const on = " on " + downloads + ".velero.io"
	inVelero := func(rules ...rbacv1.PolicyRule) option { return grantIn("velero", agent, rules...) }
	everyone := group("system:authenticated")
	runRuleCases(t, "AG015", []ruleCase{
		{"both in one rule", []option{inVelero(veleroRule(downloads, "create,get"))}, []string{"velero: create,get" + on}},
		{"in two roles", []option{inVelero(create), inVelero(get)}, []string{"velero: create" + on, "velero: get" + on}},
		{"list instead of get", []option{inVelero(veleroRule(downloads, "create,list"))}, []string{"velero: create,list" + on}},
		{"watch instead of get", []option{inVelero(veleroRule(downloads, "create,watch"))}, []string{"velero: create,watch" + on}},
		{"the answer to a patch is the request", []option{inVelero(veleroRule(downloads, "create,patch"))}, []string{"velero: create,patch" + on}},
		{"so is the answer to a delete", []option{inVelero(veleroRule(downloads, "create,delete"))}, []string{"velero: create,delete" + on}},
		{"in every namespace", []option{clusterGrant(agent, create, get)}, []string{"*: create" + on, "*: get" + on}},
		{"the request everywhere, reading in one namespace", []option{clusterGrant(agent, create), inVelero(get)}, []string{"*: create" + on, "velero: get" + on}},
		{"reading everywhere, the request in one namespace", []option{inVelero(create), clusterGrant(agent, get)}, []string{"*: get" + on, "velero: create" + on}},
		{"wildcard verb", []option{inVelero(veleroRule(downloads, "*"))}, []string{"velero: *" + on}},
		{"everything in the API group", []option{inVelero(veleroRule("*", "*"))}, []string{"velero: * on *.velero.io"}},
		{"reading one by its name", []option{inVelero(create, veleroRule(downloads, "get", "mine"))}, []string{"velero: create" + on, "velero: get" + on + " named mine"}},
		{"a request under a name, by server-side apply", []option{inVelero(veleroRule(downloads, "create,patch", "mine"))}, []string{"velero: create,patch" + on + " named mine"}},
		{"server-side apply from two roles", []option{inVelero(veleroRule(downloads, "create", "mine")), inVelero(veleroRule(downloads, "patch", "mine"))}, []string{"velero: create" + on + " named mine", "velero: patch" + on + " named mine"}},
		{"reading is inherited", []option{inVelero(create), grantIn("velero", everyone, get)}, []string{"velero: create" + on, "velero: get" + on + " via Group/system:authenticated"}},
		{"only the pair that is in one place", []option{inVelero(create, get), grantIn("agents", agent, create), grantIn("other", agent, get)}, []string{"velero: create" + on, "velero: get" + on}},
		{"reading through a role that reads everything", []option{inVelero(create), clusterGrant(agent, rule("*", "*", "get,list,watch"))}, []string{"*: get,list,watch on *.*", "velero: create" + on}},
		{"the request through a role that creates everything", []option{inVelero(rule("*", "*", "create")), inVelero(get)}, []string{"velero: create on *.*", "velero: get" + on}},

		{"a request alone gets no URL", []option{inVelero(create)}, nil},
		{"reading alone", []option{inVelero(veleroRule(downloads, "delete,get,list,patch,watch"))}, nil},
		{"the two in different namespaces", []option{inVelero(create), grantIn("agents", agent, get)}, nil},
		{"create under a name alone allows nothing", []option{inVelero(veleroRule(downloads, "create,get", "mine"))}, nil},
		{"changing a request that is there", []option{inVelero(veleroRule(downloads, "get,patch,update"))}, nil},
		{"the answer to an update is what was sent", []option{inVelero(veleroRule(downloads, "create,update"))}, nil},
		{"deleting all of them", []option{inVelero(veleroRule(downloads, "create,deletecollection"))}, nil},
		{"the other types of Velero", []option{inVelero(veleroRule("backups,serverstatusrequests", "create,get"))}, nil},
		{"the same name in another API group", []option{inVelero(rule("example.com", downloads, "create,get"))}, nil},
		{"creating and reading everything is no sign of Velero", []option{inVelero(rule("*", "*", "create,get"))}, nil},
		{"in two roles that do not name Velero", []option{inVelero(rule("*", "*", "create")), clusterGrant(agent, rule("*", "*", "get"))}, nil},
		{"next to a full wildcard, which AG003 has", []option{inVelero(create), clusterGrant(agent, fullWildcard)}, nil},
		{"full wildcard belongs to AG003", []option{clusterGrant(agent, fullWildcard)}, nil},
	})
}

func TestAG014AndAG015_MessagesSayWhatTheSubjectCanDo(t *testing.T) {
	const through = " (API group velero.io) in namespace velero, through RoleBinding/velero/binding-0 to Role/velero/role-0"
	assertMessage(t, "can make Velero act for it with a Backup, a Restore or a Schedule: create on backups"+through,
		"AG014", grantIn("velero", agent, veleroRule("backups", "create")))
	assertMessage(t, "can download the backups of Velero: create, get on "+downloads+through,
		"AG015", grantIn("velero", agent, veleroRule(downloads, "create,get")))
}

func TestAG008AndAG010_CountTheRulesAboutVelero(t *testing.T) {
	for id, rules := range map[string][]rbacv1.PolicyRule{
		"AG014": {veleroRule("schedules", "create")},
		"AG015": {veleroRule(downloads, "create,list")},
	} {
		snap := snapshot(serviceAccount(agent, nil), grantIn("velero", admin, rules...), workload("Pod", "a", admin, nil, nil), grantIn("agents", agent, runDeployments))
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

func TestAG010_TheRulesAboutVeleroCountByNamespace(t *testing.T) {
	backups := veleroRule("backups", "create")
	for _, tt := range []struct {
		name string
		own  option
		want bool
	}{
		{"the same in the same namespace is nothing new", grantIn("velero", agent, backups), false},
		{"the same everywhere covers it", clusterGrant(agent, backups), false},
		{"the same in another namespace does not", grantIn("other", agent, backups), true},
		{"downloads do not cover Backups", grantIn("velero", agent, veleroRule(downloads, "create,get")), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			snap := snapshot(serviceAccount(agent, nil), tt.own, grantIn("agents", agent, runDeployments), grantIn("velero", admin, backups))
			f := findingOf(mustAudit(t, snap, Options{Subjects: []Subject{agent}}).Findings, "AG010", agent)
			if got := f != nil && strings.Contains(f.Message, "get its AG014"); got != tt.want {
				t.Errorf("AG010 for AG014 = %v, want %v: %+v", got, tt.want, f)
			}
		})
	}
}

func TestExplain_ShowsTheRulesAboutVelero(t *testing.T) {
	snap := snapshot(grantIn("velero", agent, veleroRule("restores", "create"), veleroRule(downloads, "create,watch")))
	e := mustExplain(t, snap, agent)
	if got, want := ruleIDs(e.Findings, agent), []string{"AG014", "AG015"}; !slices.Equal(got, want) || e.BlastRadius != SeverityCritical {
		t.Errorf("rules = %v, blast radius %s; want %v, CRITICAL", got, e.BlastRadius, want)
	}
}

func TestSuggest_LeavesOutWhatTheRulesAboutVeleroFlag(t *testing.T) {
	runSuggestCases(t, []suggestCase{
		{
			"writing Backups and Schedules, next to reading them",
			[]option{grantIn("velero", agent, veleroRule("backups,schedules", "create,get,list"))},
			[]string{"velero: get,list on backups,schedules.velero.io"},
			[]string{"AG014 velero: create on backups,schedules.velero.io"},
		},
		{
			"a download, with the reading: that shows the URLs of the requests of others too",
			[]option{grantIn("velero", agent, veleroRule(downloads+",backups", "create,get"))},
			[]string{"velero: get on backups.velero.io"},
			[]string{"AG014 velero: create on backups.velero.io", "AG015 velero: create,get on " + downloads + ".velero.io"},
		},
	})
}
