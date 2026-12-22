package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// accept writes a file of exceptions and returns its path.
func accept(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "exceptions.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func auditWith(t *testing.T, input, exceptions string, more ...string) result {
	t.Helper()
	return run(t, input, append([]string{"audit", "--all-subjects", "-f", "-", "--exceptions", accept(t, exceptions)}, more...)...)
}

var grantsCode = regexp.MustCompile(`g1-[0-9a-f]{32}`)

// codeOf asks the tool for the code of the grants, as a user does: with an exception that has none.
func codeOf(t *testing.T, input, rule, subject string) string {
	t.Helper()
	r := auditWith(t, input, "exceptions: [{rule: "+rule+", subject: "+subject+", reason: r}]")
	code := grantsCode.FindString(r.stderr)
	if r.code() != 2 || code == "" {
		t.Fatalf("exit code %d, stderr %q; want the finding and the code of its grants", r.code(), r.stderr)
	}
	return code
}

func TestAudit_AnExceptionAcceptsOneFindingWithItsReason(t *testing.T) {
	bot, admin := codeOf(t, deployer, "AG010", "ci/bot"), codeOf(t, deployer, "AG003", "ops/admin")
	one := "exceptions:\n- {rule: AG010, subject: ci/bot, reason: Deploys ops., grants: " + bot + ", expires: 2999-12-31}\n"

	r := auditWith(t, deployer, one)
	if r.code() != 2 || strings.Contains(r.stdout, "AG010") || !strings.Contains(r.stdout, "AG003") || !strings.Contains(r.stdout, "1 finding (") {
		t.Errorf("one of two accepted: exit code %d, stdout %s", r.code(), r.stdout)
	}
	if want := "accepted: AG010 ServiceAccount/ci/bot until 2999-12-31: Deploys ops.\n"; !strings.Contains(r.stderr, want) {
		t.Errorf("stderr = %q, want %q in it", r.stderr, want)
	}

	both := one + "- {rule: AG003, subject: ServiceAccount/ops/admin, reason: Break glass., grants: " + admin + "}\n"
	if r = auditWith(t, deployer, both, "--strict"); r.code() != 0 || !strings.Contains(r.stdout, "No findings") {
		t.Errorf("both accepted: exit code %d (%v), stdout %s, stderr %s", r.code(), r.err, r.stdout, r.stderr)
	}

	out := decode[struct {
		Accepted []struct{ RuleID, Severity, Reason, Expires string }
		Findings []struct{ RuleID string }
		Warnings []string
	}](t, auditWith(t, deployer, one, "-o", "json").stdout)
	if len(out.Findings) != 1 || len(out.Warnings) != 0 || len(out.Accepted) != 1 ||
		out.Accepted[0].RuleID != "AG010" || out.Accepted[0].Severity != "CRITICAL" || out.Accepted[0].Reason != "Deploys ops." || out.Accepted[0].Expires != "2999-12-31" {
		t.Errorf("JSON = %+v", out)
	}
}

func TestAudit_AnExceptionThatDoesNotHoldIsAWarningAndTheFindingStays(t *testing.T) {
	code := codeOf(t, deployer, "AG010", "ci/bot")
	exception := func(fields string) string {
		return "exceptions: [{rule: AG010, subject: ci/bot, reason: r, " + fields + "}]"
	}
	wider := strings.Replace(deployer, "verbs: [patch]", "verbs: [patch, create]", 1)
	for name, tt := range map[string]struct{ input, exceptions, want string }{
		"expired":        {deployer, exception("grants: " + code + ", expires: 2020-01-31"), "expired on 2020-01-31"},
		"a wider grant":  {wider, exception("grants: " + code), codeOf(t, wider, "AG010", "ci/bot")},
		"no code":        {deployer, exception("expires: 2999-01-01"), code},
		"another rule":   {deployer, "exceptions: [{rule: AG001, subject: ci/bot, reason: r, grants: " + code + "}]", "matches no finding"},
		"a subject gone": {deployer, "exceptions: [{rule: AG010, subject: ci/gone, reason: r, grants: " + code + "}]", "matches no finding"},
	} {
		r := auditWith(t, tt.input, tt.exceptions)
		if r.code() != 2 || !strings.Contains(r.stdout, "AG010") || !strings.Contains(r.stderr, "warning: ") || !strings.Contains(r.stderr, tt.want) {
			t.Errorf("%s: exit code %d, stdout %s, stderr %q; want AG010 and a warning with %q", name, r.code(), r.stdout, r.stderr, tt.want)
		}
	}
	if code == codeOf(t, wider, "AG010", "ci/bot") {
		t.Error("a wider grant has the same code")
	}
}

func TestAudit_AnExceptionForWhatWasNotAuditedIsNoWarning(t *testing.T) {
	const other = "exceptions: [{rule: AG003, subject: ops/admin, reason: r, grants: g1-00000000000000000000000000000000}]"
	if r := run(t, deployer, "audit", "-f", "-", "--subject", "ci/bot", "--exceptions", accept(t, other)); strings.Contains(r.stderr, "warning") {
		t.Errorf("another subject: stderr = %q", r.stderr)
	}
	const iam = "exceptions: [{rule: AG007, subject: ci/bot, reason: r, grants: g1-00000000000000000000000000000000}]"
	if r := auditWith(t, deployer, iam); strings.Contains(r.stderr, "warning") {
		t.Errorf("an IAM rule without --iam-dir: stderr = %q", r.stderr)
	}
}

func TestAudit_AnExceptionThatMatchesNothingIsAWarningWhereverItsSubjectWouldBeAudited(t *testing.T) {
	const code = ", reason: r, grants: g1-00000000000000000000000000000000}]"
	for name, tt := range map[string]struct {
		exception string
		args      []string
		want      bool
	}{
		"in the namespace":              {"AG010, subject: ci/gone", []string{"-n", "ci", "--all-subjects"}, true},
		"in another namespace":          {"AG010, subject: ops/gone", []string{"-n", "ci", "--all-subjects"}, false},
		"a user, with a namespace":      {"AG010, subject: 'user:gone'", []string{"-n", "ci", "--all-subjects"}, false},
		"an IAM role":                   {"AG009, subject: IAMRole/gone", []string{"--iam-dir", "../../examples/iam"}, true},
		"an IAM role, with a namespace": {"AG009, subject: IAMRole/gone", []string{"--iam-dir", "../../examples/iam", "-n", "ci"}, true},
		"an IAM role, without IAM":      {"AG009, subject: IAMRole/gone", nil, false},
		"another subject by name":       {"AG009, subject: IAMRole/gone", []string{"--iam-dir", "../../examples/iam", "--subject", "ci/bot"}, false},
	} {
		r := run(t, deployer, append([]string{"audit", "-f", "-", "--exceptions", accept(t, "exceptions: [{rule: "+tt.exception+code)}, tt.args...)...)
		if got := strings.Contains(r.stderr, "matches no finding"); got != tt.want {
			t.Errorf("%s: warning %v, want %v: %v %s", name, got, tt.want, r.err, r.stderr)
		}
	}
}

func TestAudit_StrictSaysThatAnExceptionCanBeTheReason(t *testing.T) {
	const clean = "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: bot, namespace: ci}\n"
	r := auditWith(t, clean, "exceptions: [{rule: AG010, subject: ci/bot, reason: r}]", "--strict")
	if r.code() != 1 || !strings.Contains(r.err.Error(), "1 warning") || !strings.Contains(r.err.Error(), "an exception does not hold") {
		t.Errorf("exit code %d, error %v", r.code(), r.err)
	}
}

func TestAudit_ExceptionsGoBeforeTheBaseline(t *testing.T) {
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(baseline, []byte(run(t, deployer, "audit", "--all-subjects", "-f", "-", "-o", "json").stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	r := auditWith(t, deployer, "exceptions: [{rule: AG010, subject: ci/bot, reason: r, grants: "+codeOf(t, deployer, "AG010", "ci/bot")+"}]", "--baseline", baseline, "--strict")
	if r.code() != 0 || !strings.Contains(r.stderr, "accepted: AG010") || !strings.Contains(r.stderr, "baseline left out: 1") {
		t.Errorf("exit code %d (%v), stderr %q", r.code(), r.err, r.stderr)
	}
}

func TestAudit_RejectsAFileOfExceptionsThatItDoesNotUnderstand(t *testing.T) {
	const ok = "rule: AG010, subject: ci/bot, reason: r"
	for name, tt := range map[string]struct{ content, want string }{
		"no reason":        {"exceptions: [{rule: AG010, subject: ci/bot}]", "reason"},
		"a blank reason":   {"exceptions: [{rule: AG010, subject: ci/bot, reason: ' '}]", "reason"},
		"no such rule":     {"exceptions: [{rule: AG099, subject: ci/bot, reason: r}]", "AG099"},
		"no such subject":  {"exceptions: [{rule: AG010, subject: bot, reason: r}]", "bot"},
		"no date":          {"exceptions: [{" + ok + ", expires: soon}]", "soon"},
		"no such date":     {"exceptions: [{" + ok + ", expires: 2027-02-30}]", "2027-02-30"},
		"no code":          {"exceptions: [{" + ok + ", grants: everything}]", "everything"},
		"a misspelt field": {"exceptions: [{" + ok + ", expiry: 2027-01-01}]", "expiry"},
		"twice the same":   {"exceptions: [{" + ok + "}, {" + ok + "}]", "twice"},
		"another file":     {deployer, "one document"},
		"an empty file":    {"", `no list "exceptions"`},
		"two documents":    {"exceptions: [{" + ok + "}]\n---\nexceptions: []\n", "one document"},
		"after the end":    {"exceptions: [{" + ok + "}]\n...\nexceptions: []\n", "one document"},
		"an old line end":  {"exceptions: [{" + ok + "}]\r---\rexceptions: []\r", "one document"},
		"more than a list": {"exceptions: []\nException: []\n", "Exception"},
		"an empty date":    {"exceptions: [{" + ok + ", expires: }]", "expires"},
		"an empty code":    {"exceptions: [{" + ok + ", grants: ''}]", "grants"},
		"a capital letter": {"exceptions: [{" + ok + ", Expires: 2027-01-01}]", "Expires"},
		"no text":          {"exceptions: [{rule: AG010, subject: ci/bot, reason: no}]", "reason"},
		"no fields":        {"exceptions: [AG010]", "exception 1"},
	} {
		if r := auditWith(t, deployer, tt.content); r.code() != 1 || !strings.Contains(r.err.Error(), "--exceptions") || !strings.Contains(r.err.Error(), tt.want) || r.stdout != "" {
			t.Errorf("%s: exit code %d, error %v; want 1 and %q", name, r.code(), r.err, tt.want)
		}
	}
	if r := run(t, deployer, "audit", "-f", "-", "--exceptions", "gone.yaml"); r.code() != 1 || !strings.Contains(r.err.Error(), "gone.yaml") {
		t.Errorf("a missing file: exit code %d, error %v", r.code(), r.err)
	}
}

func TestAudit_AReasonStaysOnOneLine(t *testing.T) {
	r := auditWith(t, deployer, "exceptions: [{rule: AG010, subject: ci/bot, reason: \"a\\n::error::b\\e[2J\", grants: "+codeOf(t, deployer, "AG010", "ci/bot")+"}]")
	if strings.Contains(r.stderr, "\n::error") || strings.Contains(r.stderr, "\x1b") || !strings.Contains(r.stderr, "accepted: AG010") {
		t.Errorf("stderr = %q", r.stderr)
	}
}
