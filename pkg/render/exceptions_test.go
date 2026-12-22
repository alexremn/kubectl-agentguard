package render_test

import (
	"strings"
	"testing"
	"time"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

func TestApplyExceptions_HoldsThroughItsLastDayInUTC(t *testing.T) {
	role := audit.Subject{Kind: audit.KindIAMRole, Name: "deployer"}
	apply := func(fields string, now time.Time) ([]render.Accepted, []string) {
		exceptions, err := render.ParseExceptions([]byte("exceptions: [{rule: AG009, subject: IAMRole/deployer, reason: r" + fields + "}]"))
		if err != nil {
			t.Fatal(err)
		}
		report := &audit.Report{Findings: []audit.Finding{{RuleID: "AG009", Severity: audit.SeverityCritical, Subject: role}}}
		accepted := render.ApplyExceptions(report, exceptions, now, func(string, audit.Subject) bool { return true })
		return accepted, report.Warnings
	}
	_, warnings := apply("", time.Now())
	_, code, found := strings.Cut(strings.Join(warnings, ""), "grants: ")
	if !found {
		t.Fatalf("warnings = %q, want the code of the grants", warnings)
	}
	fields := ", grants: " + code + ", expires: 2027-03-31"
	ahead := time.FixedZone("UTC+3", 3*60*60)
	for _, tt := range []struct {
		now  time.Time
		want int
	}{
		{time.Date(2027, 3, 31, 23, 59, 59, 0, time.UTC), 1},
		{time.Date(2027, 4, 1, 2, 59, 59, 0, ahead), 1},
		{time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC), 0},
	} {
		if accepted, warnings := apply(fields, tt.now); len(accepted) != tt.want || len(warnings) != 1-tt.want {
			t.Errorf("at %s: accepted %v, warnings %q", tt.now, accepted, warnings)
		}
	}
}
