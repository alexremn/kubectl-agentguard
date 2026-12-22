package render

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Exception accepts the finding of one rule for one subject, as long as the grants behind it stay what they were.
type Exception struct {
	rule    string
	subject audit.Subject
	reason  string
	grants  string // the code of the grants that were accepted, as this tool prints it, or ""
	expires string // the last day in UTC, or ""
}

// Accepted is a finding that an exception took out of a report.
type Accepted struct {
	RuleID   string         `json:"ruleId"`
	Severity audit.Severity `json:"severity"`
	Subject  audit.Subject  `json:"subject"`
	Reason   string         `json:"reason"`
	Expires  string         `json:"expires,omitempty"`
}

// String is one line for people.
func (a *Accepted) String() string {
	until := ""
	if a.Expires != "" {
		until = " until " + a.Expires
	}
	return fmt.Sprintf("%s %s%s: %s", a.RuleID, a.Subject, until, a.Reason)
}

var grantsCode = regexp.MustCompile(`^g1-[0-9a-f]{32}$`)

// ParseExceptions reads a file of exceptions. Whatever it does not understand is an error.
func ParseExceptions(content []byte) ([]Exception, error) {
	raw, err := kube.YAMLToJSON(content)
	if err != nil {
		return nil, fmt.Errorf("it must be one document of YAML: %w", err)
	}
	var file map[string]any // not a struct: its decoder ignores case and turns numbers into text
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf(`it has no list "exceptions": %w`, err)
	}
	for _, key := range slices.Sorted(maps.Keys(file)) {
		if key != "exceptions" {
			return nil, fmt.Errorf("unknown field %q", key)
		}
	}
	list, ok := file["exceptions"].([]any)
	if !ok {
		return nil, errors.New(`it has no list "exceptions"`)
	}
	exceptions := make([]Exception, 0, len(list))
	for i := range list {
		e, err := newException(list[i])
		if err != nil {
			return nil, fmt.Errorf("exception %d: %w", i+1, err)
		}
		if slices.ContainsFunc(exceptions, func(other Exception) bool { return other.name() == e.name() }) {
			return nil, fmt.Errorf("exception %d: %s is there twice", i+1, e.name())
		}
		exceptions = append(exceptions, e)
	}
	return exceptions, nil
}

func newException(value any) (Exception, error) {
	fields, ok := value.(map[string]any)
	if !ok {
		return Exception{}, errors.New("it has no fields")
	}
	var e Exception
	var subject string
	known := map[string]*string{"rule": &e.rule, "subject": &subject, "reason": &e.reason, "grants": &e.grants, "expires": &e.expires}
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		field, ok := known[key]
		if !ok {
			return e, fmt.Errorf("unknown field %q", key)
		}
		text, _ := fields[key].(string)
		if strings.TrimSpace(text) == "" {
			return e, fmt.Errorf("%s must be text: put it in quotes, or leave the field out if it is optional", key)
		}
		*field = text
	}
	if e.rule == "" || subject == "" || e.reason == "" {
		return e, errors.New("it needs a rule, a subject and a reason")
	}
	if !slices.ContainsFunc(audit.Rules(), func(r audit.Rule) bool { return r.ID == e.rule }) {
		return e, fmt.Errorf("there is no rule %q", e.rule)
	}
	var err error
	if e.subject, err = parseShownSubject(subject); err != nil {
		return e, err
	}
	if e.grants != "" && !grantsCode.MatchString(e.grants) {
		return e, fmt.Errorf("grants %q is not a code that this tool prints", e.grants)
	}
	if e.expires != "" {
		if _, err := time.Parse(time.DateOnly, e.expires); err != nil {
			return e, fmt.Errorf("expires %q is not a date such as 2027-03-31", e.expires)
		}
	}
	return e, nil
}

// parseShownSubject also reads a subject as findings show it, which is the only way to name an IAM role or policy.
func parseShownSubject(s string) (audit.Subject, error) {
	kind, name, _ := strings.Cut(s, "/")
	switch {
	case (kind == audit.KindIAMRole || kind == audit.KindIAMPolicy) && name != "":
		return audit.Subject{Kind: kind, Name: name}, nil
	case kind == audit.KindServiceAccount || kind == audit.KindUser || kind == audit.KindGroup:
		return audit.ParseSubject(kind + ":" + name)
	default:
		return audit.ParseSubject(s)
	}
}

func (e *Exception) name() string { return e.rule + " " + e.subject.String() }

func (e *Exception) isFor(f *audit.Finding) bool { return e.rule == f.RuleID && e.subject == f.Subject }

// codeOf is half a hash, because people copy it. It changes with the grants and with the severity, like what a Baseline compares.
func codeOf(f *audit.Finding) string {
	sum := sha256.Sum256([]byte(encodeFields(hashOf(f, true), string(f.Severity))))
	return "g1-" + hex.EncodeToString(sum[:16])
}

// ApplyExceptions takes the accepted findings out of the report and returns them. An exception that does not hold is a
// warning, and its finding stays. isAudited tells for which rules and subjects a finding would be there if there was one.
func ApplyExceptions(r *audit.Report, exceptions []Exception, now time.Time, isAudited func(rule string, s audit.Subject) bool) []Accepted {
	var accepted []Accepted
	today := now.UTC().Format(time.DateOnly)
	for i := range exceptions {
		e := &exceptions[i]
		at := slices.IndexFunc(r.Findings, func(f audit.Finding) bool { return e.isFor(&f) })
		if at < 0 {
			if isAudited(e.rule, e.subject) {
				r.Warnings = append(r.Warnings, fmt.Sprintf("the exception for %s matches no finding: remove it, unless this run read less than the one it was made for", e.name()))
			}
			continue
		}
		f := &r.Findings[at]
		switch code := codeOf(f); {
		case e.expires != "" && e.expires < today:
			r.Warnings = append(r.Warnings, fmt.Sprintf("the exception for %s expired on %s", e.name(), e.expires))
		case e.grants == "":
			r.Warnings = append(r.Warnings, fmt.Sprintf("the exception for %s does not say which grants it accepts: for the present ones add grants: %s", e.name(), code))
		case e.grants != code:
			r.Warnings = append(r.Warnings, fmt.Sprintf("the exception for %s was for other grants or another severity: after a review of the present ones set grants: %s", e.name(), code))
		default:
			accepted = append(accepted, Accepted{RuleID: f.RuleID, Severity: f.Severity, Subject: f.Subject, Reason: e.reason, Expires: e.expires})
			r.Findings = slices.Delete(r.Findings, at, at+1)
			if s := slices.IndexFunc(r.Subjects, func(s audit.SubjectResult) bool { return s.Subject == e.subject }); s >= 0 {
				r.Subjects[s].Findings--
			}
		}
	}
	return accepted
}
