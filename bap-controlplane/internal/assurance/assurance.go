// Package assurance decides what the Security Assurance page may claim about each requirement.
//
// A requirement names checks. A check is either run by a verification script or is a known gap that
// nothing runs. A state is decided when it is read, from the recorded runs and the control plane's own
// log, so nothing is met because a file says so.
package assurance

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// States of a check.
const (
	CheckVerified    = "verified"
	CheckTestPassed  = "test_passed"
	CheckFailed      = "failed"
	CheckUnconfirmed = "unconfirmed"
	CheckStale       = "stale"
	CheckNotRun      = "not_run"
	CheckNotCovered  = "not_covered"
)

// States of a requirement.
const (
	Missing        = "missing"
	NotCovered     = "not_covered"
	Failing        = "failing"
	NotVerified    = "not_verified"
	Verified       = "verified"
	TestPassed     = "test_passed"
	PartlyVerified = "partly_verified"
	PartlyTested   = "partly_tested"
)

// ExpectReport marks a check the log cannot confirm: the script's report is all there is.
const ExpectReport = "report"

var expectations = map[string]bool{ExpectReport: true, "grant_issued": true, "grant_refused": true, "grant_used": true,
	"use_refused": true, "grant_short": true, "delegated_used": true, "expiry_narrowed": true, "revoked_then_refused": true}

// Check is one thing to try, or one known gap.
type Check struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Expect string `json:"expect,omitempty"` // how the log confirms it; "report" when it cannot
	Gap    string `json:"gap,omitempty"`    // why nothing checks it; exactly one of Expect and Gap
}

// Requirement is one line of a requirement list.
type Requirement struct {
	ID         string  `json:"id"`
	Title      string  `json:"title"`
	Capability string  `json:"capability"`
	Checks     []Check `json:"checks"`
}

// Evidence names what a check did, so it can be looked up in the log.
type Evidence struct {
	GrantID    string `json:"grant_id,omitempty"`
	InstanceID string `json:"instance_id,omitempty"`
	Action     string `json:"action,omitempty"`
	Resource   string `json:"resource,omitempty"`
}

// Result is what a script saw for one check.
type Result struct {
	Check    string     `json:"check"`
	Passed   bool       `json:"passed"`
	Detail   string     `json:"detail,omitempty"`
	Ms       int64      `json:"ms,omitempty"`
	Evidence []Evidence `json:"evidence,omitempty"`
}

// Run is one execution of a verification script.
type Run struct {
	Script  string   `json:"script"`
	Release string   `json:"release"` // the release of the control plane the checks ran against
	Rig     string   `json:"rig"`     // what they ran against, in words
	Results []Result `json:"results"`
	Time    string   `json:"time,omitempty"` // set by the server
	By      string   `json:"by,omitempty"`   // set by the server
}

// CheckStatus is a check with the latest result for it.
type CheckStatus struct {
	Check
	State    string     `json:"state"`
	Detail   string     `json:"detail,omitempty"`
	Ms       int64      `json:"ms,omitempty"`
	Time     string     `json:"time,omitempty"`
	Release  string     `json:"release,omitempty"`
	Rig      string     `json:"rig,omitempty"`
	Evidence []Evidence `json:"evidence,omitempty"`
}

// Status is what may be said about one requirement.
type Status struct {
	ID     string        `json:"id"`
	Title  string        `json:"title"`
	State  string        `json:"state"`
	Checks []CheckStatus `json:"checks"`
}

// Confirmer is what the control plane's own log says about a run.
type Confirmer interface {
	Here(run Run) bool                     // some evidence the run cites is in this log
	Confirms(expect string, r Result) bool // the log shows what r claims
	Intact() bool                          // the log chain verifies
}

//go:embed requirements.json
var requirementsJSON []byte

// capabilitiesJSON says what this release implements: "yes", "partly" or "no".
//
//go:embed capabilities.json
var capabilitiesJSON []byte

func capabilities() map[string]string {
	out := map[string]string{}
	_ = json.Unmarshal(capabilitiesJSON, &out) // embedded and tested
	return out
}

// Load reads a requirement list; "" is the one shipped with the release.
func Load(path string) ([]Requirement, error) {
	raw := requirementsJSON
	if path != "" {
		var err error
		if raw, err = os.ReadFile(path); err != nil {
			return nil, err
		}
	}
	var reqs []Requirement
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&reqs); err != nil {
		return nil, fmt.Errorf("requirement list: %w", err)
	}
	if len(reqs) == 0 {
		return nil, errors.New("requirement list: it is empty")
	}
	seen, checks := map[string]bool{}, map[string]bool{}
	for _, q := range reqs {
		if q.ID == "" || seen[q.ID] || len(q.Checks) == 0 {
			return nil, fmt.Errorf("requirement %q: it needs a unique ID and at least one check", q.ID)
		}
		seen[q.ID] = true
		for _, c := range q.Checks {
			switch {
			case c.ID == "" || checks[c.ID]:
				return nil, fmt.Errorf("requirement %s: check ID %q is empty or used twice", q.ID, c.ID)
			case (c.Expect == "") == (c.Gap == ""):
				return nil, fmt.Errorf("check %s: it needs exactly one of expect and gap", c.ID)
			case c.Expect != "" && !expectations[c.Expect]:
				return nil, fmt.Errorf("check %s: unknown expect %q", c.ID, c.Expect)
			}
			checks[c.ID] = true
		}
	}
	return reqs, nil
}

// Evaluate decides every state from the runs, oldest first, for the control plane's release.
func Evaluate(reqs []Requirement, runs []Run, release string, log Confirmer) []Status {
	type latest struct {
		run    Run
		result Result
	}
	results := map[string]latest{}
	for _, run := range runs {
		for _, r := range run.Results {
			// A run published from another release does not hide what was seen on this one.
			if have, ok := results[r.Check]; ok && have.run.Release == release && run.Release != release {
				continue
			}
			results[r.Check] = latest{run, r}
		}
	}
	implemented := capabilities()
	intact := log.Intact()
	out := make([]Status, 0, len(reqs))
	for _, q := range reqs {
		s := Status{ID: q.ID, Title: q.Title}
		var gaps, bad, verified, tested int
		for _, c := range q.Checks {
			cs := CheckStatus{Check: c, State: CheckNotRun}
			if l, ran := results[c.ID]; c.Gap != "" {
				cs.State = CheckNotCovered
				gaps++
			} else if ran {
				cs.Detail, cs.Ms, cs.Evidence = l.result.Detail, l.result.Ms, l.result.Evidence
				cs.Time, cs.Release, cs.Rig = l.run.Time, l.run.Release, l.run.Rig
				switch {
				case l.run.Release != release:
					cs.State = CheckStale
				case !l.result.Passed:
					cs.State = CheckFailed
				case !intact:
					cs.State = CheckUnconfirmed
				case c.Expect != ExpectReport && len(l.result.Evidence) == 0:
					cs.State = CheckUnconfirmed // the log could show it, and the run cites nothing to look for
				case !log.Here(l.run):
					cs.State = CheckTestPassed
				case c.Expect != ExpectReport && !log.Confirms(c.Expect, l.result):
					cs.State = CheckUnconfirmed
				default:
					cs.State = CheckVerified
				}
			}
			switch cs.State {
			case CheckFailed, CheckUnconfirmed:
				bad++
			case CheckVerified:
				verified++
			case CheckTestPassed:
				tested++
			}
			s.Checks = append(s.Checks, cs)
		}
		switch have := implemented[q.Capability]; {
		case have != "yes" && have != "partly":
			s.State = Missing
		case gaps == len(q.Checks):
			s.State = NotCovered
		case bad > 0:
			s.State = Failing
		case verified+tested == 0:
			s.State = NotVerified
		case verified == len(q.Checks):
			s.State = Verified
		case verified+tested == len(q.Checks):
			s.State = TestPassed
		case tested == 0:
			s.State = PartlyVerified
		default:
			s.State = PartlyTested
		}
		out = append(out, s)
	}
	return out
}
