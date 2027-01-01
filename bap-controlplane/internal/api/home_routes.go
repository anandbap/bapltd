package api

import (
	"fmt"
	"net/http"
	"strings"
)

// HomeCount is one figure. N is null when its source could not be read, which is not the same as zero.
type HomeCount struct {
	Label string `json:"label"`
	N     *int   `json:"n"`
}

// HomeStep is one of the six steps: what the records count and what is missing. No step is ever "passed".
type HomeStep struct {
	Number  int         `json:"number"`
	Title   string      `json:"title"`
	Counts  []HomeCount `json:"counts"`
	Missing []string    `json:"missing"`
}

// homeFacts is what the six steps are counted from.
type homeFacts struct {
	machines, instances, knownAPI, labelOnly int
	allowed, refused, auditOnly, grants      int
	calls                                    int
	discovery                                bool // whether this caller sees discovery
	freshScans, openFindings                 *int
	enforced, chainIntact                    bool
	grantMinutes                             int
	siem                                     string // the health state of SIEM delivery; empty is not connected
}

// siemMissing is what step 6 says for each state of SIEM delivery. A confirmed, current one says nothing.
var siemMissing = map[string]string{
	"":                 "SIEM is not connected.",
	healthNotConnected: "SIEM is not connected.",
	healthFailing:      "SIEM delivery is failing.",
	healthWarning:      "SIEM delivery is behind.",
	healthUnconfirmed:  "The SIEM does not confirm what it receives.",
	healthNotReported:  "No delivery to the SIEM has been seen yet.",
}

func count(label string, n int) HomeCount { return HomeCount{Label: label, N: &n} }

func homeSteps(f homeFacts) []HomeStep {
	steps := []HomeStep{
		{Title: "Find every agent and know where it runs", Counts: []HomeCount{count("machines enrolled", f.machines)},
			Missing: []string{"Agents and MCP setups are found on enrolled machines only."}},
		{Title: "Every agent gets its own identity", Counts: []HomeCount{count("agent instances running", f.instances),
			count("recent API calls by a known instance", f.knownAPI), count("recent commands with a session label only", f.labelOnly)},
			Missing: []string{"Sessions seen only by hooks have a label, not a verified instance."}},
		{Title: "Every task states its intent", Missing: []string{"Agents state a task before they act. You can require this in Setup."}},
		{Title: "Policy allows or denies", Counts: []HomeCount{count("recent calls allowed", f.allowed),
			count("recent calls refused", f.refused), count("recent calls run in audit mode", f.auditOnly)}},
		{Title: "A grant follows", Counts: []HomeCount{count("recent grants issued", f.grants)},
			Missing: []string{fmt.Sprintf("An unused grant lasts %d minutes.", f.grantMinutes)}},
		{Title: "Every call is checked and every action is logged", Counts: []HomeCount{count("recent calls recorded", f.calls)}},
	}
	if missing := siemMissing[f.siem]; missing != "" {
		steps[5].Missing = []string{missing}
	}
	if f.discovery {
		steps[0].Counts = append(steps[0].Counts, HomeCount{Label: "machines with a fresh scan", N: f.freshScans},
			HomeCount{Label: "open discovery findings", N: f.openFindings})
	}
	if !f.enforced {
		steps[3].Missing = []string{"Grant rules are not enforced: a grant needs no rule."}
	}
	if !f.chainIntact {
		steps[5].Missing = append(steps[5].Missing, "The log chain is broken.")
	}
	for i := range steps {
		steps[i].Number = i + 1
		if steps[i].Counts == nil {
			steps[i].Counts = []HomeCount{}
		}
		if steps[i].Missing == nil {
			steps[i].Missing = []string{}
		}
	}
	return steps
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	calls, events, truncated := s.recentCalls()
	f := homeFacts{
		calls:        len(calls),
		discovery:    s.isAdminCaller(r),
		enforced:     s.policyStore.GrantRules().Enforce,
		grantMinutes: int(s.minter.DefaultTTL().Minutes()),
	}
	ok, err := s.auditStore.VerifyChain()
	f.chainIntact = ok && err == nil
	delivery, _ := s.siemChecks(r.Context(), s.auditStore.TotalCount())
	f.siem = delivery.State

	var expected []string
	seen := map[string]bool{}
	for _, a := range s.registry.List() {
		if strings.EqualFold(string(a.Status), "deregistered") {
			continue
		}
		f.machines++
		if a.InstanceID != "" && !seen[a.InstanceID] {
			seen[a.InstanceID] = true
			expected = append(expected, a.InstanceID)
		}
	}
	if f.discovery && s.inventory != nil && s.inventoryErr == nil {
		summary := s.inventory.Summary(expected)
		if n, ok := summary["fresh_workstations"].(int); ok {
			f.freshScans = &n
		}
		if n, ok := summary["open_findings"].(int); ok {
			f.openFindings = &n
		}
	}
	for _, in := range s.instances.List("") {
		if s.instances.Usable(in.ID) {
			f.instances++
		}
	}
	for _, c := range calls {
		_, known := s.instances.Get(c.InstanceID)
		switch {
		case c.Kind == "api" && known:
			f.knownAPI++
		case c.Kind == "command" && !known:
			f.labelOnly++
		}
		switch c.Outcome {
		case callRefused:
			f.refused++
		case callAuditOnly:
			f.auditOnly++
		case callPending, callUnknown:
		default: // allowed, failed after being allowed, or granted and not yet used
			f.allowed++
		}
	}
	for _, e := range events {
		if e.IsGrantRecord() && e.Decision == "ALLOW" {
			f.grants++
		}
	}
	s.writeTelemetry(w, r, map[string]any{"steps": homeSteps(f), "truncated": truncated,
		"needs_me": s.homeNeedsMe(r), "stopped": s.homeStopped(), "not_covered": s.homeNotCovered(f)})
}
