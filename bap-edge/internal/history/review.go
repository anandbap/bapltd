package history

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// Review answers "what flowed through BAP, and what did BAP miss or get wrong" across many sessions.
// It reads only. Every finding is a suspicion with the evidence behind it, never a verdict, and the
// report states what it cannot see so silence is not mistaken for safety.

const (
	SeverityInfo = "info"
	SeverityWarn = "warn"
)

// Reason classes group refusals by cause, because the right remedy differs by cause.
const (
	ClassPolicyExpired  = "policy_expired"
	ClassNeedsApproval  = "needs_human_approval"
	ClassTamper         = "tamper_or_drift"
	ClassNotAllowlisted = "not_allowlisted"
	ClassDanger         = "danger_zone"
	ClassOther          = "other"
)

// ClassifyReason maps a refusal reason to its class.
func ClassifyReason(reason string) string {
	r := strings.ToLower(reason)
	switch {
	case strings.Contains(r, "offline budget") || strings.Contains(r, "policy expired"):
		return ClassPolicyExpired
	case strings.Contains(r, "humanapproval") || strings.Contains(r, "approval required") || strings.Contains(r, "pending_approval"):
		return ClassNeedsApproval
	case strings.Contains(r, "hashmismatch") || strings.Contains(r, "drift") || strings.Contains(r, "tamper"):
		return ClassTamper
	case strings.Contains(r, "whitelist") || strings.Contains(r, "allowlist") || strings.Contains(r, "not in the approved"):
		return ClassNotAllowlisted
	case IsDanger(reason, "", ""):
		return ClassDanger
	}
	return ClassOther
}

// IsFixtureSession reports ids that belong to tests or diagnostics, not to real agent work.
func IsFixtureSession(id string) bool {
	for _, p := range []string{"sess-cchook-", "diagnostic-", "test-", "fixture-"} {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

// ReviewOptions narrows a review.
type ReviewOptions struct {
	Since time.Time // zero means everything
}

// ReviewSession is one session's line in the review.
type ReviewSession struct {
	ID      string   `json:"session_id"`
	Source  string   `json:"source,omitempty"`
	Fixture bool     `json:"fixture,omitempty"`
	Events  int      `json:"events"`
	Allowed int      `json:"allowed"`
	Blocked int      `json:"blocked"`
	Prompts int      `json:"prompts"`
	Layers  []string `json:"reporting_layers"`
	First   string   `json:"first"`
	Last    string   `json:"last"`
}

// Finding is a suspected miss or mistake.
type Finding struct {
	Severity string `json:"severity"`
	Kind     string `json:"kind"`
	Session  string `json:"session_id,omitempty"`
	Detail   string `json:"detail"`
	Suggest  string `json:"suggest,omitempty"`
}

// ReviewTotals counts the whole window.
type ReviewTotals struct {
	Events          int `json:"events"`
	Allowed         int `json:"allowed"`
	Blocked         int `json:"blocked"`
	HandedOff       int `json:"handed_off"`
	RealSessions    int `json:"real_sessions"`
	FixtureSessions int `json:"fixture_sessions"`
}

// How an allowed action was authorised. Empty approval on an allowed row means policy needed no one.
const (
	SourceHuman          = "manual_human"
	SourceAutoApprove    = "auto_approve_window"
	SourcePolicy         = "policy"
	SourceRememberedRule = "remembered_rule"
	SourceSession        = "session_pattern" // a human approved a pattern (`approve --session`) for this session
)

// ApprovalSource says how an executed action was authorised, or "" when it was not allowed to run.
func ApprovalSource(r Row) string {
	if !isAllowed(r.Decision) {
		return ""
	}
	switch r.Approval {
	case "human":
		return SourceHuman
	case "auto_approve":
		return SourceAutoApprove
	case "remembered_rule":
		return SourceRememberedRule
	case "session":
		return SourceSession
	}
	return SourcePolicy
}

// ApprovalEvent is one manual decision or one auto-approve window change, with who and when.
type ApprovalEvent struct {
	Time    string `json:"time"`
	Kind    string `json:"kind"` // approval_approved | approval_denied | auto_approve_on | auto_approve_off
	Session string `json:"session_id,omitempty"`
	Detail  string `json:"detail"` // carries by=<actor>, method, request id or window end
}

// RuleUse is one session pattern, remembered rule or auto-approve window and how many allowed actions
// it covered, so a reader can see who made the decision that later approvals relied on.
type RuleUse struct {
	Source string `json:"source"` // session_pattern | remembered_rule | auto_approve_window
	Detail string `json:"detail"` // as recorded: rule id, scope, approved_by / opened_by, expiry
	Uses   int    `json:"uses"`
	First  string `json:"first"`
	Last   string `json:"last"`
}

func ruleUse(uses map[string]*RuleUse, source, detail, ts string) {
	key := source + "|" + detail
	u := uses[key]
	if u == nil {
		u = &RuleUse{Source: source, Detail: detail, First: ts}
		uses[key] = u
	}
	u.Uses++
	if ts < u.First {
		u.First = ts
	}
	if ts > u.Last {
		u.Last = ts
	}
}

func isApprovalBookkeeping(r Row) bool {
	return r.Executable == "zsp_approval" || r.Executable == "zsp_autoapprove"
}

// Report is the full review.
type Report struct {
	Since          string          `json:"since,omitempty"`
	Sessions       []ReviewSession `json:"sessions"`
	Totals         ReviewTotals    `json:"totals"`
	ByReason       map[string]int  `json:"refusals_by_reason"`
	ByLayer        map[string]int  `json:"events_by_reporting_layer"`
	ApprovedBy     map[string]int  `json:"allowed_by_authorisation"`
	ApprovalEvents []ApprovalEvent `json:"approval_events"`
	RuleUses       []RuleUse       `json:"rules_that_approved"`
	WentWell       []string        `json:"went_well"`
	Findings       []Finding       `json:"findings"`
	Limits         []string        `json:"limits"`

	// Broker rows only: hook records carry no approval fields, so a blank there proves nothing.
	brokerAllowed, brokerPolicy int
}

func isBlocked(d string) bool {
	switch strings.ToLower(d) {
	case "deny", "denied", "blocked", "rejected", "denied_policy", "denied_tamper":
		return true
	}
	return false
}

func isAllowed(d string) bool {
	switch strings.ToLower(d) {
	case "allow", "allowed", "allowed_executed":
		return true
	}
	return false
}

// Review builds the report from audit rows.
func Review(rows []Row, opts ReviewOptions) *Report {
	rep := &Report{ByReason: map[string]int{}, ByLayer: map[string]int{}, ApprovedBy: map[string]int{}}
	if !opts.Since.IsZero() {
		rep.Since = opts.Since.UTC().Format(time.RFC3339)
	}
	by := map[string]*ReviewSession{}
	layers := map[string]map[string]bool{}
	blockedReasons := map[string]int{}
	uses := map[string]*RuleUse{}
	for _, r := range rows {
		if !opts.Since.IsZero() && r.Time.Before(opts.Since) {
			continue
		}
		if isApprovalBookkeeping(r) {
			// Who approved and when. These are not agent actions, and a window change has no session.
			if kind := strings.Fields(r.Reason + " x")[0]; strings.HasPrefix(kind, "approval_approved") || strings.HasPrefix(kind, "approval_denied") || strings.HasPrefix(kind, "auto_approve_") {
				rep.ApprovalEvents = append(rep.ApprovalEvents, ApprovalEvent{Time: r.Time.UTC().Format(time.RFC3339), Kind: kind, Session: r.SessionID, Detail: strings.TrimSpace(strings.TrimPrefix(r.Reason, kind))})
			}
			continue
		}
		if r.SessionID == "" {
			continue
		}
		s := by[r.SessionID]
		if s == nil {
			s = &ReviewSession{ID: r.SessionID, Fixture: IsFixtureSession(r.SessionID)}
			by[r.SessionID] = s
			layers[r.SessionID] = map[string]bool{}
		}
		if s.Source == "" {
			s.Source = r.Source
		}
		ts := r.Time.UTC().Format(time.RFC3339)
		if s.First == "" || ts < s.First {
			s.First = ts
		}
		if ts > s.Last {
			s.Last = ts
		}
		if r.Executable == cmdPrompt || r.UserPrompt != "" || r.Executable == "user_prompt" {
			s.Prompts++
			continue
		}
		s.Events++
		if r.Layer != "" {
			layers[r.SessionID][r.Layer] = true
		}
		if s.Fixture {
			continue
		}
		rep.Totals.Events++
		rep.ByLayer[r.Layer]++
		switch {
		case isBlocked(r.Decision):
			s.Blocked++
			rep.Totals.Blocked++
			c := ClassifyReason(r.Reason)
			rep.ByReason[c]++
			blockedReasons[r.SessionID+"|"+c]++
		case r.Decision == "handed_off":
			rep.Totals.HandedOff++
		case isAllowed(r.Decision):
			s.Allowed++
			rep.Totals.Allowed++
			if src := ApprovalSource(r); src != "" {
				rep.ApprovedBy[src]++
				if r.Layer == "broker" {
					rep.brokerAllowed++
					if src == SourcePolicy {
						rep.brokerPolicy++
					}
				}
				if r.ApprovalDetail != "" && src != SourceHuman {
					ruleUse(uses, src, r.ApprovalDetail, ts)
				}
			}
		}
	}
	for id, s := range by {
		for l := range layers[id] {
			s.Layers = append(s.Layers, l)
		}
		sort.Strings(s.Layers)
		rep.Sessions = append(rep.Sessions, *s)
		if s.Fixture {
			rep.Totals.FixtureSessions++
		} else {
			rep.Totals.RealSessions++
		}
	}
	sort.Slice(rep.Sessions, func(i, j int) bool { return rep.Sessions[i].Last > rep.Sessions[j].Last })
	for _, u := range uses {
		rep.RuleUses = append(rep.RuleUses, *u)
	}
	sort.Slice(rep.RuleUses, func(i, j int) bool { return rep.RuleUses[i].Last > rep.RuleUses[j].Last })
	findings(rep, layers)
	wentWell(rep)
	rep.Limits = []string{
		"This review reads only what reached the audit ledger; a quiet ledger is not proof nothing happened.",
		"Absence of hook, MCP, shim or gateway evidence is a suspicion, not proof the layer is off: an unsupported client, a pending approval or a stopped integration look the same.",
		"'Allowed' means BAP let it run; it does not mean the action was safe or correct.",
	}
	return rep
}

func findings(rep *Report, layers map[string]map[string]bool) {
	if rep.Totals.FixtureSessions > 0 {
		rep.Findings = append(rep.Findings, Finding{Severity: SeverityInfo, Kind: "fixture_in_ledger",
			Detail:  fmt.Sprintf("%d test or diagnostic session(s) share the ledger with %d real session(s); they are excluded from the totals", rep.Totals.FixtureSessions, rep.Totals.RealSessions),
			Suggest: "keep test runs on their own state directory so a review of real work is not mixed with fixtures"})
	}
	if n := rep.ApprovedBy[SourceAutoApprove]; n > 0 {
		windows := 0
		for _, e := range rep.ApprovalEvents {
			if e.Kind == "auto_approve_on" {
				windows++
			}
		}
		if windows == 0 {
			rep.Findings = append(rep.Findings, Finding{Severity: SeverityWarn, Kind: "auto_approve_unrecorded",
				Detail:  fmt.Sprintf("%d action(s) were auto-approved but no auto-approve window was recorded, so nobody can be named as having opened it", n),
				Suggest: "windows opened before this version were not written to the ledger; open future windows with a current bapedge so who and when are recorded"})
		}
	}
	if n := rep.ByReason[ClassPolicyExpired]; n > 0 {
		rep.Findings = append(rep.Findings, Finding{Severity: SeverityWarn, Kind: "policy_expired",
			Detail:  fmt.Sprintf("%d refusal(s) were caused by an expired signed policy, not by a violation", n),
			Suggest: "run `bapedge login` then `bapedge sync`; do not read these as security events, and check the denial did not suggest an allowlist fix"})
	}
	for _, s := range rep.Sessions {
		if s.Fixture {
			continue
		}
		if s.Events > 0 && !hasLayer(s.Layers, "hook") && s.Source != "" {
			rep.Findings = append(rep.Findings, Finding{Severity: SeverityWarn, Kind: "hook_silent", Session: s.ID,
				Detail:  fmt.Sprintf("%s was seen by %s but no hook evidence arrived; native tool calls (edits, reads) may be unrecorded", s.Source, strings.Join(s.Layers, ", ")),
				Suggest: "check the plugin shows Verified in `bapedge status`, and that the hook was approved in the client"})
		}
		if s.Blocked >= 10 && s.Allowed == 0 {
			rep.Findings = append(rep.Findings, Finding{Severity: SeverityWarn, Kind: "refusal_loop", Session: s.ID,
				Detail:  fmt.Sprintf("%d refusals and no allowed action: the agent is stuck, or the refusal reason is mislabeled", s.Blocked),
				Suggest: "read the refusal reasons for this session with `bapedge history " + shortID(s.ID) + "`"})
		}
		if s.Events > 0 && s.Prompts == 0 {
			rep.Findings = append(rep.Findings, Finding{Severity: SeverityInfo, Kind: "no_prompts", Session: s.ID,
				Detail: fmt.Sprintf("%d action(s) recorded with no prompt: the cause of these actions cannot be reviewed", s.Events)})
		}
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool { return rep.Findings[i].Severity > rep.Findings[j].Severity })
}

// wentWell states only what the rows show; none of it says an action was safe.
func wentWell(rep *Report) {
	if rep.brokerPolicy > 0 {
		rep.WentWell = append(rep.WentWell, fmt.Sprintf("%d of %d allowed broker command(s) needed nobody: policy already allowed them", rep.brokerPolicy, rep.brokerAllowed))
	}
	complete := 0
	for _, s := range rep.Sessions {
		if !s.Fixture && s.Events > 0 && s.Prompts > 0 && hasLayer(s.Layers, "hook") {
			complete++
		}
	}
	if complete > 0 {
		rep.WentWell = append(rep.WentWell, fmt.Sprintf("%d of %d session(s) have both their prompts and hook records, so their cause can be reviewed", complete, rep.Totals.RealSessions))
	}
	opened := rep.ApprovedBy[SourceAutoApprove] > 0
	for _, e := range rep.ApprovalEvents {
		opened = opened || e.Kind == "auto_approve_on"
	}
	if rep.brokerAllowed > 0 && !opened {
		rep.WentWell = append(rep.WentWell, "no auto-approve window was opened or used")
	}
}

func hasLayer(ls []string, l string) bool {
	for _, x := range ls {
		if x == l {
			return true
		}
	}
	return false
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// RenderReview writes the report for a terminal.
func RenderReview(w io.Writer, r *Report, ledgers []string) {
	fmt.Fprintln(w, "BAP TRANSACTION REVIEW - what flowed through BAP, and what it may have missed")
	fmt.Fprintln(w, strings.Repeat("=", 78))
	fmt.Fprintf(w, "Ledgers read (%d):\n", len(ledgers))
	for _, l := range ledgers {
		fmt.Fprintf(w, "  %s\n", l)
	}
	if r.Since != "" {
		fmt.Fprintf(w, "Window: since %s\n", r.Since)
	}
	t := r.Totals
	fmt.Fprintf(w, "\nTotals (real sessions only): %d event(s), %d allowed, %d blocked, %d handed to a person; %d real and %d fixture session(s)\n",
		t.Events, t.Allowed, t.Blocked, t.HandedOff, t.RealSessions, t.FixtureSessions)
	if len(r.ByReason) > 0 {
		fmt.Fprintln(w, "\nRefusals by cause:")
		keys := make([]string, 0, len(r.ByReason))
		for k := range r.ByReason {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "  %-22s %d\n", k, r.ByReason[k])
		}
	}
	if len(r.ByLayer) > 0 {
		fmt.Fprintln(w, "\nEvents by reporting layer:")
		keys := make([]string, 0, len(r.ByLayer))
		for k := range r.ByLayer {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			name := k
			if name == "" {
				name = "(unlabeled)"
			}
			fmt.Fprintf(w, "  %-22s %d\n", name, r.ByLayer[k])
		}
	}
	if len(r.ApprovedBy) > 0 {
		fmt.Fprintln(w, "\nAllowed actions by how they were authorised:")
		for _, k := range []string{SourcePolicy, SourceHuman, SourceAutoApprove, SourceRememberedRule, SourceSession} {
			if n := r.ApprovedBy[k]; n > 0 {
				fmt.Fprintf(w, "  %-22s %d\n", k, n)
			}
		}
	}
	if len(r.RuleUses) > 0 {
		fmt.Fprintln(w, "\nRules and windows that approved actions (who made the decision they relied on):")
		for _, u := range r.RuleUses {
			fmt.Fprintf(w, "  %-20s %3d use(s)  %s\n", u.Source, u.Uses, u.Detail)
		}
	}
	if len(r.ApprovalEvents) > 0 {
		sort.Slice(r.ApprovalEvents, func(i, j int) bool { return r.ApprovalEvents[i].Time < r.ApprovalEvents[j].Time })
		fmt.Fprintln(w, "\nApproval decisions and auto-approve windows (who, when):")
		for _, e := range r.ApprovalEvents {
			fmt.Fprintf(w, "  %s  %-18s %s\n", e.Time, e.Kind, e.Detail)
		}
	}
	if len(r.WentWell) > 0 {
		fmt.Fprintln(w, "\nWhat went well:")
		for _, line := range r.WentWell {
			fmt.Fprintf(w, "  %s\n", line)
		}
	}
	fmt.Fprintf(w, "\nSuspected misses and mistakes (%d):\n", len(r.Findings))
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "  none found in this window - see the limits below")
	}
	for _, f := range r.Findings {
		sess := ""
		if f.Session != "" {
			sess = " [" + shortID(f.Session) + "]"
		}
		fmt.Fprintf(w, "  [%s] %s%s\n        %s\n", strings.ToUpper(f.Severity), f.Kind, sess, f.Detail)
		if f.Suggest != "" {
			fmt.Fprintf(w, "        -> %s\n", f.Suggest)
		}
	}
	fmt.Fprintln(w, "\nWhat this review cannot see:")
	for _, l := range r.Limits {
		fmt.Fprintf(w, "  - %s\n", l)
	}
}
