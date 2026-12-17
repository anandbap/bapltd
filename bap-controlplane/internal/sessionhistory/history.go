// NOTE: this is a copy of bap-edge/internal/history/history.go (separate Go modules). Keep the two in step.

// Package history assembles a replayable per-session timeline from what BAP already records:
// broker and hook audit rows, raised approval requests, and (on the control plane) the grant ledger.
//
// The JSON shape of Timeline is shared with the control plane's /api/v1/sessions/history response,
// so `bapedge history` renders and analyses a local session and a remote one the same way. The
// control plane keeps a small mirror of the classification in bap-controlplane/internal/api/
// session_history.go; keep the two in step (their tests pin the same outcomes).
//
// Nothing here changes policy. It only reads.
package sessionhistory

import (
	"sort"
	"strings"
	"time"
)

// Outcome says what happened to an attempt.
const (
	OutcomeAllowed   = "allowed"    // it ran
	OutcomePrevented = "prevented"  // BAP refused it
	OutcomePending   = "pending"    // held for a human; had not run when recorded
	OutcomeAuditOnly = "audit_only" // audit mode: policy would have refused it, it ran anyway
	OutcomeObserved  = "observed"   // recorded, nothing to decide
)

// BAP says how BAP stepped in, "" when it did not.
const (
	BAPBlocked  = "blocked"
	BAPHeld     = "held_for_approval"
	BAPApproved = "approved" // an approval was required and was met
	BAPFlagged  = "flagged"  // audit mode: would have been blocked
	BAPLimited  = "limited"  // allowed with a narrower scope than asked
)

// Entry is one thing that happened in a session.
type Entry struct {
	Seq       int    `json:"seq"`
	Time      string `json:"time"`
	Kind      string `json:"kind"` // prompt | response | action | approval | danger | internal
	Layer     string `json:"layer,omitempty"`
	Tool      string `json:"tool,omitempty"`
	Attempted string `json:"attempted"`
	// PolicyDecision is what policy wanted: allow | approval_required | deny. PolicyDerived marks a
	// value worked out from an older record that did not carry it.
	PolicyDecision string `json:"policy_decision,omitempty"`
	PolicyDerived  bool   `json:"policy_derived,omitempty"`
	Decision       string `json:"decision,omitempty"` // what the recorder wrote
	Outcome        string `json:"outcome"`
	BAP            string `json:"bap,omitempty"`
	// Approval is who or what met a required approval: human | session | remembered_rule | auto_approve.
	Approval string `json:"approval,omitempty"`
	// ApprovalDetail is which rule or window did it and who made that decision, when a rule did.
	ApprovalDetail string `json:"approval_detail,omitempty"`
	GrantID        string `json:"grant_id,omitempty"`
	// Workstation evidence (self-reported): which program ran the action, its hash, the process chain
	// and any error text. Evidence, not proof.
	CallerBinary string   `json:"caller_binary,omitempty"`
	CallerHash   string   `json:"caller_hash,omitempty"`
	ProcessTree  []string `json:"process_tree,omitempty"`
	Error        string   `json:"error,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Danger   bool   `json:"danger,omitempty"`
	Failed   bool   `json:"failed,omitempty"`
	ExitCode int    `json:"exit_code,omitempty"`
	EventID  string `json:"event_id,omitempty"`
	// Text is a prompt or reply, present only when it was captured and the reader may see it.
	Text     string `json:"text,omitempty"`
	Captured bool   `json:"captured,omitempty"`
	Command  string `json:"-"` // full command, for analysis only
}

// Summary counts a timeline.
type Summary struct {
	Entries          int            `json:"entries"`
	Actions          int            `json:"actions"`
	Allowed          int            `json:"allowed"`
	Prevented        int            `json:"prevented"`
	Held             int            `json:"held"`
	AuditOnly        int            `json:"audit_only"`
	Approved         int            `json:"approved"`
	ApprovedByHuman  int            `json:"approved_by_human"`
	ApprovedBySess   int            `json:"approved_by_session"`
	ApprovedByRule   int            `json:"approved_by_remembered_rule"`
	ApprovedByAuto   int            `json:"approved_by_auto"`
	Failed           int            `json:"failed"`
	DangerZone       int            `json:"danger_zone"`
	Prompts          int            `json:"prompts"`
	Responses        int            `json:"responses"`
	PolicyAllow      int            `json:"policy_allow"`
	PolicyApproval   int            `json:"policy_approval_required"`
	PolicyDeny       int            `json:"policy_deny"`
	ByLayer          map[string]int `json:"by_layer,omitempty"`
	SteppedInCount   int            `json:"bap_stepped_in"`
	PolicyDerivedCnt int            `json:"policy_derived,omitempty"`
}

// Timeline is the whole record of one session.
type Timeline struct {
	SessionID string   `json:"session_id"`
	Source    string   `json:"source,omitempty"` // the agent, e.g. claude-code
	User      string   `json:"user,omitempty"`
	Status    string   `json:"status,omitempty"`
	Started   string   `json:"started,omitempty"`
	Ended     string   `json:"ended,omitempty"`
	Origin    string   `json:"origin,omitempty"` // local | control-plane
	Layers    []string `json:"reporting_layers,omitempty"`
	// PromptCapture is "captured", "not_captured" or "withheld" (the reader may not see prompt text).
	PromptCapture string  `json:"prompt_capture,omitempty"`
	Entries       []Entry `json:"entries"`
	Summary       Summary `json:"summary"`
	// Gaps lists what this timeline cannot say, so a reader does not mistake silence for safety.
	Gaps []string `json:"gaps,omitempty"`
}

// Row is the neutral form of one audit record, so the same assembly serves the local log and the
// control plane's store.
type Row struct {
	EventID, SessionID, Source, Layer, Executable, FullCommand, Decision, PolicyDecision string
	Approval, GrantID, Reason, Concept, Action, Resource, UserPrompt, AgentResponse    string
	PromptHash, UserEmail                                                              string
	// ApprovalDetail names the rule or window behind a rule-based approval and who made it.
	ApprovalDetail string
	// Workstation evidence, passed through to the entry.
	CallerBinary, CallerHash, ErrorMessage string
	ProcessTree                            []string
	PromptCaptured                                                                    bool
	Time                                                                               time.Time
	ExitCode                                                                           int
	Narrowed                                                                           bool
}

const (
	cmdPrompt   = "USER_PROMPT_SUBMITTED"
	cmdResponse = "AGENT_RESPONSE"
)

// Options controls what a reader may see.
type Options struct {
	// ShowText lets prompt and reply text through. It is only meaningful for rows that carry text,
	// which they do only when prompt capture was on.
	ShowText bool
	Origin   string
}

// IsDanger reports whether a record is a danger-zone event.
func IsDanger(reason, concept, command string) bool {
	r := strings.ToLower(reason + " " + command)
	return strings.Contains(r, "danger zone") || strings.Contains(r, "danger-zone") || strings.HasPrefix(concept, "DANGER")
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}

// Classify turns one row into an entry.
func Classify(r Row, opts Options) Entry {
	e := Entry{
		Time: r.Time.UTC().Format(time.RFC3339Nano), Layer: r.Layer, Tool: r.Executable,
		Decision: r.Decision, Approval: r.Approval, ApprovalDetail: clip(r.ApprovalDetail, 400), GrantID: r.GrantID, Reason: clip(r.Reason, 300),
		EventID: r.EventID, ExitCode: r.ExitCode, Command: r.FullCommand,
		CallerBinary: r.CallerBinary, CallerHash: r.CallerHash, ProcessTree: r.ProcessTree, Error: clip(r.ErrorMessage, 300),
	}
	if e.Layer == "" {
		e.Layer = "broker"
	}
	switch r.FullCommand {
	case cmdPrompt:
		e.Kind, e.Attempted, e.Outcome = "prompt", "user prompt", OutcomeObserved
		e.Captured = r.PromptCaptured || r.UserPrompt != ""
		if opts.ShowText && r.UserPrompt != "" {
			e.Text = r.UserPrompt
		}
		return e
	case cmdResponse:
		e.Kind, e.Attempted, e.Outcome = "response", "agent reply", OutcomeObserved
		e.Captured = r.AgentResponse != ""
		if opts.ShowText && r.AgentResponse != "" {
			e.Text = r.AgentResponse
		}
		return e
	}
	e.Kind = "action"
	e.Attempted = clip(r.FullCommand, 240)
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.FullCommand)), "bapedge session-telemetry") {
		e.Kind = "internal"
	}
	if IsDanger(r.Reason, r.Concept, r.FullCommand) {
		e.Danger = true
		e.Kind = "danger"
	}

	dec := strings.ToLower(strings.TrimSpace(r.Decision))
	switch dec {
	case "deny", "denied", "block", "blocked":
		e.Outcome, e.BAP = OutcomePrevented, BAPBlocked
	case "pending_approval", "pending":
		e.Outcome, e.BAP = OutcomePending, BAPHeld
	case "shadow_deny":
		e.Outcome, e.BAP = OutcomeAuditOnly, BAPFlagged
	case "observed":
		e.Outcome = OutcomeObserved
	default: // allow, approve, ""
		e.Outcome = OutcomeAllowed
	}
	if r.Narrowed || strings.Contains(dec, "limit") {
		if e.Outcome == OutcomeAllowed {
			e.BAP = BAPLimited
		}
	}

	e.PolicyDecision = strings.ToLower(strings.TrimSpace(r.PolicyDecision))
	if e.PolicyDecision == "" && e.Outcome != OutcomeObserved {
		e.PolicyDerived = true
		switch e.Outcome {
		case OutcomePrevented, OutcomeAuditOnly:
			e.PolicyDecision = "deny"
		case OutcomePending:
			e.PolicyDecision = "approval_required"
		default:
			e.PolicyDecision = "allow"
			if r.Approval != "" {
				e.PolicyDecision = "approval_required"
			}
		}
	}
	if e.Outcome == OutcomeAllowed && (e.PolicyDecision == "approval_required" || r.Approval != "") {
		e.BAP = BAPApproved
	}
	if e.Outcome == OutcomeAllowed && r.ExitCode != 0 {
		e.Failed = true
	}
	return e
}

// Build assembles a timeline from rows and extra entries (approval requests, session facts).
func Build(sessionID string, rows []Row, extra []Entry, opts Options) *Timeline {
	t := &Timeline{SessionID: sessionID, Origin: opts.Origin, Entries: []Entry{}}
	seen := map[string]bool{}
	layers := map[string]bool{}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Time.Before(rows[j].Time) })
	for _, r := range rows {
		if r.EventID != "" {
			if seen[r.EventID] {
				continue
			}
			seen[r.EventID] = true
		}
		if t.Source == "" {
			t.Source = r.Source
		}
		if t.User == "" {
			t.User = r.UserEmail
		}
		e := Classify(r, opts)
		layers[e.Layer] = true
		t.Entries = append(t.Entries, e)
	}
	t.Entries = append(t.Entries, extra...)
	sort.SliceStable(t.Entries, func(i, j int) bool { return t.Entries[i].Time < t.Entries[j].Time })
	for i := range t.Entries {
		t.Entries[i].Seq = i + 1
	}
	for l := range layers {
		t.Layers = append(t.Layers, l)
	}
	sort.Strings(t.Layers)
	if n := len(t.Entries); n > 0 {
		t.Started, t.Ended = t.Entries[0].Time, t.Entries[n-1].Time
	}
	t.Summarize()
	t.PromptCapture = promptCapture(t, opts)
	t.Gaps = t.findGaps()
	return t
}

func promptCapture(t *Timeline, opts Options) string {
	captured := false
	for _, e := range t.Entries {
		if e.Kind == "prompt" && e.Captured {
			captured = true
		}
	}
	switch {
	case t.Summary.Prompts == 0:
		return ""
	case !captured:
		return "not_captured"
	case !opts.ShowText:
		return "withheld"
	}
	return "captured"
}

// Summarize recomputes the counts.
func (t *Timeline) Summarize() {
	s := Summary{ByLayer: map[string]int{}, Entries: len(t.Entries)}
	for _, e := range t.Entries {
		switch e.Kind {
		case "prompt":
			s.Prompts++
			continue
		case "response":
			s.Responses++
			continue
		case "internal", "approval", "session", "grant":
			continue // context, not an attempt
		}
		s.Actions++
		s.ByLayer[e.Layer]++
		switch e.Outcome {
		case OutcomeAllowed:
			s.Allowed++
		case OutcomePrevented:
			s.Prevented++
		case OutcomePending:
			s.Held++
		case OutcomeAuditOnly:
			s.AuditOnly++
		}
		if e.Failed {
			s.Failed++
		}
		if e.Danger {
			s.DangerZone++
		}
		if e.BAP != "" {
			s.SteppedInCount++
		}
		switch e.PolicyDecision {
		case "allow":
			s.PolicyAllow++
		case "approval_required":
			s.PolicyApproval++
		case "deny":
			s.PolicyDeny++
		}
		if e.PolicyDerived {
			s.PolicyDerivedCnt++
		}
		if e.BAP == BAPApproved {
			s.Approved++
			switch e.Approval {
			case "human":
				s.ApprovedByHuman++
			case "session":
				s.ApprovedBySess++
			case "remembered_rule":
				s.ApprovedByRule++
			case "auto_approve":
				s.ApprovedByAuto++
			}
		}
	}
	t.Summary = s
}

func (t *Timeline) findGaps() []string {
	var gaps []string
	if len(t.Entries) == 0 {
		return []string{"no records exist for this session id"}
	}
	hasLayer := map[string]bool{}
	for _, l := range t.Layers {
		hasLayer[l] = true
	}
	if t.Summary.PolicyDerivedCnt > 0 {
		gaps = append(gaps, "some records predate policy_decision; what policy wanted is inferred from what happened")
	}
	if hasLayer["hook"] && !hasLayer["broker"] {
		gaps = append(gaps, "only the hook layer reported; commands that ran and were allowed are not recorded by the hook, so allowed shell commands may be missing")
	}
	if t.Summary.Prompts == 0 {
		gaps = append(gaps, "no prompts were recorded for this session")
	}
	if t.PromptCapture == "not_captured" {
		gaps = append(gaps, "prompt capture was off: prompts are counted but their text was never recorded")
	}
	return gaps
}
