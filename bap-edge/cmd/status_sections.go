package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
	"bap-edge/internal/policystore"
)

// Status sections added so `bapedge status` reports what is evidenced, not what is configured.
//
// Vocabulary (see docs/DEFENSE_IN_DEPTH_AND_POLICY_PROTECTION.md):
//   - Layers L1-L5 say where an action can be intercepted: hooks, MCP, shims, broker, gateway.
//   - Controls C1-C5 say which check ran. They are the wire `defense_observations[].layer` values:
//     C1 hook block, C2 broker policy, C3 content pinning, C4 anomaly risk, C5 control-plane attestation.

// controlNames names the wire layer values 1..5 as protection controls.
var controlNames = map[int]string{
	1: "C1 Hook block",
	2: "C2 Broker policy",
	3: "C3 Content pinning",
	4: "C4 Anomaly risk",
	5: "C5 Control-plane attestation",
}

// dashboardURL returns the dashboard address without any credential. The administrator token must
// never be printed: terminal scrollback and transcripts keep it.
func dashboardURL(serverURL string) string {
	return strings.TrimRight(serverURL, "/") + "/dashboard/v3/"
}

// displayVersion renders a version with exactly one leading "v".
func displayVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	return "v" + strings.TrimLeft(v, "vV")
}

// policyFreshness says what the broker will do with the cached signed policy.
type policyFreshness struct {
	Version    uint64 `json:"version"`
	LastSync   string `json:"last_sync,omitempty"`
	ValidUntil string `json:"valid_until,omitempty"`
	Usable     bool   `json:"usable"`
	State      string `json:"state"` // usable | expired | missing | tampered | kill_switch
	Detail     string `json:"detail"`
	Remaining  string `json:"remaining,omitempty"`
}

// classifyPolicy turns the result of Store.Current() into a user-facing state. It reports exactly the
// error the broker would hit rather than re-deriving expiry.
func classifyPolicy(st policystore.PolicyState, loadErr, currentErr error, now time.Time) policyFreshness {
	f := policyFreshness{Version: st.Version, ValidUntil: st.ValidUntil}
	if !st.LastSync.IsZero() {
		f.LastSync = st.LastSync.UTC().Format(time.RFC3339)
	}
	if loadErr != nil {
		f.State, f.Detail = "missing", "no signed policy cached on this machine; run `bapedge sync` after `bapedge login`"
		return f
	}
	switch {
	case currentErr == nil:
		f.Usable, f.State, f.Detail = true, "usable", "signed policy is within its offline budget"
		if exp, err := time.Parse(time.RFC3339, st.ValidUntil); err == nil {
			if left := exp.Sub(now); left > 0 {
				f.Remaining = left.Round(time.Minute).String()
			}
		}
	case isErr(currentErr, policystore.ErrPolicyExpired):
		f.State, f.Detail = "expired", "signed policy offline budget expired: commands are refused; reconnect and bapedge renews on the next command, or run `bapedge login` if your sign-in has expired"
	case isErr(currentErr, policystore.ErrKillSwitchActive):
		f.State, f.Detail = "kill_switch", "kill switch is active: all execution is refused"
	case isErr(currentErr, policystore.ErrPolicyTampered):
		f.State, f.Detail = "tampered", "cached policy failed verification: "+currentErr.Error()
	default:
		f.State, f.Detail = "unusable", currentErr.Error()
	}
	return f
}

func isErr(err, target error) bool {
	for err != nil {
		if err == target {
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func currentPolicyFreshness() policyFreshness {
	store := policystore.New(policystore.DefaultPolicyDir())
	st, loadErr := store.LoadState()
	_, _, _, curErr := store.Current()
	return classifyPolicy(st, loadErr, curErr, time.Now())
}

// authoritySummary counts grants and approvals so a reader sees what authority exists right now.
type authoritySummary struct {
	ActiveGrants     int      `json:"active_grants"`
	ExhaustedOrOld   int      `json:"spent_or_expired_grants"`
	PendingApprovals []string `json:"pending_approval_ids,omitempty"`
}

func currentAuthority(now time.Time) authoritySummary {
	var s authoritySummary
	dir := authz.ResolveZSPDir()
	if grants, err := authz.CollectAllWorkstationGrants(dir); err == nil {
		for _, g := range grants {
			if g == nil {
				continue
			}
			if g.IsBurned || g.RemainingUses <= 0 || !g.ExpiresAt.After(now) {
				s.ExhaustedOrOld++
			} else {
				s.ActiveGrants++
			}
		}
	}
	if pend, err := authz.ListPendingApprovals(dir); err == nil {
		for _, p := range pend {
			if p.Status == "pending" && p.ExpiresAt.After(now) {
				s.PendingApprovals = append(s.PendingApprovals, p.ID)
			}
		}
		sort.Strings(s.PendingApprovals)
	}
	return s
}

// identityServiceState reports whether the on-host identity service can be reached.
type identityServiceState struct {
	State string `json:"state"` // running | stale_address | not_started
	Addr  string `json:"addr,omitempty"`
	Hint  string `json:"hint,omitempty"`
}

func probeIdentityService(addr string, dial func(string) error) identityServiceState {
	if strings.TrimSpace(addr) == "" {
		return identityServiceState{State: "not_started", Hint: "start it with `bapedge identity serve` (leave it running)"}
	}
	if err := dial(addr); err != nil {
		return identityServiceState{State: "stale_address", Addr: addr, Hint: "the recorded service is gone; start it with `bapedge identity serve`"}
	}
	return identityServiceState{State: "running", Addr: addr}
}

func currentIdentityService() identityServiceState {
	return probeIdentityService(identityAddr(""), func(a string) error {
		c, err := net.DialTimeout("tcp", a, 400*time.Millisecond)
		if err != nil {
			return err
		}
		return c.Close()
	})
}

// evidence is what the local audit tail shows each interception layer and control actually did.
type evidenceSeen struct {
	Count int    `json:"count"`
	Last  string `json:"last,omitempty"`
	Block int    `json:"blocked,omitempty"`
}

type evidenceReport struct {
	Layers   map[string]evidenceSeen `json:"layers"`   // keyed by reporting_layer: hook, mcp, shim, broker, gateway
	Controls map[int]evidenceSeen    `json:"controls"` // keyed by defense_observations layer 1..5
}

func isBlockDecision(d string) bool {
	switch strings.ToLower(d) {
	case "deny", "denied", "blocked", "rejected", "mismatch", "denied_policy", "denied_tamper", "critical":
		return true
	}
	return false
}

// evidenceRecord is the part of an audit entry the evidence report reads.
type evidenceRecord struct {
	EventID        string `json:"event_id"`
	ReportingLayer string `json:"reporting_layer"`
	Timestamp      string `json:"timestamp"`
	SessionID      string `json:"session_id"`
	Decision       string `json:"decision"`
	Defense        []struct {
		Layer      int    `json:"layer"`
		Decision   string `json:"decision"`
		Timestamp  string `json:"timestamp"`
		Diagnostic bool   `json:"diagnostic"`
	} `json:"defense_observations"`
}

// collectEvidence reads the pending ledger AND the recovery archive. The daemon uploads events within
// seconds and moves each acknowledged one into `<log>.recovery-<server>.jsonl` (wrapped as
// {"epoch","entry"}), so the pending ledger alone is nearly always empty and says nothing about what ran.
func collectEvidence(auditLogPath string, now time.Time) evidenceReport {
	rep := evidenceReport{Layers: map[string]evidenceSeen{}, Controls: map[int]evidenceSeen{}}
	files := []string{auditLogPath}
	if archives, err := filepath.Glob(auditLogPath + ".recovery-*.jsonl"); err == nil {
		files = append(files, archives...)
	}
	// One archive exists per control-plane address the machine has talked to, and each keeps its own
	// copy of an event, so the same event can appear in several files. Count it once.
	seen := map[string]bool{}
	for _, p := range files {
		collectEvidenceFile(p, now, &rep, seen)
	}
	return rep
}

func collectEvidenceFile(path string, now time.Time, rep *evidenceReport, seen map[string]bool) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	size, _ := f.Seek(0, 2)
	start := int64(0)
	if size > auditTailBytes {
		start = size - auditTailBytes
	}
	if _, err := f.Seek(start, 0); err != nil {
		return
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	first := true
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if first && start > 0 {
			first = false
			continue
		}
		first = false
		if len(line) == 0 {
			continue
		}
		var wrapped struct {
			evidenceRecord
			Entry *evidenceRecord `json:"entry"` // set on recovery-archive lines
		}
		if json.Unmarshal(line, &wrapped) != nil {
			continue
		}
		rec := wrapped.evidenceRecord
		if wrapped.Entry != nil {
			rec = *wrapped.Entry
		}
		if rec.EventID != "" {
			if seen[rec.EventID] {
				continue
			}
			seen[rec.EventID] = true
		}
		ts, err := time.Parse(time.RFC3339Nano, rec.Timestamp)
		if err != nil || now.Sub(ts) > layerEvidenceWindow || strings.HasPrefix(rec.SessionID, "diagnostic-") {
			continue
		}
		if rec.ReportingLayer != "" {
			s := rep.Layers[rec.ReportingLayer]
			s.Count++
			if rec.Timestamp > s.Last {
				s.Last = rec.Timestamp
			}
			if isBlockDecision(rec.Decision) {
				s.Block++
			}
			rep.Layers[rec.ReportingLayer] = s
		}
		for _, o := range rec.Defense {
			if o.Diagnostic || o.Layer < 1 || o.Layer > 5 {
				continue
			}
			s := rep.Controls[o.Layer]
			s.Count++
			if o.Timestamp > s.Last {
				s.Last = o.Timestamp
			}
			if isBlockDecision(o.Decision) {
				s.Block++
			}
			rep.Controls[o.Layer] = s
		}
	}
}

func evidenceSuffix(s evidenceSeen) string {
	out := fmt.Sprintf("%d event(s)", s.Count)
	if s.Block > 0 {
		out += fmt.Sprintf(", %d blocked", s.Block)
	}
	if s.Last != "" {
		if t, err := time.Parse(time.RFC3339Nano, s.Last); err == nil {
			out += ", last " + t.UTC().Format("15:04:05Z")
		}
	}
	return out
}

// controlLines renders the C1-C5 table. A control with no evidence says so; it is never assumed.
func controlLines(rep evidenceReport) []string { return controlLinesWith(rep, nil, time.Now()) }

// attestationLine says what the control plane last told this workstation about its binary (C5). The
// verdict is the control plane's, received at a check-in; nothing here is produced locally.
func attestationLine(a audit.Attestation, now time.Time) string {
	age := ""
	if d := a.Age(now); d > 0 {
		age = ", " + d.Round(time.Second).String() + " ago"
	}
	switch a.Decision {
	case "passed":
		return fmt.Sprintf("    %-30s OBSERVED     - control plane verified this binary (received at check-in%s)", controlNames[5], age)
	case "rejected":
		return fmt.Sprintf("    %-30s REJECTED     - control plane does not accept this binary%s: %s", controlNames[5], age, a.Reason)
	default:
		return fmt.Sprintf("    %-30s UNKNOWN      - control plane could not judge this binary%s: %s", controlNames[5], age, a.Reason)
	}
}

// checkInNote explains a missing C5 verdict from what the daemon last tried. No file at all means the
// running daemon has never attempted a check-in: it is an older build, or it is not running.
func checkInNote(r audit.CheckInResult, attempted bool) string {
	if !attempted {
		return "      (no check-in has been attempted: the running daemon is an older build, or no daemon is running)"
	}
	when := r.At
	if t, err := time.Parse(time.RFC3339, r.At); err == nil {
		when = t.UTC().Format("15:04:05Z")
	}
	return fmt.Sprintf("      (last check-in %s: %s - %s)", when, r.Outcome, r.Detail)
}

// controlLinesWith is controlLines plus the control plane's last verdict on this binary, which fills C5
// when the local ledger has no layer-5 evidence (the ledger never holds it: workstations cannot upload it).
func controlLinesWith(rep evidenceReport, att *audit.Attestation, now time.Time) []string {
	lines := make([]string, 0, 5)
	for i := 1; i <= 5; i++ {
		s, ok := rep.Controls[i]
		if !ok && i == 5 && att != nil {
			lines = append(lines, attestationLine(*att, now))
			continue
		}
		if !ok && i == 5 {
			lines = append(lines, fmt.Sprintf("    %-30s NOT_OBSERVED - the control plane has not judged this binary yet (needs this daemon build and a control plane that supports check-in attestation)", controlNames[i]))
			continue
		}
		if !ok {
			lines = append(lines, fmt.Sprintf("    %-30s NOT_OBSERVED - no check of this kind reported in the last 24h", controlNames[i]))
			continue
		}
		lines = append(lines, fmt.Sprintf("    %-30s OBSERVED     - %s", controlNames[i], evidenceSuffix(s)))
	}
	return lines
}

// layerEvidenceLines appends counts to the existing layer lines.
func layerEvidenceLines(base []string, rep evidenceReport) []string {
	keys := []string{"hook", "mcp", "shim", "broker", "gateway"}
	out := make([]string, len(base))
	for i, l := range base {
		out[i] = l
		if i < len(keys) {
			if s, ok := rep.Layers[keys[i]]; ok {
				out[i] += " (" + evidenceSuffix(s) + ")"
			}
		}
	}
	return out
}
