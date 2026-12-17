package history

import (
	"strings"
	"testing"
	"time"
)

func rrow(session, layer, decision, reason string, at time.Time) Row {
	return Row{EventID: session + at.String() + decision + reason, SessionID: session, Source: "claude-code", Layer: layer,
		Decision: decision, Reason: reason, Time: at, Executable: "git", FullCommand: "git status"}
}

func approvalRow(session, id, reason, approval, decision string, at time.Time) Row {
	return Row{EventID: id, SessionID: session, Source: "claude-code", Layer: "broker", Decision: decision,
		Reason: reason, Approval: approval, Time: at, Executable: "git", FullCommand: "git push"}
}

func byKind(r *Report) map[string]Finding {
	m := map[string]Finding{}
	for _, f := range r.Findings {
		m[f.Kind+"|"+f.Session] = f
	}
	return m
}

func TestClassifyReason(t *testing.T) {
	for reason, want := range map[string]string{
		"FATAL: signed policy offline budget expired; reconnect": ClassPolicyExpired,
		"ZeroStandingPrivilegeViolation: HumanApprovalRequired":  ClassNeedsApproval,
		"HashMismatchError: instruction file drifted":            ClassTamper,
		"Command executable is not in the approved whitelist":    ClassNotAllowlisted,
		"something else":                                         ClassOther,
	} {
		if got := ClassifyReason(reason); got != want {
			t.Errorf("ClassifyReason(%q)=%s want %s", reason, got, want)
		}
	}
}

func TestReviewSeparatesFixturesFromRealSessions(t *testing.T) {
	now := time.Now()
	rows := []Row{
		rrow("real-1", "broker", "allow", "", now),
		rrow("sess-cchook-webfetch", "hook", "deny", "x", now),
		rrow("diagnostic-1", "broker", "allow", "", now),
	}
	r := Review(rows, ReviewOptions{})
	if r.Totals.RealSessions != 1 || r.Totals.FixtureSessions != 2 {
		t.Fatalf("fixtures must not be counted as real: %+v", r.Totals)
	}
	if _, ok := byKind(r)["fixture_in_ledger|"]; !ok {
		t.Fatalf("mixed fixtures must be flagged: %+v", r.Findings)
	}
}

func TestReviewFlagsSilentHookLayer(t *testing.T) {
	now := time.Now()
	r := Review([]Row{rrow("s1", "broker", "allow", "", now), rrow("s1", "broker", "allow", "", now.Add(time.Second))}, ReviewOptions{})
	f, ok := byKind(r)["hook_silent|s1"]
	if !ok || f.Severity != SeverityWarn || !strings.Contains(f.Detail, "hook") {
		t.Fatalf("an agent seen only by the broker is a suspected miss: %+v", r.Findings)
	}
	r2 := Review([]Row{rrow("s2", "broker", "allow", "", now), rrow("s2", "hook", "observed", "", now)}, ReviewOptions{})
	if _, ok := byKind(r2)["hook_silent|s2"]; ok {
		t.Fatalf("a session with hook evidence must not be flagged: %+v", r2.Findings)
	}
}

func TestReviewFlagsRefusalLoopAndExpiryAsOperational(t *testing.T) {
	now := time.Now()
	var rows []Row
	for i := 0; i < 12; i++ {
		rows = append(rows, rrow("loop", "broker", "deny", "FATAL: signed policy offline budget expired", now.Add(time.Duration(i)*time.Second)))
	}
	r := Review(rows, ReviewOptions{})
	k := byKind(r)
	if _, ok := k["refusal_loop|loop"]; !ok {
		t.Fatalf("12 refusals and no success is a loop: %+v", r.Findings)
	}
	f, ok := k["policy_expired|"]
	if !ok || !strings.Contains(f.Suggest, "bapedge login") {
		t.Fatalf("expiry denials are an operational fault with a remedy, not a violation: %+v", r.Findings)
	}
	if r.ByReason[ClassPolicyExpired] != 12 {
		t.Fatalf("reason classes not counted: %+v", r.ByReason)
	}
}

func TestReviewWindowDropsOldRows(t *testing.T) {
	now := time.Now()
	rows := []Row{rrow("old", "broker", "allow", "", now.Add(-72*time.Hour)), rrow("new", "broker", "allow", "", now)}
	r := Review(rows, ReviewOptions{Since: now.Add(-24 * time.Hour)})
	if r.Totals.RealSessions != 1 || r.Sessions[0].ID != "new" {
		t.Fatalf("window not applied: %+v", r.Sessions)
	}
}

func TestReviewNeverReportsSafetyFromSilence(t *testing.T) {
	r := Review(nil, ReviewOptions{})
	if len(r.Limits) == 0 || !strings.Contains(strings.Join(r.Limits, " "), "not proof") {
		t.Fatalf("a review must state what it cannot see: %+v", r.Limits)
	}
}

func TestApprovalSourceNamesHowEachActionWasAuthorised(t *testing.T) {
	cases := []struct {
		name string
		row  Row
		want string
	}{
		{"manual human", Row{Decision: "allow", Approval: "human"}, SourceHuman},
		{"auto-approve window", Row{Decision: "allow", Approval: "auto_approve"}, SourceAutoApprove},
		{"remembered rule", Row{Decision: "allow", Approval: "remembered_rule"}, SourceRememberedRule},
		{"session trust", Row{Decision: "allow", Approval: "session"}, SourceSession},
		{"policy allowed, no approval needed", Row{Decision: "allow"}, SourcePolicy},
		{"blocked", Row{Decision: "deny"}, ""},
	}
	for _, c := range cases {
		if got := ApprovalSource(c.row); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestReviewTablesApprovalProvenance(t *testing.T) {
	now := time.Now()
	rows := []Row{
		approvalRow("s1", "e1", "", "human", "allow", now),
		approvalRow("s1", "e2", "", "auto_approve", "allow", now.Add(time.Second)),
		approvalRow("s1", "e3", "", "auto_approve", "allow", now.Add(2*time.Second)),
		approvalRow("s1", "e4", "", "", "allow", now.Add(3*time.Second)),
		{EventID: "w1", SessionID: "s1", Source: "zsp-autoapprove", Executable: "zsp_autoapprove", Decision: "observed",
			Reason: "auto_approve_on by=anand until=2026-12-17T19:00:00Z", Time: now},
		{EventID: "a1", SessionID: "s1", Source: "zsp-approval", Executable: "zsp_approval", Decision: "observed",
			Reason: "approval_approved by=anand method=human_interactive_oob req=req-1", Approval: "human", Time: now},
	}
	r := Review(rows, ReviewOptions{})
	if r.ApprovedBy[SourceHuman] != 1 || r.ApprovedBy[SourceAutoApprove] != 2 || r.ApprovedBy[SourcePolicy] != 1 {
		t.Fatalf("approval sources miscounted: %+v", r.ApprovedBy)
	}
	if len(r.ApprovalEvents) != 2 {
		t.Fatalf("manual approvals and auto-approve windows must be listed with actor and time: %+v", r.ApprovalEvents)
	}
	if r.Totals.Events != 4 {
		t.Fatalf("approval bookkeeping rows must not count as agent actions: %+v", r.Totals)
	}
	if _, ok := byKind(r)["auto_approve_unrecorded|"]; ok {
		t.Fatalf("a recorded window attributes the auto-approvals; no finding expected: %+v", r.Findings)
	}
}

func TestAutoApproveWithoutRecordedWindowIsFlagged(t *testing.T) {
	now := time.Now()
	r := Review([]Row{approvalRow("s1", "e1", "", "auto_approve", "allow", now)}, ReviewOptions{})
	f, ok := byKind(r)["auto_approve_unrecorded|"]
	if !ok || f.Severity != SeverityWarn {
		t.Fatalf("auto-approved actions with no window event cannot be attributed to anyone: %+v", r.Findings)
	}
}
