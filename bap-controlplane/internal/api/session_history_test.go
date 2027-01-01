package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/session"
	"bap-controlplane/internal/sessionhistory"
)

func historyEvents(sessionID string, base time.Time) []audit.Event {
	at := func(s int) string { return base.Add(time.Duration(s) * time.Second).Format(time.RFC3339Nano) }
	return []audit.Event{
		{EventID: sessionID + "-1", SessionID: sessionID, Source: "claude-code", ReportingLayer: "hook", Executable: "user_prompt",
			FullCommand: "USER_PROMPT_SUBMITTED", UserPrompt: "please read the secret roadmap", PromptCaptured: true, Decision: "observed", Timestamp: at(0)},
		{EventID: sessionID + "-2", SessionID: sessionID, Source: "claude-code", ReportingLayer: "broker", Executable: "git", FullCommand: "git status",
			Decision: "allow", PolicyDecision: "allow", Timestamp: at(1)},
		{EventID: sessionID + "-3", SessionID: sessionID, Source: "claude-code", ReportingLayer: "broker", Executable: "go", FullCommand: "go -C bap-edge test ./...",
			Decision: "allow", PolicyDecision: "approval_required", Approval: "session", GrantID: "grant-1", Timestamp: at(2)},
		{EventID: sessionID + "-4", SessionID: sessionID, Source: "claude-code", ReportingLayer: "hook", Executable: "Read", FullCommand: "Read .env",
			Decision: "deny", PolicyDecision: "deny", Reason: "credential access is permanently denied", Timestamp: at(3)},
		{EventID: sessionID + "-5", SessionID: sessionID, Source: "claude-code", ReportingLayer: "hook", Executable: "danger-zone",
			FullCommand: "danger-zone: the developer override", Decision: "deny", PolicyDecision: "deny", Reason: "DANGER ZONE: the developer override was refused", Timestamp: at(4)},
		{EventID: sessionID + "-6", SessionID: sessionID, Source: "claude-code", ReportingLayer: "broker", Executable: "rm", FullCommand: "rm -rf build",
			Decision: "shadow_deny", PolicyDecision: "approval_required", Timestamp: at(5)},
	}
}

func TestBuildSessionHistoryClassifiesEveryOutcome(t *testing.T) {
	tl := buildSessionHistory("s1", historyEvents("s1", time.Now().UTC()), nil, nil, true)
	sum := tl.Summary
	if sum.Allowed != 2 || sum.Prevented != 2 || sum.AuditOnly != 1 || sum.Approved != 1 || sum.ApprovedBySess != 1 || sum.DangerZone != 1 || sum.Prompts != 1 {
		t.Fatalf("summary: %+v", sum)
	}
	byCmd := map[string]sessionhistory.Entry{}
	for _, e := range tl.Entries {
		byCmd[e.Attempted] = e
	}
	if e := byCmd["go -C bap-edge test ./..."]; e.PolicyDecision != "approval_required" || e.Approval != "session" || e.BAP != sessionhistory.BAPApproved || e.PolicyDerived {
		t.Errorf("session-approved command: %+v", e)
	}
	if e := byCmd["Read .env"]; e.Outcome != sessionhistory.OutcomePrevented || e.Layer != "hook" {
		t.Errorf("refused read: %+v", e)
	}
	if e := byCmd["danger-zone: the developer override"]; !e.Danger || e.Kind != "danger" {
		t.Errorf("danger-zone refusal must be flagged: %+v", e)
	}
	if e := byCmd["rm -rf build"]; e.Outcome != sessionhistory.OutcomeAuditOnly || e.BAP != sessionhistory.BAPFlagged {
		t.Errorf("shadow deny: %+v", e)
	}
}

func TestSessionHistoryAccessRules(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	mine := map[string]string{"Authorization": "Bearer " + token}
	startSessions(t, s, map[string]string{"sess-mine": "workstation-a", "sess-theirs": "workstation-b"})
	for _, id := range []string{"sess-mine", "sess-theirs"} {
		if _, err := s.auditStore.Ingest(historyEvents(id, time.Now().UTC().Add(-time.Minute))); err != nil {
			t.Fatal(err)
		}
	}
	const path = "/api/v1/sessions/history?session_id="

	if w := call(s, http.MethodGet, path+"sess-mine", nil, nil); w.Code != 401 {
		t.Errorf("no credential: %d", w.Code)
	}
	if w := call(s, http.MethodGet, path, nil, mine); w.Code != 400 {
		t.Errorf("no session id must not become a listing: %d %s", w.Code, w.Body.String())
	}
	// Someone else's session answers exactly as a session that does not exist.
	theirs := call(s, http.MethodGet, path+"sess-theirs", nil, mine)
	missing := call(s, http.MethodGet, path+"sess-nobody", nil, mine)
	if theirs.Code != 404 || missing.Code != 404 || theirs.Body.String() != missing.Body.String() {
		t.Errorf("another workstation's session must look absent: %d %q vs %d %q", theirs.Code, theirs.Body.String(), missing.Code, missing.Body.String())
	}

	own := call(s, http.MethodGet, path+"sess-mine", nil, mine)
	if own.Code != 200 {
		t.Fatalf("own session: %d %s", own.Code, own.Body.String())
	}
	if strings.Contains(own.Body.String(), "secret roadmap") {
		t.Error("a workstation must not be handed prompt text")
	}
	var ownTL sessionhistory.Timeline
	if err := json.Unmarshal(own.Body.Bytes(), &ownTL); err != nil {
		t.Fatal(err)
	}
	if ownTL.Summary.Prevented != 2 || ownTL.PromptCapture != "withheld" {
		t.Errorf("own timeline: %+v capture=%q", ownTL.Summary, ownTL.PromptCapture)
	}

	admin := settingsCall(s, http.MethodGet, path+"sess-theirs", nil, true)
	if admin.Code != 200 {
		t.Fatalf("administrator reads any session: %d %s", admin.Code, admin.Body.String())
	}
	if strings.Contains(admin.Body.String(), "secret roadmap") {
		t.Error("an administrator reads prompt text only through the recorded reveal")
	}
	if w := settingsCall(s, http.MethodGet, path+"sess-nobody", nil, true); w.Code != 404 {
		t.Errorf("unknown session for the administrator: %d", w.Code)
	}
	if w := settingsCall(s, http.MethodPost, path+"sess-mine", nil, true); w.Code != 405 {
		t.Errorf("history is read-only: %d", w.Code)
	}
}

func TestSessionHistoryNeverShowsPromptsThatWereNotCaptured(t *testing.T) {
	ev := audit.Event{EventID: "p1", SessionID: "s", Source: "claude-code", ReportingLayer: "hook", Executable: "user_prompt",
		FullCommand: "USER_PROMPT_SUBMITTED", PromptHash: "abc", Decision: "observed", Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	tl := buildSessionHistory("s", session.CanonicalPromptEvents([]audit.Event{ev}), nil, nil, true)
	if tl.PromptCapture != "not_captured" {
		t.Fatalf("prompt capture off must be reported as such, got %q", tl.PromptCapture)
	}
	for _, e := range tl.Entries {
		if e.Text != "" {
			t.Fatalf("no text may be invented: %+v", e)
		}
	}
}
