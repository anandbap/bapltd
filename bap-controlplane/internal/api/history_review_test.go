package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
)

func TestBuildHistoryReviewNamesWhoApprovedAndKeepsSessionlessWindowEvents(t *testing.T) {
	now := time.Now().UTC()
	at := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339Nano) }
	detail := `session-pattern rule=session-ab12 scope="go test in bap-edge" approved_by=anand`
	events := []audit.Event{
		{EventID: "a1", SessionID: "sess-real-1", Source: "claude-code", ReportingLayer: "broker", Executable: "go", Decision: "allow", Approval: "session", ApprovalDetail: detail, Timestamp: at(-3 * time.Minute)},
		{EventID: "a2", SessionID: "sess-real-1", Source: "claude-code", ReportingLayer: "broker", Executable: "go", Decision: "allow", Approval: "session", ApprovalDetail: detail, Timestamp: at(-2 * time.Minute)},
		{EventID: "a3", SessionID: "sess-real-1", Source: "claude-code", ReportingLayer: "broker", Executable: "go", Decision: "deny", Reason: "FATAL: signed policy offline budget expired", Timestamp: at(-time.Minute)},
		// A window change has no session: it must still reach the review.
		{EventID: "w1", Executable: "zsp_autoapprove", Decision: "observed", Reason: "auto_approve_on by=anand duration=1h until=2026-12-17T19:16:24Z", Timestamp: at(-4 * time.Minute)},
		{EventID: "t1", SessionID: "sess-cchook-test", Source: "claude-code", Executable: "git", Decision: "allow", Timestamp: at(-time.Minute)},
	}
	resp := buildHistoryReview(events, now.Add(-time.Hour), 20000)
	if resp.EventsRead != 5 || resp.Truncated {
		t.Fatalf("events_read=%d truncated=%v", resp.EventsRead, resp.Truncated)
	}
	if resp.Totals.Allowed != 2 || resp.Totals.Blocked != 1 || resp.Totals.RealSessions != 1 || resp.Totals.FixtureSessions != 1 {
		t.Errorf("totals: %+v", resp.Totals)
	}
	if resp.ApprovedBy["session_pattern"] != 2 {
		t.Errorf("approved by: %+v", resp.ApprovedBy)
	}
	if len(resp.RuleUses) != 1 || resp.RuleUses[0].Uses != 2 || !strings.Contains(resp.RuleUses[0].Detail, "approved_by=anand") {
		t.Errorf("rule uses: %+v", resp.RuleUses)
	}
	if len(resp.ApprovalEvents) != 1 || resp.ApprovalEvents[0].Kind != "auto_approve_on" || !strings.Contains(resp.ApprovalEvents[0].Detail, "by=anand") {
		t.Errorf("approval events: %+v", resp.ApprovalEvents)
	}
	if resp.ByReason["policy_expired"] != 1 {
		t.Errorf("a refusal caused by an expired policy must be classed as such: %+v", resp.ByReason)
	}
}

func TestBuildHistoryReviewSaysWhenTheLimitCutTheWindowShort(t *testing.T) {
	events := []audit.Event{{EventID: "a", SessionID: "s", Decision: "allow", Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}}
	resp := buildHistoryReview(events, time.Time{}, 1)
	if !resp.Truncated || !strings.Contains(strings.Join(resp.Limits, " "), "Only the newest 1 events") {
		t.Errorf("a window cut short must say so: truncated=%v limits=%v", resp.Truncated, resp.Limits)
	}
}

func TestParseReviewSince(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	for in, want := range map[string]time.Duration{"": 24 * time.Hour, "90m": 90 * time.Minute, "7d": 7 * 24 * time.Hour} {
		got, err := parseReviewSince(in, now)
		if err != nil || !got.Equal(now.Add(-want)) {
			t.Errorf("%q: got %v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"soon", "-1h", "0d", "999d", "7"} {
		if _, err := parseReviewSince(bad, now); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestHistoryReviewRefusesAnonymousReaders(t *testing.T) {
	s := setupTestServer()
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/admin/history/review", nil))
	if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden && rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("an anonymous reader got %d: %s", rec.Code, rec.Body.String())
	}
}
