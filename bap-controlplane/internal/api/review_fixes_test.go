package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bap-controlplane/internal/audit"
)

func TestAWorkstationHeaderDoesNotUnhideAnAdministratorsAnswer(t *testing.T) {
	g := newGrantRun(t)
	if _, err := g.s.auditStore.Ingest([]audit.Event{{EventID: "p1", SessionID: "sess-x", Executable: "user_prompt", FullCommand: "USER_PROMPT_SUBMITTED", UserEmail: "other@x.test", UserPrompt: "SECRET-MARKER"}}); err != nil {
		t.Fatal(err)
	}
	g.s.SetAdminSecurity("test-admin", true)
	for name, auth := range map[string]string{"no scheme": g.cred, "bearer with admin header": "Bearer " + g.cred} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/audit/events", nil)
		r.Header.Set("Authorization", auth)
		r.Header.Set("X-BAP-Admin-Token", "test-admin")
		r.RemoteAddr = "127.0.0.1:4000"
		w := httptest.NewRecorder()
		g.s.Handler().ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), "SECRET-MARKER") {
			t.Errorf("%s: prompt shown without a reveal", name)
		}
	}
}

func TestANamedReaderWithTheViewerRoleSeesTheText(t *testing.T) {
	s, cookie := promptFixture(t)
	t.Setenv("BAP_PROMPT_READERS", "reader@example.test")
	r := httptest.NewRequest(http.MethodPost, revealPath, strings.NewReader(`{"session_id":"sess-p"}`))
	r.RemoteAddr = "127.0.0.1:4000"
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(cookie("reader@example.test", roleViewer))
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "SECRET-MARKER-prompt") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestACommandWithItsTextWithheldIsStillACall(t *testing.T) {
	push := audit.Event{Source: "claude-code", Executable: "git", Decision: "deny", SessionID: "s1"}
	status := audit.Event{Source: "claude-code", Executable: "git", Decision: "allow", SessionID: "s1"}
	prompt := audit.Event{Source: "claude-code", Executable: "user_prompt", Decision: "observed", SessionID: "s1"}
	got := buildCallViews(numbered(push, status, prompt))
	if len(got) != 2 {
		t.Fatalf("want the two commands, got %+v", got)
	}
	for _, c := range got {
		if c.Action != "git (command text withheld)" {
			t.Errorf("action: %q", c.Action)
		}
	}
	if got[1].Outcome != callRefused {
		t.Errorf("the refusal reads %q", got[1].Outcome)
	}
}

func TestAGrantUsedMoreThanOnceShowsTheCountAndTheFailure(t *testing.T) {
	answer := func(status int) audit.Event {
		return audit.Event{Source: gatewaySource, Executable: "GET /orders/7", Decision: "ALLOW", GrantID: "g1", ExitCode: status}
	}
	c := oneCall(t, grantIssued, answer(500), answer(200))
	if c.Uses != 2 || c.Status != 500 || c.Outcome != callFailed {
		t.Fatalf("%+v", c)
	}
}

func detailOf(t *testing.T, s *Server, id string) CallDetail {
	t.Helper()
	w := withAdminToken(s, http.MethodGet, "/api/v1/calls/"+id, "")
	var d CallDetail
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil || w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	return d
}

func TestAWorkstationCannotNameAnApprover(t *testing.T) {
	s, _ := promptFixture(t)
	if _, err := s.auditStore.Ingest([]audit.Event{{EventID: "c1", Source: "claude-code", Executable: "git", FullCommand: "git push", Decision: "allow",
		ApprovalDetail: "access a1, approved by ciso@example.test"}}); err != nil {
		t.Fatal(err)
	}
	d := detailOf(t, s, "e-c1")
	if d.AuthorizedBy.Approver != "" || !strings.HasPrefix(d.AuthorizedBy.Rule, "reported by the workstation: ") {
		t.Fatalf("%+v", d.AuthorizedBy)
	}
}

func TestADetailIsCompleteBeyondTheListsReadLimit(t *testing.T) {
	s, _ := promptFixture(t)
	record := grantIssued
	record.ApprovalDetail = "rule: a b c, added by w"
	use := grantAdmitted
	if _, err := s.auditStore.Ingest(numbered(record, use)); err != nil {
		t.Fatal(err)
	}
	s.callReadCap = 1
	if d := detailOf(t, s, "g-g1"); d.AuthorizedBy.Rule != record.ApprovalDetail {
		t.Fatalf("%+v", d.AuthorizedBy)
	}
}

func TestAnAttestedGoalIsNotCopiedIntoTheLog(t *testing.T) {
	s, _ := promptFixture(t)
	postAsToken(t, s, "/api/v1/intent/attest", `{"task_id":"t1","session_id":"sess-p","root_operator_email":"a@x.test","goal_description":"SECRET-MARKER-goal"}`)
	if body := withAdminToken(s, http.MethodGet, "/api/v1/audit/events", "").Body.String(); strings.Contains(body, "SECRET-MARKER-goal") {
		t.Fatal(body)
	}
}

func TestARevokedGrantSaysSoOnItsCall(t *testing.T) {
	s, _ := promptFixture(t)
	if _, err := s.auditStore.Ingest(numbered(grantIssued)); err != nil {
		t.Fatal(err)
	}
	postAsToken(t, s, "/api/v1/grants/revoke", `{"grant_id":"g1"}`)
	d := detailOf(t, s, "g-g1")
	if d.Call.RevokedBy != "admin token" || d.Call.Outcome != callUnused {
		t.Fatalf("%+v", d.Call)
	}
	postAsToken(t, s, "/api/v1/grants/revoke", `{"grant_id":"never-issued"}`)
	if w := withAdminToken(s, http.MethodGet, "/api/v1/calls", ""); strings.Contains(w.Body.String(), "never-issued") {
		t.Fatalf("a revocation alone is not a call: %s", w.Body)
	}
}

// Running on somebody's machine is not acting for them.
func TestAnAgentWithNoSessionActsOnNobodysBehalf(t *testing.T) {
	g := newGrantRun(t)
	g.s.auditGrantDecision(g.inst, "HTTP:GET", "/orders/7", "no-such-session", "refused", nil)
	g.s.SetAdminSecurity("admin-secret-test", true)
	record := grantRecords(g.s)[0]
	d := detailOf(t, g.s, "e-"+record.EventID)
	if d.OnBehalfOf.Person != "" || d.Who.EnrolledTo != "alice@corp.test" {
		t.Fatalf("who %+v behalf %+v", d.Who, d.OnBehalfOf)
	}
}

// The control plane records one use twice: the admission and the consumption.
func TestOneUseReportedByThreeRecordsIsOneUse(t *testing.T) {
	consumed := audit.Event{Source: "grant_consume", Executable: "grant_consume", Decision: "CONSUMED", GrantID: "g1"}
	seen := audit.Event{Source: gatewaySource, Executable: "GET /orders/7", Decision: "allow", GrantID: "g1", ExitCode: 200}
	if c := oneCall(t, grantIssued, grantAdmitted, consumed, seen); c.Uses != 1 {
		t.Fatalf("uses %d", c.Uses)
	}
}
