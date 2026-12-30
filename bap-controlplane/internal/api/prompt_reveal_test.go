package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/pkg/types"
)

// promptFixture holds one session whose prompt and reply carry SECRET-MARKER.
func promptFixture(t *testing.T) (*Server, func(email, role string) *http.Cookie) {
	t.Helper()
	t.Setenv("BAP_ADMIN_GROUPS", "platform")
	t.Setenv("BAP_VIEWER_GROUPS", "auditors")
	s := durableFixture(t, t.TempDir())
	s.auditStore = audit.NewStore()
	s.SetOIDCConfig(types.OIDCConfig{IssuerURL: "https://idp.example.test", ClientID: "bap"})
	for path, body := range map[string]string{
		"/api/v1/sessions/start": `{"session_id":"sess-p","app_id":"antigravity","user_email":"other@example.test"}`,
	} {
		postAsToken(t, s, path, body)
	}
	postAsToken(t, s, "/api/v1/sessions/prompt", `{"session_id":"sess-p","user_prompt":"SECRET-MARKER-prompt","prompt_capture_enabled":true,"producer":"claude-lifecycle-hook"}`)
	postAsToken(t, s, "/api/v1/sessions/response", `{"session_id":"sess-p","agent_response":"SECRET-MARKER-reply","prompt_capture_enabled":true,"producer":"bap-agent"}`)
	return s, func(email, role string) *http.Cookie {
		return &http.Cookie{Name: adminSessionCookie, Value: s.seal("admin-session", adminSession{Email: email, Role: role, Exp: time.Now().Add(time.Hour).Unix()})}
	}
}

func withAdminToken(s *Server, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-BAP-Admin-Token", "admin-secret-test")
	r.RemoteAddr = "127.0.0.1:40000"
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func postAsToken(t *testing.T, s *Server, path, body string) {
	t.Helper()
	if w := withAdminToken(s, http.MethodPost, path, body); w.Code >= 300 {
		t.Fatalf("%s: %d %s", path, w.Code, w.Body)
	}
}

func revealRecords(s *Server) []audit.Event {
	var out []audit.Event
	for _, e := range s.auditStore.List(1000) {
		if e.Executable == "prompt.reveal" {
			out = append(out, e)
		}
	}
	return out
}

func TestAnAdministratorSeesNoPromptInAnyReadRoute(t *testing.T) {
	s, cookie := promptFixture(t)
	paths := []string{"/api/v1/sessions", "/api/v1/sessions/sess-p", "/api/v1/sessions/transcript?session_id=sess-p",
		"/api/v1/sessions/history?session_id=sess-p", "/api/v1/inspector/data", "/api/v1/audit/events", "/api/v1/admin/events",
		"/api/v1/admin/history/review", "/api/v1/principals", "/api/v1/agents", "/api/v1/instances", "/api/v1/audit/risky-events",
		"/api/v1/managed/events", "/api/v1/admin/sync/status", "/api/v1/governance/timeline/sess-p",
		"/api/v1/governance/timeline/sess-p/activity/stream", "/api/v1/sts/tokens", "/api/v1/calls"}
	for _, name := range []string{"live", "summary", "intents", "business-units", "topology", "deviation", "categories", "lineage?session_id=sess-p"} {
		paths = append(paths, "/api/v1/activity/"+name)
	}
	for _, e := range s.auditStore.List(100) {
		paths = append(paths, "/api/v1/calls/e-"+e.EventID)
	}
	for _, path := range paths {
		if body := withAdminToken(s, http.MethodGet, path, "").Body.String(); strings.Contains(body, "SECRET-MARKER") {
			t.Errorf("token: %s shows prompt text: %s", path, body)
		}
		if body := serve(s, "GET", path, nil, cookie("admin@example.test", roleAdmin)).Body.String(); strings.Contains(body, "SECRET-MARKER") {
			t.Errorf("signed in: %s shows prompt text", path)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/activity/stream", nil)
	r.Header.Set("X-BAP-Admin-Token", "admin-secret-test")
	s.activityMu.RLock()
	defer s.activityMu.RUnlock()
	if got := string(s.streamData(r, s.activities)); got == "" || strings.Contains(got, "SECRET-MARKER") {
		t.Errorf("stream: %q", got)
	}
}

func TestRevealReturnsTextAndRecordsWho(t *testing.T) {
	s, _ := promptFixture(t)
	w := withAdminToken(s, http.MethodPost, revealPath, `{"session_id":"sess-p"}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "SECRET-MARKER-prompt") || !strings.Contains(w.Body.String(), "SECRET-MARKER-reply") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	got := revealRecords(s)
	if len(got) != 1 || got[0].UserEmail != "admin token" || got[0].SessionID != "sess-p" || got[0].Decision != "allowed" ||
		strings.Contains(got[0].FullCommand, "MARKER") {
		t.Fatalf("%+v", got)
	}
}

func TestRevealIsLimitedToNamedReaders(t *testing.T) {
	s, _ := promptFixture(t)
	t.Setenv("BAP_PROMPT_READERS", "reader@example.test")
	w := withAdminToken(s, http.MethodPost, revealPath, `{"session_id":"sess-p"}`)
	if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "SECRET") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if got := revealRecords(s); len(got) != 1 || got[0].Decision != "DENY" {
		t.Fatalf("%+v", got)
	}
}

func TestARevealNotRecordedReturnsNothing(t *testing.T) {
	s, _ := promptFixture(t)
	s.auditStore = nil
	r := httptest.NewRequest(http.MethodPost, revealPath, strings.NewReader(`{"session_id":"sess-p"}`))
	r.Header.Set("X-BAP-Admin-Token", "admin-secret-test")
	r.RemoteAddr = "127.0.0.1:40000"
	w := httptest.NewRecorder()
	s.handleRevealPrompts(w, r)
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "SECRET") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestExportsNeedAReader(t *testing.T) {
	s, _ := promptFixture(t)
	t.Setenv("BAP_PROMPT_READERS", "reader@example.test")
	for method, path := range map[string]string{http.MethodGet: "/api/v1/audit/export/siem", http.MethodPost: "/api/v1/audit/worm/export"} {
		if w := withAdminToken(s, method, path, `{}`); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	if got := revealRecords(s); len(got) != 2 {
		t.Fatalf("%+v", got)
	}
}

func TestAViewerSeesNoOneElsesPrompt(t *testing.T) {
	s, cookie := promptFixture(t)
	for _, e := range s.auditStore.List(100) {
		path := "/api/v1/calls/e-" + e.EventID
		if body := serve(s, "GET", path, nil, cookie("me@example.test", roleViewer)).Body.String(); strings.Contains(body, "SECRET-MARKER") {
			t.Errorf("%s: %s", path, body)
		}
	}
}

// A prompt given when the session starts is on the session record, with no event of its own.
func TestRevealReturnsThePromptASessionStartedWith(t *testing.T) {
	s, _ := promptFixture(t)
	postAsToken(t, s, "/api/v1/sessions/start", `{"session_id":"sess-s","app_id":"antigravity","user_prompt":"SECRET-MARKER-start"}`)
	w := withAdminToken(s, http.MethodPost, revealPath, `{"session_id":"sess-s"}`)
	if w.Code != http.StatusOK || strings.Count(w.Body.String(), "SECRET-MARKER-start") != 1 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	// One that is also an event is shown once.
	w = withAdminToken(s, http.MethodPost, revealPath, `{"session_id":"sess-p"}`)
	if strings.Count(w.Body.String(), "SECRET-MARKER-prompt") != 1 {
		t.Fatalf("%s", w.Body)
	}
}
