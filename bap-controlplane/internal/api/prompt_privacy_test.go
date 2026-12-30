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

func TestAViewerSeesOnlyTheirOwnPrompts(t *testing.T) {
	t.Setenv("BAP_ADMIN_GROUPS", "platform")
	t.Setenv("BAP_VIEWER_GROUPS", "auditors")
	s := durableFixture(t, t.TempDir())
	s.SetOIDCConfig(types.OIDCConfig{IssuerURL: "https://idp.example.test", ClientID: "bap"})
	s.IngestActivity(&types.AgentActivityEvent{SessionID: "a", UserID: "me@example.test", PromptSummary: "my own prompt"})
	s.IngestActivity(&types.AgentActivityEvent{SessionID: "b", UserID: "other@example.test", PromptSummary: "someone else prompt"})
	as := func(role string) string {
		cookie := &http.Cookie{Name: adminSessionCookie, Value: s.seal("admin-session", adminSession{Email: "Me@example.test", Role: role, Exp: time.Now().Add(time.Hour).Unix()})}
		w := serve(s, "GET", "/api/v1/activity/live?limit=10", nil, cookie)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", role, w.Code, w.Body)
		}
		return w.Body.String()
	}
	if got := as(roleViewer); !strings.Contains(got, "my own prompt") || strings.Contains(got, "someone else prompt") {
		t.Fatalf("viewer: %s", got)
	}
	// An administrator reads others' prompts only through the recorded reveal.
	if got := as(roleAdmin); !strings.Contains(got, "my own prompt") || strings.Contains(got, "someone else prompt") {
		t.Fatalf("admin: %s", got)
	}
}

func TestPromptsInsideAnOwnedObjectFollowItsOwner(t *testing.T) {
	got, ok := filterPrompts([]byte(`{"user_email":"me@x.test","items":[{"text":"mine"}],"other":{"user":"you@x.test","items":[{"text":"theirs"}]},"big":9007199254740993}`), "me@x.test")
	if !ok || !strings.Contains(string(got), "mine") || strings.Contains(string(got), "theirs") || !strings.Contains(string(got), "9007199254740993") {
		t.Fatalf("%s", got)
	}
	if got, _ := filterPrompts([]byte(`[{"user_prompt":"ownerless"}]`), "me@x.test"); strings.Contains(string(got), "ownerless") {
		t.Fatalf("%s", got)
	}
}

// Real prompts and replies, read by a viewer through every route a viewer may use.
func TestNoViewerRouteShowsAnothersPrompts(t *testing.T) {
	t.Setenv("BAP_ADMIN_GROUPS", "platform")
	t.Setenv("BAP_VIEWER_GROUPS", "auditors")
	s := durableFixture(t, t.TempDir())
	s.auditStore = audit.NewStore()
	s.SetOIDCConfig(types.OIDCConfig{IssuerURL: "https://idp.example.test", ClientID: "bap"})
	post := func(path, body string) {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-BAP-Admin-Token", "admin-secret-test")
		r.RemoteAddr = "127.0.0.1:40000"
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code >= 300 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	for id, who := range map[string]string{"sess-mine": "me", "sess-theirs": "other"} {
		post("/api/v1/sessions/start", `{"session_id":"`+id+`","app_id":"antigravity","user_email":"`+who+`@example.test"}`)
		post("/api/v1/sessions/prompt", `{"session_id":"`+id+`","user_prompt":"MARK-`+who+`-prompt","prompt_capture_enabled":true,"producer":"claude-lifecycle-hook"}`)
		post("/api/v1/sessions/response", `{"session_id":"`+id+`","agent_response":"MARK-`+who+`-reply","prompt_capture_enabled":true,"producer":"bap-agent"}`)
	}
	cookie := &http.Cookie{Name: adminSessionCookie, Value: s.seal("admin-session", adminSession{Email: "me@example.test", Role: roleViewer, Exp: time.Now().Add(time.Hour).Unix()})}
	paths := []string{"/api/v1/sessions", "/api/v1/inspector/data", "/api/v1/audit/events", "/api/v1/admin/events",
		"/api/v1/admin/history/review", "/api/v1/principals", "/api/v1/agents", "/api/v1/instances", "/api/v1/audit/risky-events",
		"/api/v1/managed/events", "/api/v1/admin/sync/status", "/api/v1/governance/timeline/sess-theirs",
		"/api/v1/governance/timeline/sess-theirs/activity/stream"}
	for _, name := range []string{"live", "summary", "intents", "business-units", "topology", "deviation", "categories", "lineage?session_id=sess-theirs"} {
		paths = append(paths, "/api/v1/activity/"+name)
	}
	for _, id := range []string{"sess-mine", "sess-theirs"} {
		paths = append(paths, "/api/v1/sessions/"+id, "/api/v1/sessions/transcript?session_id="+id, "/api/v1/sessions/history?session_id="+id)
	}
	seen := map[string]string{}
	for _, path := range paths {
		body := serve(s, "GET", path, nil, cookie).Body.String()
		if strings.Contains(body, "MARK-other") {
			t.Errorf("%s shows another user's text: %s", path, body)
		}
		seen[path] = body
	}
	for _, path := range []string{"/api/v1/activity/live", "/api/v1/sessions/transcript?session_id=sess-mine"} {
		if !strings.Contains(seen[path], "MARK-me") {
			t.Errorf("%s hides the viewer's own text: %s", path, seen[path])
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/activity/stream", nil)
	r.AddCookie(cookie)
	s.activityMu.RLock()
	defer s.activityMu.RUnlock()
	if got := string(s.streamData(r, s.activities)); strings.Contains(got, "MARK-other") || !strings.Contains(got, "MARK-me") {
		t.Errorf("stream: %s", got)
	}
}
