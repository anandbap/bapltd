package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bap-controlplane/internal/audit"
)

func TestPromptFallbackAuditAndHookEndpointShareCanonicalTurn(t *testing.T) {
	s := setupTestServer()
	proof := recoveryProof(t, s, "machine")
	if w := resumeRequest(s, proof, `{"session_id":"sess-t","app_id":"codex","instance_id":"machine","client_pid":123}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	headers := map[string]string{"Authorization": "Bearer " + proof}
	w := call(s, http.MethodPost, "/api/v1/audit/ingest", []audit.Event{{EventID: "mcp-fallback", SessionID: "sess-t", Source: "codex", ReportingLayer: "mcp", EvidenceGrade: "self_reported", Executable: "user_prompt", TurnID: "native-turn", UserPrompt: "Review the request", Decision: "observed"}}, headers)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	payload := map[string]any{"session_id": "sess-t", "turn_id": "native-turn", "producer": "codex-lifecycle-hook", "user_prompt": "Fix the parser bug"}
	for i := 0; i < 2; i++ {
		w = call(s, http.MethodPost, "/api/v1/sessions/prompt", payload, headers)
		if w.Code != 200 {
			t.Fatal(w.Body.String())
		}
	}
	got, err := s.sessionStore.Get("sess-t")
	if err != nil || got.PromptCount != 1 || got.UserPrompt != "Fix the parser bug" {
		t.Fatalf("duplicate or wrong prompt: %+v %v", got, err)
	}
	s.SetAdminSecurity("test-admin", true)
	text, unlocked := transcriptText(t, s, func(r *http.Request) { r.Header.Set("Authorization", "Bearer test-admin") })
	if !unlocked || text != hiddenPrompt {
		t.Fatalf("transcript shows prompt text without a reveal: %q", text)
	}
	reveal := httptest.NewRequest(http.MethodPost, revealPath, strings.NewReader(`{"session_id":"sess-t"}`))
	reveal.Header.Set("Authorization", "Bearer test-admin")
	reveal.RemoteAddr = "127.0.0.1:1234"
	shown := httptest.NewRecorder()
	s.Handler().ServeHTTP(shown, reveal)
	if !strings.Contains(shown.Body.String(), "Fix the parser bug") || strings.Contains(shown.Body.String(), "Review the request") {
		t.Fatalf("canonical prompt did not prefer hook: %d %s", shown.Code, shown.Body.String())
	}
}
