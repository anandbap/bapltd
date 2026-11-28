package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"bap-controlplane/internal/intent"
	"bap-controlplane/pkg/types"
)

func sessionStatus(t *testing.T, s *Server, id string) string {
	t.Helper()
	sess, err := s.sessionStore.GetSummary(id)
	if err != nil {
		t.Fatal(err)
	}
	return sess.Status
}

func TestSweepNeedsACredentialAndStaysWithItsWorkstation(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	mine := map[string]string{"Authorization": "Bearer " + token}
	startSessions(t, s, map[string]string{"sess-crashed": "workstation-a", "sess-idle": "workstation-a", "sess-theirs": "workstation-b", "sess-revoked": "workstation-a"})
	if err := s.sessionStore.RevokeSession("sess-revoked", "test"); err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/control/sweep"
	sweep := func(sessionID string) map[string]any {
		return map[string]any{"session_id": sessionID, "stale_idle_seconds": 1, "reason": "test"}
	}
	time.Sleep(1100 * time.Millisecond) // every session is now idle longer than the limit sent below

	if w := call(s, http.MethodPost, path, sweep("sess-theirs"), nil); w.Code != 401 {
		t.Fatalf("without a credential: %d %s", w.Code, w.Body.String())
	}
	if w := call(s, http.MethodGet, path, nil, mine); w.Code != 405 {
		t.Errorf("GET: %d", w.Code)
	}
	if w := call(s, http.MethodPost, path, sweep("sess-theirs"), mine); w.Code != 403 {
		t.Errorf("another workstation's session: %d %s", w.Code, w.Body.String())
	}
	for _, id := range []string{"sess-crashed", "sess-revoked", "sess-unknown"} {
		if w := call(s, http.MethodPost, path, sweep(id), mine); w.Code != 200 {
			t.Errorf("%s: %d %s", id, w.Code, w.Body.String())
		}
	}
	if got := sessionStatus(t, s, "sess-crashed"); got != "closed" {
		t.Errorf("own crashed session: %s", got)
	}
	if got := sessionStatus(t, s, "sess-revoked"); got != "revoked" {
		t.Errorf("sweep changed a revoked session: %s", got)
	}
	for _, id := range []string{"sess-idle", "sess-theirs"} {
		if got := sessionStatus(t, s, id); got == "closed" {
			t.Errorf("a workstation swept %s it did not name", id)
		}
	}
	if w := settingsCall(s, http.MethodPost, path, sweep(""), true); w.Code != 200 {
		t.Fatalf("administrator: %d %s", w.Code, w.Body.String())
	}
	if got := sessionStatus(t, s, "sess-theirs"); got != "closed" {
		t.Errorf("administrator's sweep left an idle session: %s", got)
	}
}

func TestIntentRoutesBindToTheOwningWorkstation(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	other, _ := enroll(t, s, "other-app", "workstation-b", "asset-b")
	as := func(token string) map[string]string { return map[string]string{"Authorization": "Bearer " + token} }
	startSessions(t, s, map[string]string{"sess-mine": "workstation-a", "sess-theirs": "workstation-b"})
	attest := func(task, sessionID string, envs ...string) types.AttestIntentRequest {
		return types.AttestIntentRequest{TaskID: task, SessionID: sessionID, RootOperatorEmail: "claimed@example.test",
			GoalDescription: "Deploy to staging", PermittedEnvs: envs, PermittedActions: []string{"deploy"}}
	}
	verify := types.VerifyIntentRequest{TaskID: "task", AttemptedAction: "deploy", TargetEnv: "staging"}

	for path, body := range map[string]any{"/api/v1/intent/attest": attest("task", "sess-mine", "staging"), "/api/v1/intent/verify": verify} {
		if w := call(s, http.MethodPost, path, body, nil); w.Code != 401 {
			t.Errorf("%s without a credential: %d", path, w.Code)
		}
	}
	if w := call(s, http.MethodPost, "/api/v1/intent/attest", attest("task", "sess-theirs", "staging"), as(token)); w.Code != 403 {
		t.Errorf("attest for another workstation's session: %d %s", w.Code, w.Body.String())
	}
	w := call(s, http.MethodPost, "/api/v1/intent/attest", attest("task", "sess-mine", "staging"), as(token))
	var made intent.IntentAttestation
	if err := json.Unmarshal(w.Body.Bytes(), &made); err != nil || w.Code != 201 {
		t.Fatalf("attest: %d %s", w.Code, w.Body.String())
	}
	claims, err := s.minter.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if made.RootOperatorEmail != claims.UserEmail {
		t.Errorf("the caller chose the operator: %s", made.RootOperatorEmail)
	}

	// Nobody can replace it with wider bounds, not even its owner or the administrator.
	if w := call(s, http.MethodPost, "/api/v1/intent/attest", attest("task", "sess-mine", "*"), as(token)); w.Code != 409 {
		t.Errorf("replaced by the owner: %d", w.Code)
	}
	if w := call(s, http.MethodPost, "/api/v1/intent/attest", attest("task", "sess-theirs", "*"), as(other)); w.Code != 409 {
		t.Errorf("replaced by another workstation: %d", w.Code)
	}
	if w := settingsCall(s, http.MethodPost, "/api/v1/intent/attest", attest("task", "sess-mine", "*"), true); w.Code != 409 {
		t.Errorf("replaced by the administrator: %d", w.Code)
	}
	production := verify
	production.TargetEnv = "production"
	if w := call(s, http.MethodPost, "/api/v1/intent/verify", production, as(token)); w.Code != 403 {
		t.Errorf("bounds were widened: %d %s", w.Code, w.Body.String())
	}

	for name, tc := range map[string]struct {
		headers map[string]string
		want    int
	}{
		"nobody": {nil, 401},
		"other":  {as(other), 404},
		"owner":  {as(token), 200},
	} {
		if w := call(s, http.MethodGet, "/api/v1/intent/task", nil, tc.headers); w.Code != tc.want {
			t.Errorf("read by %s: %d, want %d", name, w.Code, tc.want)
		}
		if w := call(s, http.MethodPost, "/api/v1/intent/verify", verify, tc.headers); w.Code != tc.want {
			t.Errorf("verify by %s: %d, want %d", name, w.Code, tc.want)
		}
	}
}
