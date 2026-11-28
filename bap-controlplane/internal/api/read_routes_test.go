package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/types"
)

func TestSessionDataIsReadOnlyByItsWorkstationOrTheAdministrator(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	mine := map[string]string{"Authorization": "Bearer " + token}
	startSessions(t, s, map[string]string{"sess-mine": "workstation-a", "sess-theirs": "workstation-b"})
	now := time.Now().UTC()
	for id, sessionID := range map[string]string{"grant-mine": "sess-mine", "grant-theirs": "sess-theirs"} {
		if err := s.sessionStore.SaveZSPGrant(&types.TaskGrant{GrantID: id, SessionID: sessionID, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}

	for _, path := range []string{
		"/api/v1/sessions/%s",
		"/api/v1/sessions/%s/principal",
		"/api/v1/sessions/transcript?session_id=%s",
	} {
		own := strings.Replace(path, "%s", "sess-mine", 1)
		theirs := strings.Replace(path, "%s", "sess-theirs", 1)
		if w := call(s, http.MethodGet, theirs, nil, nil); w.Code != 401 {
			t.Errorf("%s without a credential: %d", theirs, w.Code)
		}
		if w := call(s, http.MethodGet, theirs, nil, mine); w.Code != 403 {
			t.Errorf("%s by another workstation: %d", theirs, w.Code)
		}
		if w := call(s, http.MethodGet, own, nil, mine); w.Code != 200 {
			t.Errorf("%s by its workstation: %d %s", own, w.Code, w.Body.String())
		}
		if w := settingsCall(s, http.MethodGet, theirs, nil, true); w.Code != 200 {
			t.Errorf("%s by the administrator: %d %s", theirs, w.Code, w.Body.String())
		}
	}
	// A longer path must not be authorized as one session and answered as another.
	if _, err := s.sessionStore.GetSummary("sess-theirs"); err != nil {
		t.Fatal(err)
	}
	startSessions(t, s, map[string]string{"sess-theirs/x": "workstation-a"})
	if w := call(s, http.MethodGet, "/api/v1/sessions/sess-theirs/x/principal", nil, mine); w.Code != 403 {
		t.Errorf("principal read through a longer path: %d %s", w.Code, w.Body.String())
	}

	const list = "/api/v1/zsp/grants"
	if w := call(s, http.MethodGet, list, nil, nil); w.Code != 401 {
		t.Errorf("grant list without a credential: %d", w.Code)
	}
	if w := call(s, http.MethodGet, list, nil, mine); w.Code != 200 || !strings.Contains(w.Body.String(), "grant-mine") || strings.Contains(w.Body.String(), "grant-theirs") {
		t.Errorf("workstation grant list: %d %s", w.Code, w.Body.String())
	}
	for id, want := range map[string]int{"grant-mine": 200, "grant-theirs": 404} {
		if w := call(s, http.MethodGet, list+"/"+id, nil, mine); w.Code != want {
			t.Errorf("%s by workstation-a: %d, want %d", id, w.Code, want)
		}
		if w := call(s, http.MethodGet, list+"/"+id, nil, nil); w.Code != 401 {
			t.Errorf("%s without a credential: %d", id, w.Code)
		}
	}

	const quarantine = "/api/v1/control/quarantine"
	if w := call(s, http.MethodGet, quarantine, nil, nil); w.Code != 401 {
		t.Errorf("quarantine without a credential: %d", w.Code)
	}
	if w := call(s, http.MethodGet, quarantine, nil, mine); w.Code != 403 {
		t.Errorf("quarantine by a workstation: %d", w.Code)
	}
	if w := settingsCall(s, http.MethodGet, quarantine, nil, true); w.Code != 200 {
		t.Errorf("quarantine by the administrator: %d", w.Code)
	}
}

func TestOpenRoutesHideWhoPeopleAre(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	other, _ := enroll(t, s, "other-app", "workstation-b", "asset-b")
	as := func(token string) map[string]string { return map[string]string{"Authorization": "Bearer " + token} }
	claims, err := s.minter.Verify(token)
	if err != nil {
		t.Fatal(err)
	}

	verify := "/api/v1/agents/verify?agent_id=" + claims.AgentID
	for name, headers := range map[string]map[string]string{"nobody": nil, "another workstation": as(other)} {
		w := call(s, http.MethodGet, verify, nil, headers)
		var got map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 || got["valid"] != true {
			t.Fatalf("verify by %s: %d %s", name, w.Code, w.Body.String())
		}
		for _, key := range []string{"agent_name", "hostname", "user_email", "instance_id"} {
			if _, shown := got[key]; shown {
				t.Errorf("verify showed %s %s", name, key)
			}
		}
	}
	// The verify route reads a bearer token as an enrollment, so the administrator uses its own header.
	for name, headers := range map[string]map[string]string{"its workstation": as(token), "the administrator": {"X-BAP-Admin-Token": "admin-secret-test"}} {
		if w := call(s, http.MethodGet, verify, nil, headers); !strings.Contains(w.Body.String(), `"instance_id":"workstation-a"`) {
			t.Errorf("verify hid details from %s: %s", name, w.Body.String())
		}
	}

	s.sessionStore.RevokeUser("person@company.internal", "test")
	startSessions(t, s, map[string]string{"sess-revoked": "workstation-a"})
	if err := s.sessionStore.RevokeSession("sess-revoked", "test"); err != nil {
		t.Fatal(err)
	}
	const revocations = "/api/v1/control/revocations"
	open := call(s, http.MethodGet, revocations, nil, nil)
	if open.Code != 200 || strings.Contains(open.Body.String(), "@") || strings.Contains(open.Body.String(), "sess-revoked") {
		t.Errorf("revocations without a credential leaked IDs: %d %s", open.Code, open.Body.String())
	}
	for name, headers := range map[string]map[string]string{"a workstation": as(token), "the administrator": {"Authorization": "Bearer admin-secret-test"}} {
		if w := call(s, http.MethodGet, revocations, nil, headers); !strings.Contains(w.Body.String(), "person@company.internal") {
			t.Errorf("revocations hid a revoked user from %s: %s", name, w.Body.String())
		}
	}
}
