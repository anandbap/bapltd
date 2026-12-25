package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/jose"
)

func TestMySessionsLinkNeedsAnInstanceAndShowsOnlyThisMachine(t *testing.T) {
	s, agent, hostKey := oauthFixture(t)
	s.auditStore = audit.NewStore()
	host, _, err := s.minter.MintWorkstationSession(agent, "hash")
	if err != nil {
		t.Fatal(err)
	}
	public, key, _ := ed25519.GenerateKey(rand.Reader)
	inst := testInstance(t, s, agent, base64.StdEncoding.EncodeToString(public), "")
	for id, machine := range map[string]string{"sess-mine": agent.InstanceID, "sess-theirs": "another-machine"} {
		if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: id, AppID: "claude-code", InstanceID: machine}); err != nil {
			t.Fatal(err)
		}
		s.auditStore.Ingest([]audit.Event{{EventID: "p-" + id, SessionID: id, FullCommand: "USER_PROMPT_SUBMITTED",
			Executable: "user_prompt", UserPrompt: "MARK-" + id, PromptCaptured: true, Timestamp: time.Now().UTC().Format(time.RFC3339)}})
	}

	ask := func(instanceKey ed25519.PrivateKey, header, value string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"instance_id": inst.ID})
		r := httptest.NewRequest(http.MethodPost, "/api/v1/my/link", bytes.NewReader(body))
		if header != "" {
			r.Header.Set(header, value)
		}
		if header == "Authorization" {
			proveHost(t, r, hostKey, host)
		}
		if instanceKey != nil {
			proof, _ := jose.NewDPoP(instanceKey, http.MethodPost, s.minter.Issuer()+"/api/v1/my/link", host, time.Now())
			r.Header.Set("DPoP", proof)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	// The workstation credential alone is what is left when no identity service is running.
	if w := ask(nil, "Authorization", "Bearer "+host); w.Code != http.StatusUnauthorized {
		t.Fatalf("host credential alone: %d %s", w.Code, w.Body)
	}
	if w := ask(nil, "X-BAP-Admin-Token", "oauth-admin"); w.Code != http.StatusUnauthorized {
		t.Fatalf("admin token alone: %d %s", w.Code, w.Body)
	}

	w := ask(key, "Authorization", "Bearer "+host)
	var out struct{ Path string }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || !strings.HasPrefix(out.Path, "/my/machine?ticket=") {
		t.Fatalf("link: %d %s", w.Code, w.Body)
	}
	if w := serve(s, "GET", out.Path+"x", nil, nil); w.Code != http.StatusForbidden {
		t.Fatalf("altered link: %d", w.Code)
	}
	expired := s.seal("my-machine-link", machinePass{ID: "old", Agent: agent.AgentID, App: agent.AppID,
		Instance: agent.InstanceID, Exp: time.Now().Add(-time.Second).Unix()})
	if w := serve(s, "GET", "/my/machine?ticket="+expired, nil, nil); w.Code != http.StatusForbidden {
		t.Fatalf("expired link: %d", w.Code)
	}
	first := serve(s, "GET", out.Path, nil, nil)
	if first.Code != http.StatusFound || len(first.Result().Cookies()) != 1 {
		t.Fatalf("open link: %d %s", first.Code, first.Body)
	}
	cookie := first.Result().Cookies()[0]
	if w := serve(s, "GET", out.Path, nil, nil); w.Code != http.StatusForbidden {
		t.Fatalf("second use: %d", w.Code)
	}

	list := serve(s, "GET", "/my/machine", nil, cookie).Body.String()
	if !strings.Contains(list, "sess-mine") || strings.Contains(list, "sess-theirs") {
		t.Fatalf("list: %s", list)
	}
	one := serve(s, "GET", "/my/machine?session_id=sess-mine", nil, cookie)
	if one.Code != http.StatusOK || !strings.Contains(one.Body.String(), "user prompt") || strings.Contains(one.Body.String(), "MARK-") {
		t.Fatalf("timeline: %d %s", one.Code, one.Body)
	}
	if w := serve(s, "GET", "/my/machine?session_id=sess-theirs", nil, cookie); w.Code != http.StatusNotFound {
		t.Fatalf("another machine's session: %d", w.Code)
	}

	s.sessionStore.RevokeUser(agent.OwnerEmail, "test")
	if w := serve(s, "GET", "/my/machine", nil, cookie); w.Code != http.StatusForbidden {
		t.Fatalf("after revoking the owner: %d %s", w.Code, w.Body)
	}
}
