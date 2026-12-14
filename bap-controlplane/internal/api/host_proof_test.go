package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

// proveHost adds the proof a bound workstation credential needs, as bapedge does.
func proveHost(t *testing.T, r *http.Request, key ed25519.PrivateKey, token string) {
	t.Helper()
	proof, err := jose.NewDPoP(key, r.Method, requestURI(r), token, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set(hostProofHeader, proof)
}

// A copied workstation credential must not work without the key it is bound to.
func TestBoundWorkstationCredentialNeedsHostProof(t *testing.T) {
	s, agent, _ := oauthFixture(t)
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	agent.PublicKey = base64.StdEncoding.EncodeToString(public)
	token, _, err := s.minter.MintWorkstationSession(agent, "hash")
	if err != nil {
		t.Fatal(err)
	}

	const target = "http://example.com/api/v1/sessions/start"
	proof := func(key ed25519.PrivateKey, method, uri, tok string) string {
		p, err := jose.NewDPoP(key, method, uri, tok, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	send := func(method, path, authorization, hostProof, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if authorization != "" {
			r.Header.Set("Authorization", authorization)
		}
		if hostProof != "" {
			r.Header.Set(hostProofHeader, hostProof)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	refused := func(w *httptest.ResponseRecorder) bool {
		return w.Code == http.StatusUnauthorized && strings.Contains(w.Body.String(), hostProofHeader)
	}

	for name, c := range map[string]struct{ authorization, proof string }{
		"no proof":          {"Bearer " + token, ""},
		"no scheme":         {token, ""},
		"wrong key":         {"Bearer " + token, proof(other, "POST", target, token)},
		"wrong URL":         {"Bearer " + token, proof(private, "POST", "http://example.com/api/v1/sessions/end", token)},
		"wrong method":      {"Bearer " + token, proof(private, "GET", target, token)},
		"not for the token": {"Bearer " + token, proof(private, "POST", target, "another")},
	} {
		if w := send(http.MethodPost, "/api/v1/sessions/start", c.authorization, c.proof, `{}`); !refused(w) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}

	good := proof(private, "POST", target, token)
	if w := send(http.MethodPost, "/api/v1/sessions/start", "Bearer "+token, good, `{"app_id":"bapedge"}`); refused(w) {
		t.Fatalf("valid proof refused: %s", w.Body.String())
	}
	if w := send(http.MethodPost, "/api/v1/sessions/start", "Bearer "+token, good, `{}`); !refused(w) {
		t.Fatalf("replayed proof accepted: %d %s", w.Code, w.Body.String())
	}

	// Over a real connection, a client that sends a body and no proof gets the answer, not a reset.
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	for _, size := range []int{2, 64 << 10, 900 << 10} {
		r, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/instances/register", strings.NewReader(strings.Repeat("x", size)))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		resp, err := server.Client().Do(r)
		if err != nil {
			t.Fatalf("%d byte body: %v", size, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "DPoP") {
			t.Fatalf("%d byte body: %d %q", size, resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
	}

	// A token in the body is held to the same rule.
	body := `{"agent_id":"` + agent.AgentID + `","session_token":"` + token + `"}`
	if w := send(http.MethodPost, "/api/v1/agents/deregister", "", "", body); !refused(w) {
		t.Fatalf("body token without proof accepted: %d %s", w.Code, w.Body.String())
	}

	// The revocation list still answers, as to anyone.
	if w := send(http.MethodGet, "/api/v1/control/revocations", "Bearer "+token, "", ""); w.Code != http.StatusOK {
		t.Fatalf("revocations: %d %s", w.Code, w.Body.String())
	}

	// A credential enrolled without a key has nothing to prove.
	unbound, _, err := s.minter.MintWorkstationSession(&types.RegisteredAgent{AgentID: "unbound", AppID: "bapedge", InstanceID: "unbound-host", OwnerEmail: "a@example.test"}, "hash")
	if err != nil {
		t.Fatal(err)
	}
	if w := send(http.MethodPost, "/api/v1/sessions/start", "Bearer "+unbound, "", `{"app_id":"bapedge"}`); refused(w) {
		t.Fatalf("unbound credential refused: %s", w.Body.String())
	}
}
