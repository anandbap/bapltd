package api

import (
	"bytes"
	"compress/zlib"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

func oauthFixture(t *testing.T) (*Server, *types.RegisteredAgent, ed25519.PrivateKey) {
	t.Helper()
	s := setupTestServer()
	s.SetAdminSecurity("oauth-admin", true)
	s.minter.SetIssuer("https://cp.test")
	pub, priv := testPresenterKey(t)
	pending, err := s.registry.PreRegister(types.PreRegisterRequest{AppID: "oauth", AgentName: "A", OwnerEmail: "alice@corp.test", PermittedScopes: []string{"HTTP:GET", "/orders/*"}})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := s.registry.Enroll(pending.AgentID, "hash", pub, "host", "linux", "amd64", "inst-1")
	if err != nil {
		t.Fatal(err)
	}
	return s, agent, priv
}

func get(t *testing.T, s *Server, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

// A grant is an RFC 9068 access token that verifies with nothing but the
// published metadata and key set.
func TestGrantIsStandardAccessToken(t *testing.T) {
	s, agent, _ := oauthFixture(t)
	var meta map[string]any
	if err := json.Unmarshal(get(t, s, "/.well-known/oauth-authorization-server").Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if meta["issuer"] != "https://cp.test" || meta["jwks_uri"] != "https://cp.test/.well-known/jwks.json" {
		t.Fatalf("metadata = %v", meta)
	}
	var set jose.JWKS
	if err := json.Unmarshal(get(t, s, "/.well-known/jwks.json").Body.Bytes(), &set); err != nil || len(set.Keys) != 1 {
		t.Fatalf("jwks = %v %v", set, err)
	}
	token, _, _, err := s.minter.MintGrant(agent, "hash", nil, "sess-1", "HTTP:GET", "/orders/1", nil, "v1", "https://gw.test")
	if err != nil {
		t.Fatal(err)
	}
	j, err := jose.Parse(token)
	if err != nil {
		t.Fatal(err)
	}
	if j.HeaderString("typ") != "at+jwt" || j.HeaderString("alg") != "EdDSA" {
		t.Fatalf("header = %v", j.Header)
	}
	if _, err := j.VerifyWithSet(set); err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	_ = json.Unmarshal(j.Payload, &claims)
	for _, name := range []string{"iss", "sub", "aud", "exp", "iat", "jti", "client_id", "cnf", "act", "authorization_details", "status"} {
		if _, ok := claims[name]; !ok {
			t.Errorf("claim %s missing: %v", name, claims)
		}
	}
	if claims["aud"] != "https://gw.test" || claims["sub"] != "alice@corp.test" {
		t.Errorf("aud/sub = %v / %v", claims["aud"], claims["sub"])
	}
	for _, legacy := range []string{"action", "resource", "scopes", "presenter_key", "session_id", "app_id"} {
		if _, ok := claims[legacy]; ok {
			t.Errorf("non-standard top-level claim %s still present", legacy)
		}
	}
}

func TestStatusListMarksRevokedGrants(t *testing.T) {
	s, agent, _ := oauthFixture(t)
	_, _, keep, _ := s.minter.MintGrant(agent, "hash", nil, "sess-1", "HTTP:GET", "/orders/1", nil, "v1", "")
	token, _, revoke, _ := s.minter.MintGrant(agent, "hash", nil, "sess-1", "HTTP:GET", "/orders/2", nil, "v1", "")
	_ = keep
	s.minter.RevokeGrant(revoke, "test")
	claims, err := s.minter.Verify(token)
	if err == nil {
		t.Fatal("revoked grant verified")
	}
	j, _ := jose.Parse(token)
	var w jose.GrantToken
	_ = json.Unmarshal(j.Payload, &w)
	path := strings.TrimPrefix(w.Status.StatusList.URI, "https://cp.test")
	resp := get(t, s, path)
	if resp.Code != 200 || resp.Header().Get("Content-Type") != "application/statuslist+jwt" {
		t.Fatalf("status list: %d %s", resp.Code, resp.Body.String())
	}
	list, err := jose.Parse(resp.Body.String())
	if err != nil || list.Verify(ed25519.PublicKey(mustKey(t, s))) != nil {
		t.Fatalf("status list does not verify: %v", err)
	}
	var body struct {
		StatusList struct {
			Lst string `json:"lst"`
		} `json:"status_list"`
	}
	_ = json.Unmarshal(list.Payload, &body)
	raw, _ := base64.RawURLEncoding.DecodeString(body.StatusList.Lst)
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	bits, _ := io.ReadAll(zr)
	bit := func(i int) bool { return bits[i/8]&(1<<(i%8)) != 0 }
	if !bit(w.Status.StatusList.Idx) || bit(w.Status.StatusList.Idx-1) {
		t.Fatalf("status bits wrong: %08b (idx %d)", bits, w.Status.StatusList.Idx)
	}
	if get(t, s, "/oauth2/status/old-epoch").Code != 404 {
		t.Fatal("unknown epoch served")
	}
	_ = claims
}

func mustKey(t *testing.T, s *Server) []byte {
	t.Helper()
	pub, err := s.minter.JWKS().Keys[0].PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub.(ed25519.PublicKey)
}

func TestTokenExchangeIssuesDPoPBoundGrant(t *testing.T) {
	s, agent, priv := oauthFixture(t)
	if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: "sess-x", AppID: agent.AppID, InstanceID: agent.InstanceID, UserEmail: agent.OwnerEmail}); err != nil {
		t.Fatal(err)
	}
	cred, _, err := s.minter.MintWorkstationSession(agent, "hash")
	if err != nil {
		t.Fatal(err)
	}
	details := `[{"type":"urn:bap:operation:v1","actions":["HTTP:GET"],"identifier":"/orders/7","limits":{"max_uses":2}}]`
	exchange := func(proof string) *httptest.ResponseRecorder {
		form := url.Values{
			"grant_type": {types.RFC8693GrantTypeTokenExchange}, "subject_token": {cred},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:jwt"}, "resource": {"https://gw.test"},
			"authorization_details": {details}, "session_id": {"sess-x"},
		}
		r := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if proof != "" {
			r.Header.Set("DPoP", proof)
		}
		proveHost(t, r, priv, cred)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	if w := exchange(""); w.Code != http.StatusBadRequest {
		t.Fatalf("exchange without DPoP: %d %s", w.Code, w.Body.String())
	}
	_, other := testPresenterKey(t)
	wrong, _ := jose.NewDPoP(other, http.MethodPost, "https://cp.test/oauth2/token", "", time.Now())
	if w := exchange(wrong); w.Code != http.StatusBadRequest {
		t.Fatalf("exchange with another key: %d %s", w.Code, w.Body.String())
	}
	// A valid host credential and a valid proof by the host key buy nothing: grants belong to an
	// agent instance, never to the workstation key.
	hostProof, _ := jose.NewDPoP(priv, http.MethodPost, "https://cp.test/oauth2/token", "", time.Now())
	if w := exchange(hostProof); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "access_denied") {
		t.Fatalf("host-key exchange should be refused: %d %s", w.Code, w.Body.String())
	}

	pub, key := testPresenterKey(t)
	inst := testInstance(t, s, agent, pub, "")
	proof, _ := jose.NewDPoP(key, http.MethodPost, "https://cp.test/oauth2/token", "", time.Now())
	w := exchange(proof)
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK || out.TokenType != "DPoP" {
		t.Fatalf("instance exchange: %d %s", w.Code, w.Body.String())
	}
	claims, err := s.minter.Verify(out.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Instance != inst.ID || claims.CnfJKT != inst.JKT {
		t.Fatalf("grant is not bound to the instance: instance=%q jkt=%q", claims.Instance, claims.CnfJKT)
	}
	if w := exchange(proof); w.Code != http.StatusBadRequest {
		t.Fatalf("replayed token request proof: %d %s", w.Code, w.Body.String())
	}

	// Revoking the instance revokes what it was given and stops further grants.
	_, grants, err := s.instances.RevokeSubtree(inst.ID, "test")
	if err != nil || len(grants) != 1 || grants[0] != claims.GrantID {
		t.Fatalf("grant not recorded against the instance: %v %v", grants, err)
	}
	fresh, _ := jose.NewDPoP(key, http.MethodPost, "https://cp.test/oauth2/token", "", time.Now())
	if w := exchange(fresh); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "revoked") {
		t.Fatalf("revoked instance exchange: %d %s", w.Code, w.Body.String())
	}
}

func TestAuthZENEvaluation(t *testing.T) {
	s, agent, priv := oauthFixture(t)
	token, _, _, _ := s.minter.MintGrant(agent, "hash", nil, "sess-1", "HTTP:GET", "/orders/1", nil, "v1", "")
	eval := func(body map[string]any) map[string]any {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, "/access/v1/evaluation", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer oauth-admin")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	req := func(resource string, use bool, proof string) map[string]any {
		return map[string]any{
			"subject":  map[string]any{"type": "agent", "id": agent.SPIFFEID},
			"action":   map[string]any{"name": "HTTP:GET"},
			"resource": map[string]any{"type": "http", "id": resource},
			"context":  map[string]any{"access_token": token, "use": use, "dpop": proof, "htm": "POST", "htu": testUseHTU, "session_id": "sess-1"},
		}
	}
	if out := eval(req("/orders/1", false, "")); out["decision"] != true {
		t.Fatalf("check: %v", out)
	}
	if out := eval(req("/orders/2", false, "")); out["decision"] != false {
		t.Fatalf("other resource allowed: %v", out)
	}
	if out := eval(req("/orders/1", true, "")); out["decision"] != false {
		t.Fatalf("use without DPoP allowed: %v", out)
	}
	if out := eval(req("/orders/1", true, testDPoP(t, priv, token))); out["decision"] != true {
		t.Fatalf("use: %v", out)
	}
	if out := eval(req("/orders/1", true, testDPoP(t, priv, token))); out["decision"] != false {
		t.Fatalf("second use of a single-use grant allowed: %v", out)
	}
}
