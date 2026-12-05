package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/types"
)

func TestDegradedWriteApprovalEndToEnd(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	t.Setenv("BAP_GATEWAY_TOKEN", "gw-secret-e2e")
	t.Setenv("BAP_ENFORCE_DEGRADED_WRITE_APPROVAL", "true")

	// Mock OIDC IdP supporting discovery, JWKS (Ed25519), and token exchange.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var idpURL string
	var currentEmail = "requester@company.internal"
	currentRoles, currentAMR := []string{"write-approver"}, []string{"pwd", "mfa"}
	var lastNonce string
	t.Setenv("BAP_OIDC_APPROVER_ROLE", "write-approver")
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"authorization_endpoint": idpURL + "/authorize",
				"token_endpoint":         idpURL + "/token",
				"jwks_uri":               idpURL + "/jwks.json",
			})
		case "/jwks.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{
					"kty": "OKP",
					"kid": "k1",
					"crv": "Ed25519",
					"x":   base64.RawURLEncoding.EncodeToString(pub),
				}},
			})
		case "/token":
			now := time.Now().UTC().Unix()
			hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","kid":"k1"}`))
			payBytes, _ := json.Marshal(map[string]any{
				"iss":       idpURL,
				"aud":       "bap-cp-client",
				"exp":       now + 300,
				"iat":       now,
				"auth_time": now,
				"nonce":     lastNonce,
				"email":     currentEmail,
				"roles":     currentRoles,
				"amr":       currentAMR,
			})
			pay := base64.RawURLEncoding.EncodeToString(payBytes)
			sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(hdr+"."+pay)))
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": hdr + "." + pay + "." + sig})
		}
	}))
	defer idp.Close()
	idpURL = idp.URL
	s.SetOIDCConfig(types.OIDCConfig{Enabled: true, Provider: "entra", IssuerURL: idpURL, ClientID: "bap-cp-client"})

	pre, err := s.registry.PreRegister(types.PreRegisterRequest{
		AppID:           "claude-code",
		OwnerEmail:      "requester@company.internal",
		AgentName:       "degraded-agent",
		PermittedScopes: []string{"api:write"},
	})
	if err != nil {
		t.Fatal(err)
	}
	presenterKey, presenterPrivate := testPresenterKey(t)
	agent, err := s.registry.Enroll(pre.AgentID, "hash", presenterKey, "ws-1", "linux", "amd64", "ws-1")
	if err != nil {
		t.Fatal(err)
	}
	token, _, _, err := s.minter.MintWithDetails(agent, "hash", nil, "sess-1", "issue.write", "/api/issues/1", nil, "v1")
	if err != nil {
		t.Fatal(err)
	}
	digestA := "sha256:" + strings.Repeat("a1", 32)
	digestB := "sha256:" + strings.Repeat("b2", 32)

	consume := func(digest string) *httptest.ResponseRecorder {
		return call(s, http.MethodPost, "/api/v1/grants/consume", map[string]string{
			"token":           token,
			"action":          "issue.write",
			"resource":        "/api/issues/1",
			"session_id":      "sess-1",
			"request_digest":  digest,
			"presenter_proof": testPresenterProof(t, presenterPrivate, token, "ws-1", "issue.write", "/api/issues/1", "sess-1", digest),
		}, map[string]string{"X-BAP-Gateway-Token": "gw-secret-e2e"})
	}

	// 1. Unapproved degraded write is refused without burning the grant.
	w := consume(digestA)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unapproved write, got %d: %s", w.Code, w.Body.String())
	}
	var denyBody map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &denyBody)
	waID := denyBody["write_approval_id"]
	if waID == "" {
		t.Fatalf("expected write_approval_id in refusal: %s", w.Body.String())
	}

	signInApprover := func(email string) *http.Cookie {
		currentEmail = email
		startW := call(s, http.MethodGet, "/api/v1/write-approvals/auth/start", nil, nil)
		if startW.Code != http.StatusFound {
			t.Fatalf("auth start = %d: %s", startW.Code, startW.Body.String())
		}
		loc, _ := url.Parse(startW.Header().Get("Location"))
		state := loc.Query().Get("state")
		lastNonce = loc.Query().Get("nonce")
		callback := "/api/v1/write-approvals/auth/callback?code=authcode&state=" + url.QueryEscape(state)
		if foreign := call(s, http.MethodGet, callback, nil, nil); foreign.Code != http.StatusForbidden {
			t.Fatalf("callback from another browser = %d, want 403", foreign.Code)
		}
		browser := map[string]string{"Cookie": approverStateCookie + "=" + state}
		cbW := call(s, http.MethodGet, callback, nil, browser)
		if cbW.Code != http.StatusSeeOther {
			t.Fatalf("auth callback = %d: %s", cbW.Code, cbW.Body.String())
		}
		for _, c := range cbW.Result().Cookies() {
			if c.Name == approverCookieName {
				return c
			}
		}
		t.Fatal("missing approver session cookie")
		return nil
	}

	// A signed-in person without the role or without multi-factor cannot become an approver.
	signInStatus := func() int {
		start := call(s, http.MethodGet, "/api/v1/write-approvals/auth/start", nil, nil)
		loc, _ := url.Parse(start.Header().Get("Location"))
		state := loc.Query().Get("state")
		lastNonce = loc.Query().Get("nonce")
		return call(s, http.MethodGet, "/api/v1/write-approvals/auth/callback?code=authcode&state="+url.QueryEscape(state), nil,
			map[string]string{"Cookie": approverStateCookie + "=" + state}).Code
	}
	currentRoles = []string{"developers"}
	if code := signInStatus(); code != http.StatusForbidden {
		t.Fatalf("sign-in without the approver role = %d, want 403", code)
	}
	currentRoles, currentAMR = []string{"write-approver"}, []string{"pwd"}
	if code := signInStatus(); code != http.StatusForbidden {
		t.Fatalf("sign-in without multi-factor = %d, want 403", code)
	}
	currentAMR = []string{"pwd", "mfa"}

	// 2. Self-approval is refused under default other_person policy.
	selfCookie := signInApprover("requester@company.internal")
	selfReq := httptest.NewRequest(http.MethodPost, "/api/v1/write-approvals/"+waID+"/decide", strings.NewReader(`{"approve":true}`))
	selfReq.RemoteAddr = "127.0.0.1:1234"
	selfReq.AddCookie(selfCookie)
	selfW := httptest.NewRecorder()
	s.Handler().ServeHTTP(selfW, selfReq)
	if selfW.Code != http.StatusForbidden {
		t.Fatalf("expected self-approval to be refused, got %d: %s", selfW.Code, selfW.Body.String())
	}

	// 3. Another signed-in person approves the exact write.
	peerCookie := signInApprover("approver@company.internal")
	peerReq := httptest.NewRequest(http.MethodPost, "/api/v1/write-approvals/"+waID+"/decide", strings.NewReader(`{"approve":true}`))
	peerReq.RemoteAddr = "127.0.0.1:1234"
	peerReq.AddCookie(peerCookie)
	peerW := httptest.NewRecorder()
	s.Handler().ServeHTTP(peerW, peerReq)
	if peerW.Code != http.StatusOK {
		t.Fatalf("expected peer approval to succeed, got %d: %s", peerW.Code, peerW.Body.String())
	}

	// 4. Changed body (digestB) must still be refused and must NOT consume the approval or grant.
	if wChanged := consume(digestB); wChanged.Code != http.StatusForbidden {
		t.Fatalf("expected changed digest to be refused, got %d", wChanged.Code)
	}

	// 5. Exact approved write succeeds once.
	if wOK := consume(digestA); wOK.Code != http.StatusOK {
		t.Fatalf("expected approved write to succeed, got %d: %s", wOK.Code, wOK.Body.String())
	}

	// 6. Replay of the same write is refused.
	if wReplay := consume(digestA); wReplay.Code != http.StatusForbidden {
		t.Fatalf("expected replay to be refused, got %d", wReplay.Code)
	}
}
