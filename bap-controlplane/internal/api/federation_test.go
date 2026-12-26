package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/svid"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

func TestInstanceSVIDIssue(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("admin-secret-test", false)
	hostToken, _ := enroll(t, s, "workstation", "wkstn-1", "asset")

	pub, instKey, _ := ed25519.GenerateKey(rand.Reader)
	regProof, err := jose.NewDPoP(instKey, http.MethodPost, s.minter.Issuer()+"/api/v1/instances/register", hostToken, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	approveProgram(t, s, "codex", "fp-codex")
	regBody, _ := json.Marshal(map[string]any{
		"fingerprint": "fp-codex",
		"definition":  "codex",
		"public_key":  base64.StdEncoding.EncodeToString(pub),
		"proof":       regProof,
	})
	regReq := httptest.NewRequest(http.MethodPost, "/api/v1/instances/register", bytes.NewReader(regBody))
	regReq.Header.Set("Authorization", "Bearer "+hostToken)
	regW := httptest.NewRecorder()
	s.Handler().ServeHTTP(regW, regReq)
	if regW.Code != http.StatusOK {
		t.Fatalf("register instance: %d %s", regW.Code, regW.Body.String())
	}
	var regOut struct {
		InstanceID string `json:"instance_id"`
	}
	if err := json.Unmarshal(regW.Body.Bytes(), &regOut); err != nil {
		t.Fatal(err)
	}
	instID := regOut.InstanceID

	dpop, err := jose.NewDPoP(instKey, http.MethodPost, s.minter.Issuer()+"/api/v1/svid/jwt", hostToken, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	svidBody, _ := json.Marshal(map[string]any{
		"audience":    []string{"https://bedrock-proxy.internal"},
		"alg":         "ES256",
		"instance_id": instID,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/svid/jwt", bytes.NewReader(svidBody))
	req.Header.Set("Authorization", "Bearer "+hostToken)
	req.Header.Set("DPoP", dpop)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var out struct {
		SVID       string `json:"svid"`
		SPIFFEID   string `json:"spiffe_id"`
		InstanceID string `json:"instance_id"`
		Assurance  string `json:"assurance"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.SPIFFEID != instID || out.InstanceID != instID {
		t.Fatalf("expected instance SPIFFE ID %q, got %q", instID, out.SPIFFEID)
	}
	claims, err := svid.Verify(out.SVID, s.minter.SVID().Bundle(), "https://bedrock-proxy.internal", "bap.internal", time.Now())
	if err != nil {
		t.Fatalf("instance SVID failed verification: %v", err)
	}
	if claims.Sub != instID {
		t.Fatalf("verified sub = %q, want %q", claims.Sub, instID)
	}

	// Wrong instance key must be rejected.
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	badDPoP, _ := jose.NewDPoP(otherKey, http.MethodPost, s.minter.Issuer()+"/api/v1/svid/jwt", hostToken, time.Now())
	badReq := httptest.NewRequest(http.MethodPost, "/api/v1/svid/jwt", bytes.NewReader(svidBody))
	badReq.Header.Set("Authorization", "Bearer "+hostToken)
	badReq.Header.Set("DPoP", badDPoP)
	badW := httptest.NewRecorder()
	s.Handler().ServeHTTP(badW, badReq)
	if badW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong instance key, got %d: %s", badW.Code, badW.Body.String())
	}
}

// A JWT-SVID is not bound to a key, so it stays with the first key that presents it: a stolen copy
// gets nothing.
func TestFederatedSVIDIsBoundToItsFirstKey(t *testing.T) {
	const id = "spiffe://corp.test/worker"
	sign, key := workloadKey(t)
	key.Use = svid.KeyUse
	t.Setenv("BAP_SPIFFE_GRANT_IDS", id)
	s := durableFixture(t, t.TempDir())
	approveFederated(t, s, id)
	s.SetFederatedBundles(map[string]jose.JWKS{"corp.test": {Keys: []jose.JWK{key}}})
	first := sign(id, s.minter.Issuer())
	owner, thief := proofKey(t), proofKey(t)

	want := func(step, token string, key ed25519.PrivateKey, code int) {
		t.Helper()
		if w := exchangeAs(t, s, token, key, ordersRead, ""); w.Code != code {
			t.Fatalf("%s: got %d, want %d: %s", step, w.Code, code, w.Body.String())
		}
	}
	want("first use", first, owner, http.StatusOK)
	want("same key again", first, owner, http.StatusOK)
	want("another key", first, thief, http.StatusUnauthorized)
	want("another key again", first, thief, http.StatusUnauthorized)
}

// Being listed lets a workload ask. It gets grants only once an admin has approved it.
func TestAListedFederatedWorkloadStillNeedsApproval(t *testing.T) {
	const id = "spiffe://corp.test/worker"
	sign, key := workloadKey(t)
	key.Use = svid.KeyUse
	t.Setenv("BAP_SPIFFE_GRANT_IDS", id)
	s := durableFixture(t, t.TempDir())
	s.SetFederatedBundles(map[string]jose.JWKS{"corp.test": {Keys: []jose.JWK{key}}})
	token, owner := sign(id, s.minter.Issuer()), proofKey(t)

	if w := exchangeAs(t, s, token, owner, ordersRead, ""); w.Code != http.StatusForbidden {
		t.Fatalf("unapproved: %d %s", w.Code, w.Body.String())
	} else if w.Header().Get("X-BAP-Durability") != "committed" {
		t.Fatal("the request an admin has to approve was not saved")
	}
	waiting := s.policyStore.AgentApprovals()
	if len(waiting) != 1 || waiting[0].Status != "pending" || waiting[0].Program != id {
		t.Fatalf("requests: %+v", waiting)
	}
	if _, err := s.policyStore.DecideAgentApproval(waiting[0].ID, "approve", 1, "", true); err != nil {
		t.Fatal(err)
	}
	if w := exchangeAs(t, s, token, owner, ordersRead, ""); w.Code != http.StatusOK {
		t.Fatalf("approved: %d %s", w.Code, w.Body.String())
	}
}

// A token first shown by a key that is already known is bound to it as well.
func TestFederatedSVIDRenewedByAKnownKeyIsBoundToo(t *testing.T) {
	const id = "spiffe://corp.test/worker"
	sign, key := workloadKey(t)
	key.Use = svid.KeyUse
	t.Setenv("BAP_SPIFFE_GRANT_IDS", id)
	s := durableFixture(t, t.TempDir())
	approveFederated(t, s, id)
	s.SetFederatedBundles(map[string]jose.JWKS{"corp.test": {Keys: []jose.JWK{key}}})
	owner := proofKey(t)
	first := sign(id, s.minter.Issuer())
	time.Sleep(1100 * time.Millisecond) // a later iat, so the signed part differs
	second := sign(id, s.minter.Issuer())

	for _, token := range []string{first, second} {
		if w := exchangeAs(t, s, token, owner, ordersRead, ""); w.Code != http.StatusOK {
			t.Fatalf("got %d: %s", w.Code, w.Body.String())
		}
	}
	if w := exchangeAs(t, s, second, proofKey(t), ordersRead, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("a stolen renewal got %d: %s", w.Code, w.Body.String())
	}
}

// A federated grant names one action on one resource, and nothing wider.
func TestFederatedExchangeNamesItsOperation(t *testing.T) {
	const id = "spiffe://corp.test/worker"
	sign, key := workloadKey(t)
	key.Use = svid.KeyUse
	t.Setenv("BAP_SPIFFE_GRANT_IDS", id)
	s := durableFixture(t, t.TempDir())
	approveFederated(t, s, id)
	s.SetFederatedBundles(map[string]jose.JWKS{"corp.test": {Keys: []jose.JWK{key}}})
	detail := func(action, identifier string) string {
		return `[{"type":"urn:bap:operation:v1","actions":["` + action + `"],"identifier":"` + identifier + `"}]`
	}

	for name, details := range map[string]string{
		"no action":       `[{"type":"urn:bap:operation:v1","identifier":"/orders/1"}]`,
		"no identifier":   detail("orders:read", ""),
		"any action":      detail("*", "/orders/1"),
		"any identifier":  detail("orders:read", "*"),
		"root identifier": detail("orders:read", "/*"),
	} {
		if w := exchangeAs(t, s, sign(id, s.minter.Issuer()), proofKey(t), details, ""); w.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d: %s", name, w.Code, w.Body.String())
		}
	}

	w := exchangeAs(t, s, sign(id, s.minter.Issuer()), proofKey(t), ordersRead, "*")
	if w.Code != http.StatusOK {
		t.Fatalf("got %d: %s", w.Code, w.Body.String())
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	claims, err := s.minter.Verify(out.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims.Scopes) != 1 || claims.Scopes[0] != "orders:read" {
		t.Fatalf("scopes = %v, want only orders:read", claims.Scopes)
	}
}

func TestFederatedSPIRETokenExchange(t *testing.T) {
	t.Setenv("BAP_SPIFFE_GRANT_IDS", "spiffe://spire.corp.internal/ns/prod/sa/payments-worker")
	s := durableFixture(t, t.TempDir())
	approveFederated(t, s, "spiffe://spire.corp.internal/ns/prod/sa/payments-worker")

	// Simulate an external SPIRE server keypair for trust domain "spire.corp.internal".
	spireIssuer, err := svid.NewIssuer("external-spire-server-signing-secret-32b")
	if err != nil {
		t.Fatal(err)
	}
	spireBundle := spireIssuer.Bundle()
	s.SetFederatedBundles(map[string]jose.JWKS{
		"spire.corp.internal": spireBundle,
	})
	// Sign a SPIRE-style workload JWT-SVID (e.g. /ns/prod/sa/payments-worker) with the ES256 key
	// from the external SPIRE issuer.
	esKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	esJWK, _ := jose.PublicJWK(&esKey.PublicKey)
	esJWK.Use = svid.KeyUse
	s.SetFederatedBundles(map[string]jose.JWKS{
		"spire.corp.internal": {Keys: []jose.JWK{esJWK}},
	})
	now := time.Now()
	workloadSVID, err := jose.SignJSON(esKey, map[string]any{"typ": "JWT", "kid": esJWK.Kid}, svid.Claims{
		Sub: "spiffe://spire.corp.internal/ns/prod/sa/payments-worker",
		Aud: []string{s.minter.Issuer()},
		Iat: now.Unix(),
		Exp: now.Add(5 * time.Minute).Unix(),
		Jti: "spire-jti-001",
	})
	if err != nil {
		t.Fatal(err)
	}

	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	dpop, err := jose.NewDPoP(clientKey, http.MethodPost, s.minter.Issuer()+"/oauth2/token", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}

	form := url.Values{
		"grant_type":            {types.RFC8693GrantTypeTokenExchange},
		"subject_token":         {workloadSVID},
		"subject_token_type":    {tokenTypeJWT},
		"resource":              {"urn:bap:gateway"},
		"authorization_details": {`[{"type":"urn:bap:operation:v1","actions":["orders:read"],"identifier":"/orders/1"}]`},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", dpop)

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for federated SPIRE exchange, got %d: %s", w.Code, w.Body.String())
	}
	var out struct {
		AccessToken string `json:"access_token"`
		SPIFFEID    string `json:"spiffe_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.SPIFFEID != "spiffe://spire.corp.internal/ns/prod/sa/payments-worker" {
		t.Fatalf("unexpected spiffe_id: %q", out.SPIFFEID)
	}
	claims, err := s.minter.Verify(out.AccessToken)
	if err != nil {
		t.Fatalf("exchanged BAP grant failed verification: %v", err)
	}
	inst, ok := s.instances.Get(claims.Instance)
	if !ok || len(inst.Grants) != 1 || inst.Grants[0] != claims.GrantID {
		t.Fatalf("the grant is not held by an instance that can be revoked: %q", claims.Instance)
	}

	// Revoking that instance stops the same key from getting another grant.
	if _, _, err := s.instances.RevokeSubtree(inst.ID, "test"); err != nil {
		t.Fatal(err)
	}
	again, err := jose.NewDPoP(clientKey, http.MethodPost, s.minter.Issuer()+"/oauth2/token", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", again)
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("a revoked federated workload got %d: %s", w.Code, w.Body.String())
	}
}
