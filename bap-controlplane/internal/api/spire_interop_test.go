package api

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

// TestSPIREInterop exchanges JWT-SVIDs issued by a real SPIRE server. perf/spire/run.sh
// starts SPIRE and sets the environment; BAP_REQUIRE_SPIRE=1 turns a missing SPIRE into a
// failure so that CI cannot pass by skipping.
func TestSPIREInterop(t *testing.T) {
	const wantID = "spiffe://spire.test/ns/ci/sa/payments-worker"
	token := os.Getenv("BAP_SPIRE_SVID")
	otherAudience := os.Getenv("BAP_SPIRE_SVID_OTHER_AUDIENCE")
	bundles := os.Getenv("BAP_FEDERATED_SPIFFE_BUNDLES")
	if token == "" || otherAudience == "" || bundles == "" {
		if os.Getenv("BAP_REQUIRE_SPIRE") == "1" {
			t.Fatal("BAP_REQUIRE_SPIRE=1 but no SPIRE SVIDs and bundle were provided")
		}
		t.Skip("no SPIRE; run perf/spire/run.sh")
	}

	exchange := func(t *testing.T, s *Server, subject string, key ed25519.PrivateKey) *httptest.ResponseRecorder {
		t.Helper()
		dpop, err := jose.NewDPoP(key, http.MethodPost, s.minter.Issuer()+"/oauth2/token", "", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		form := url.Values{
			"grant_type":            {types.RFC8693GrantTypeTokenExchange},
			"subject_token":         {subject},
			"subject_token_type":    {tokenTypeJWT},
			"resource":              {"urn:bap:gateway"},
			"authorization_details": {`[{"type":"urn:bap:operation:v1","actions":["orders:read"],"identifier":"/orders/1"}]`},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", dpop)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		return w
	}
	newKey := func(t *testing.T) ed25519.PrivateKey {
		t.Helper()
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	rejected := func(t *testing.T, w *httptest.ResponseRecorder, reason string) {
		t.Helper()
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), reason) {
			t.Fatalf("want 401 mentioning %q, got %d: %s", reason, w.Code, w.Body.String())
		}
	}

	t.Run("accepted until its instance is revoked", func(t *testing.T) {
		t.Setenv("BAP_SPIFFE_GRANT_IDS", wantID)
		s, key := durableFixture(t, t.TempDir()), newKey(t)
		approveFederated(t, s, wantID)
		w := exchange(t, s, token, key)
		if w.Code != http.StatusOK {
			t.Fatalf("got %d: %s", w.Code, w.Body.String())
		}
		var out struct {
			AccessToken string `json:"access_token"`
			SPIFFEID    string `json:"spiffe_id"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.SPIFFEID != wantID {
			t.Fatalf("spiffe_id = %q, want %q", out.SPIFFEID, wantID)
		}
		claims, err := s.minter.Verify(out.AccessToken)
		if err != nil {
			t.Fatalf("grant failed verification: %v", err)
		}
		if _, _, err := s.instances.RevokeSubtree(claims.Instance, "test"); err != nil {
			t.Fatal(err)
		}
		if again := exchange(t, s, token, key); again.Code != http.StatusForbidden {
			t.Fatalf("revoked workload got %d: %s", again.Code, again.Body.String())
		}
	})

	t.Run("another audience", func(t *testing.T) {
		rejected(t, exchange(t, setupTestServer(), otherAudience, newKey(t)), "audience")
	})

	// The real token's header and claims under a key SPIRE never published.
	t.Run("forged signature", func(t *testing.T) {
		real, err := jose.Parse(token)
		if err != nil {
			t.Fatal(err)
		}
		forger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		forged, err := jose.SignJSON(forger, map[string]any{"typ": "JWT", "kid": real.HeaderString("kid")}, json.RawMessage(real.Payload))
		if err != nil {
			t.Fatal(err)
		}
		rejected(t, exchange(t, setupTestServer(), forged, newKey(t)), "federated JWT-SVID rejected")
	})

	t.Run("trust domain not configured", func(t *testing.T) {
		t.Setenv("BAP_FEDERATED_SPIFFE_BUNDLES", "")
		rejected(t, exchange(t, setupTestServer(), token, newKey(t)), "workstation enrollment credential")
	})
}
