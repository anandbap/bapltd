package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/svid"
	"bap-controlplane/pkg/jose"
)

func TestASPIREIdentityAttestsAnInstanceOnce(t *testing.T) {
	const spiffeID = "spiffe://corp.test/ns/prod/sa/billing"
	t.Setenv("BAP_SPIRE_AGENTS", `{"`+spiffeID+`":"billing"}`)
	s := durableFixture(t, t.TempDir())
	spire, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk, _ := jose.PublicJWK(&spire.PublicKey)
	jwk.Use = svid.KeyUse
	s.SetFederatedBundles(map[string]jose.JWKS{"corp.test": {Keys: []jose.JWK{jwk}}})
	hostToken, _ := enroll(t, s, "workstation", "node-1", "asset")

	document := func(audience, jti string) string {
		now := time.Now()
		token, err := jose.SignJSON(spire, map[string]any{"typ": "JWT", "kid": jwk.Kid}, svid.Claims{
			Sub: spiffeID, Aud: []string{audience}, Iat: now.Unix(), Exp: now.Add(5 * time.Minute).Unix(), Jti: jti})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	register := func(definition, svidToken string) (int, instances.Instance) {
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		proof, err := jose.NewDPoP(key, http.MethodPost, s.minter.Issuer()+"/api/v1/instances/register", hostToken, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]any{"fingerprint": "fp-" + definition, "definition": definition, "public_key": base64.StdEncoding.EncodeToString(pub), "proof": proof, "assurance_claim": "attested"}
		if svidToken != "" {
			body["spire_jwt_svid"] = svidToken
		}
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, "/api/v1/instances/register", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+hostToken)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		var in instances.Instance
		_ = json.Unmarshal(w.Body.Bytes(), &in)
		return w.Code, in
	}

	// Both are approved, so what is refused below is refused for the document.
	approveProgram(t, s, "billing", "fp-billing")
	approveProgram(t, s, "payroll", "fp-payroll")

	// Claiming to be attested changes nothing without the document.
	if code, in := register("billing", ""); code != http.StatusOK || in.Assurance == instances.AssuranceAttested {
		t.Fatalf("no document: %d %s", code, in.Assurance)
	}
	good := document(s.minter.Issuer(), "one")
	if code, in := register("billing", good); code != http.StatusOK || in.Assurance != instances.AssuranceAttested || in.AttestedBy != spiffeID {
		t.Fatalf("attested: %d %+v", code, in)
	}
	for name, try := range map[string][2]string{
		"used twice":                            {"billing", good},
		"another agent":                         {"payroll", document(s.minter.Issuer(), "two")},
		"another audience":                      {"billing", document("https://elsewhere.test", "three")},
		"a damaged document":                    {"billing", good[:len(good)-4] + "AAAA"},
		"the same document, signed another way": {"billing", otherSignature(good)},
	} {
		if code, _ := register(try[0], try[1]); code != http.StatusForbidden {
			t.Errorf("%s: %d", name, code)
		}
	}
}

// otherSignature returns the token with (r, n-s) in place of (r, s), which verifies just as well.
func otherSignature(token string) string {
	cut := strings.LastIndexByte(token, '.')
	sig, _ := base64.RawURLEncoding.DecodeString(token[cut+1:])
	s := new(big.Int).Sub(elliptic.P256().Params().N, new(big.Int).SetBytes(sig[32:]))
	s.FillBytes(sig[32:])
	return token[:cut+1] + base64.RawURLEncoding.EncodeToString(sig)
}
