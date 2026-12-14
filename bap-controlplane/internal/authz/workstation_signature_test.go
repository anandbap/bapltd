package authz

import (
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

const signatureTestSecret = "workstation-signature-test-secret-32b!"

func signatureTestAgent() *types.RegisteredAgent {
	return &types.RegisteredAgent{
		AgentID: "agent-pq", AppID: "app-pq", InstanceID: "host-pq", AgentName: "pq",
		PermittedScopes: []string{"cli:exec"},
	}
}

func signatureMinter(t *testing.T, alg string) *TokenMinter {
	t.Helper()
	tm := NewTokenMinter(signatureTestSecret, time.Minute)
	if err := tm.SetWorkstationSignature(alg); err != nil {
		t.Fatal(err)
	}
	return tm
}

func tokenHeader(t *testing.T, token string) (alg, kid string) {
	t.Helper()
	j, err := jose.Parse(token)
	if err != nil {
		t.Fatal(err)
	}
	return j.HeaderString("alg"), j.HeaderString("kid")
}

// Both kinds of credential verify under both settings, so turning the setting on
// or off logs nobody out.
func TestWorkstationCredentialsVerifyUnderEitherSetting(t *testing.T) {
	for _, mintAlg := range []string{jose.AlgEdDSA, jose.AlgMLDSA65} {
		token, _, err := signatureMinter(t, mintAlg).MintWorkstationSession(signatureTestAgent(), "")
		if err != nil {
			t.Fatal(err)
		}
		if alg, _ := tokenHeader(t, token); alg != mintAlg {
			t.Fatalf("minted %s, want %s", alg, mintAlg)
		}
		for _, verifyAlg := range []string{"", jose.AlgEdDSA, jose.AlgMLDSA65} {
			// A new minter is a restarted control plane with the same secret.
			claims, err := signatureMinter(t, verifyAlg).Verify(token)
			if err != nil {
				t.Fatalf("%s credential under %q: %v", mintAlg, verifyAlg, err)
			}
			if claims.TokenUse != "workstation" || claims.AgentID != "agent-pq" {
				t.Fatalf("claims = %+v", claims)
			}
		}
	}
}

func TestGrantsStayEdDSAAndTheWorkstationKeyIsNotPublished(t *testing.T) {
	tm := signatureMinter(t, jose.AlgMLDSA65)
	grant, _, _, err := tm.MintGrant(signatureTestAgent(), "", nil, "", "", "", nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if alg, kid := tokenHeader(t, grant); alg != jose.AlgEdDSA || kid != tm.KeyID() {
		t.Fatalf("grant signed with %s, kid %s", alg, kid)
	}
	if _, err := tm.Verify(grant); err != nil {
		t.Fatal(err)
	}
	set := tm.JWKS()
	if len(set.Keys) != 1 || set.Keys[0].Kty != "OKP" {
		t.Fatalf("published keys = %+v", set.Keys)
	}
}

func TestWorkstationKeyRefusals(t *testing.T) {
	tm := signatureMinter(t, jose.AlgMLDSA65)
	token, _, err := tm.MintWorkstationSession(signatureTestAgent(), "")
	if err != nil {
		t.Fatal(err)
	}
	j, err := jose.Parse(token)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	sign := func(key any, kid, use string) string {
		claims := map[string]any{
			"iss": tm.Issuer(), "sub": "agent-pq", "exp": time.Now().Add(time.Hour).Unix(), "jti": "forged",
			jose.BAPClaim: map[string]any{"token_use": use},
		}
		var out string
		var err error
		header := map[string]any{"typ": jose.TypAccessToken, "kid": kid}
		if key == nil {
			out, err = jose.SignJSON(tm.issuerKey, header, claims)
		} else {
			out, err = jose.SignJSON(tm.workstationKey, header, claims)
		}
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	// The key picked by kid decides the algorithm, in both directions.
	if _, err := tm.Verify(sign(nil, tm.workstationJWK.Kid, "workstation")); err == nil {
		t.Error("an EdDSA signature was accepted under the ML-DSA kid")
	}
	if _, err := tm.Verify(sign("pq", tm.KeyID(), "workstation")); err == nil {
		t.Error("an ML-DSA signature was accepted under the Ed25519 kid")
	}
	// The workstation key cannot mint execution authority.
	for _, use := range []string{"grant", ""} {
		_, err := tm.Verify(sign("pq", tm.workstationJWK.Kid, use))
		if err == nil || !strings.Contains(err.Error(), "only workstation credentials") {
			t.Errorf("token_use %q: %v", use, err)
		}
	}
	// Tampering with the payload breaks the signature.
	if j.HeaderString("alg") != jose.AlgMLDSA65 {
		t.Fatalf("alg = %s", j.HeaderString("alg"))
	}
	if _, err := tm.Verify(parts[0] + "." + parts[1] + "A." + parts[2]); err == nil {
		t.Error("a changed credential was accepted")
	}
	// Another control plane's secret gives another key.
	if _, err := NewTokenMinter("another-workstation-secret-of-32-bytes!", time.Minute).Verify(token); err == nil {
		t.Error("a credential of another issuer was accepted")
	}
}

func TestSetWorkstationSignatureRefusesUnknownValues(t *testing.T) {
	tm := NewTokenMinter(signatureTestSecret, time.Minute)
	for _, alg := range []string{"ml-dsa-65", "ML-DSA-44", "HS256", "none"} {
		if err := tm.SetWorkstationSignature(alg); err == nil {
			t.Errorf("%q accepted", alg)
		}
	}
	if tm.WorkstationSignature() != jose.AlgEdDSA {
		t.Fatalf("default = %s", tm.WorkstationSignature())
	}
	tm.workstationKey = nil
	if err := tm.SetWorkstationSignature(jose.AlgMLDSA65); err == nil {
		t.Error("ML-DSA-65 accepted without a key")
	}
}
