package authz

import (
	"testing"
	"time"

	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

func TestMLDSAGrants(t *testing.T) {
	tm := NewTokenMinter("grant-signature-test", time.Minute)
	if tm.GrantSignature() != jose.AlgEdDSA {
		t.Fatalf("default = %s", tm.GrantSignature())
	}
	if len(tm.JWKS().Keys) != 1 || tm.JWKS().Keys[0].Kty != "OKP" {
		t.Fatalf("the ML-DSA key is published before it is turned on: %+v", tm.JWKS())
	}
	if err := tm.SetGrantSignature(jose.AlgMLDSA65); err != nil {
		t.Fatal(err)
	}
	agent := &types.RegisteredAgent{AgentID: "a", AppID: "app", AgentName: "a", PermittedScopes: []string{"*"}}
	grant, _, id, err := tm.MintWithDetails(agent, "hash", nil, "", "HTTP:GET", "/orders/1", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if alg, kid := tokenHeader(t, grant); alg != jose.AlgMLDSA65 || kid != tm.KeyID() {
		t.Fatalf("grant signed with %s by %s", alg, kid)
	}

	// What a resource server does: published keys only.
	j, err := jose.Parse(grant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.VerifyWithSet(tm.JWKS()); err != nil {
		t.Fatalf("grant does not verify with the published keys: %v", err)
	}
	status, err := tm.StatusListToken(tm.AuthorityEpoch(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if alg, _ := tokenHeader(t, status); alg != jose.AlgMLDSA65 {
		t.Fatalf("status list signed with %s", alg)
	}

	// Delegation and revocation work as they do with Ed25519.
	child, _, _, _, err := tm.DelegateAttenuatedChild(grant, agent, nil, "", "", "", nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if alg, _ := tokenHeader(t, child); alg != jose.AlgMLDSA65 {
		t.Fatalf("child grant signed with %s", alg)
	}
	tm.RevokeGrant(id, "test")
	if _, err := tm.Verify(child); err == nil {
		t.Fatal("child survived revocation of its parent")
	}

	// Someone who can break Ed25519 has this key. It must not be able to make a grant.
	claims := GrantClaims{TokenUse: "grant", GrantID: "forged", Sub: "a", Iss: tm.Issuer(),
		AuthorityEpoch: tm.AuthorityEpoch(), Exp: time.Now().Add(time.Minute).Unix()}
	forged, err := jose.SignJSON(tm.issuerKey, map[string]any{"typ": jose.TypAccessToken, "kid": tm.publicJWK.Kid}, claims.wire())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.Verify(forged); err == nil {
		t.Fatal("an Ed25519 grant was accepted while grants are ML-DSA")
	}
	claims.TokenUse = "workstation"
	wrong, err := jose.SignJSON(tm.grantKeyPQ, map[string]any{"typ": jose.TypAccessToken, "kid": tm.grantJWKPQ.Kid}, claims.wire())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.Verify(wrong); err == nil {
		t.Fatal("the grant key signed a workstation credential")
	}

	// Ed25519 workstation credentials keep working.
	cred, _, err := tm.MintWorkstationSession(agent, "hash")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.Verify(cred); err != nil {
		t.Fatalf("turning on ML-DSA grants broke workstation credentials: %v", err)
	}
}

func TestSetGrantSignatureRefusesUnknownValues(t *testing.T) {
	tm := NewTokenMinter("x", time.Minute)
	for _, alg := range []string{"ml-dsa-65", "HS256", "none"} {
		if err := tm.SetGrantSignature(alg); err == nil {
			t.Errorf("%q accepted", alg)
		}
	}
	tm.grantKeyPQ = nil
	if err := tm.SetGrantSignature(jose.AlgMLDSA65); err == nil {
		t.Error("ML-DSA-65 accepted without a key")
	}
}
