package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"bap-controlplane/pkg/jose"
)

const identityPath = "/api/v1/instances/identity"

func identityBody(id string) map[string]any {
	return map[string]any{"instance_id": id, "session_id": "sess-x", "audience": "urn:bap:gateway:orders", "binary_hash": "hash"}
}

func TestAnIdentityTokenIsBoundToTheInstanceKeyAndPermitsNothing(t *testing.T) {
	s, _, cred, hostKey, inst, key := instanceFixture(t)
	w := instanceCall(t, s, identityPath, cred, hostKey, key, identityBody(inst.ID))
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	j, err := jose.Parse(out.Token)
	if err != nil || j.HeaderString("typ") != jose.TypIdentity {
		t.Fatal(err)
	}
	var claims map[string]any
	_ = json.Unmarshal(j.Payload, &claims)
	if cnf, _ := claims["cnf"].(map[string]any); cnf["jkt"] != inst.JKT {
		t.Fatalf("%v", claims)
	}
	if claims["scope"] != nil || claims["authorization_details"] != nil {
		t.Fatalf("an identity token carries permission: %v", claims)
	}
	if _, err := s.minter.Verify(out.Token); err == nil {
		t.Fatal("an identity token verified as a grant")
	}
	if _, err := s.minter.VerifyIdentity(out.Token); err != nil {
		t.Fatal(err)
	}
}

func TestOnlyTheInstanceItselfGetsItsIdentityToken(t *testing.T) {
	s, _, cred, hostKey, inst, key := instanceFixture(t)
	_, other := testPresenterKey(t)
	if w := instanceCall(t, s, identityPath, cred, hostKey, other, identityBody(inst.ID)); w.Code != http.StatusUnauthorized {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if _, _, err := s.instances.RevokeSubtree(inst.ID, "stopped"); err != nil {
		t.Fatal(err)
	}
	if w := instanceCall(t, s, identityPath, cred, hostKey, key, identityBody(inst.ID)); w.Code != http.StatusForbidden {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
