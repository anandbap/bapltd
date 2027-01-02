package api

// Proof of what program identity already rests on. The other rows of the plan are
// proven by TestAProgramGetsAnIdentityOnlyOnceAnAdminApprovesIt (unapproved and
// changed code) and TestASubagentCannotNameItselfIntoAnotherTypesAccess.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

// instanceFixture is an enrolled host with one live session and one instance on it.
func instanceFixture(t *testing.T) (*Server, *types.RegisteredAgent, string, ed25519.PrivateKey, *instances.Instance, ed25519.PrivateKey) {
	t.Helper()
	s, agent, hostKey := oauthFixture(t)
	if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: "sess-x", AppID: agent.AppID, InstanceID: agent.InstanceID, UserEmail: agent.OwnerEmail}); err != nil {
		t.Fatal(err)
	}
	cred, _, err := s.minter.MintWorkstationSession(agent, "hash")
	if err != nil {
		t.Fatal(err)
	}
	pub, key := testPresenterKey(t)
	return s, agent, cred, hostKey, testInstance(t, s, agent, pub, ""), key
}

// instanceCall posts to an instance route as the host, with a proof from signer.
func instanceCall(t *testing.T, s *Server, path, cred string, hostKey, signer ed25519.PrivateKey, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	r.Header.Set("Authorization", "Bearer "+cred)
	proof, err := jose.NewDPoP(signer, http.MethodPost, s.minter.Issuer()+path, cred, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("DPoP", proof)
	proveHost(t, r, hostKey, cred)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func grantBody(id string) map[string]any {
	return map[string]any{"instance_id": id, "session_id": "sess-x", "action": "HTTP:GET", "resource": "/orders/7", "binary_hash": "hash"}
}

func TestAGrantNeedsTheInstancesOwnKey(t *testing.T) {
	s, _, cred, hostKey, inst, key := instanceFixture(t)
	_, other := testPresenterKey(t)
	if w := instanceCall(t, s, "/api/v1/instances/grants", cred, hostKey, other, grantBody(inst.ID)); w.Code != http.StatusUnauthorized {
		t.Fatalf("another key got a grant: %d %s", w.Code, w.Body.String())
	}
	if w := instanceCall(t, s, "/api/v1/instances/grants", cred, hostKey, key, grantBody(inst.ID)); w.Code != http.StatusOK {
		t.Fatalf("its own key was refused: %d %s", w.Code, w.Body.String())
	}
}

func TestARevokedInstanceGetsNoGrant(t *testing.T) {
	s, _, cred, hostKey, inst, key := instanceFixture(t)
	if _, _, err := s.instances.RevokeSubtree(inst.ID, "stopped"); err != nil {
		t.Fatal(err)
	}
	if w := instanceCall(t, s, "/api/v1/instances/grants", cred, hostKey, key, grantBody(inst.ID)); w.Code != http.StatusForbidden {
		t.Fatalf("a revoked instance got a grant: %d %s", w.Code, w.Body.String())
	}
}
