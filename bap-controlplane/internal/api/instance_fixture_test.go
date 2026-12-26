package api

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/policy"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

// Every grant belongs to an agent instance, so tests that need a grant register an instance first.

// approveProgram does what an admin does before a program can have an identity.
func approveProgram(t *testing.T, s *Server, definition, fingerprint string) {
	t.Helper()
	caller := policy.RoleCaller{Name: definition, Fingerprint: fingerprint}
	if _, ok := s.policyStore.AssumableRole(caller); ok {
		return
	}
	a, err := s.policyStore.RequestAgentApproval(caller, definition)
	if err == nil {
		_, err = s.policyStore.DecideAgentApproval(a.ID, "approve", 1, "", true)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// testInstance registers (or returns) an instance of the agent's host that holds pub.
func testInstance(t *testing.T, s *Server, agent *types.RegisteredAgent, pub, parent string) *instances.Instance {
	t.Helper()
	jkt := authz.PresenterJKT(pub)
	for _, in := range s.instances.List(agent.AgentID) {
		if in.JKT == jkt {
			cp := in
			return &cp
		}
	}
	approveProgram(t, s, "test", "fp-test")
	in, err := s.instances.Register(instances.Request{
		Host: agent.AgentID, Definition: "test", Parent: parent, Fingerprint: "fp-test",
		JKT: jkt, PublicKey: pub, Claim: instances.AssuranceProcess,
	})
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// mintInstanceGrant mints a grant bound to a fresh instance of the agent's host and returns the token,
// the grant ID, the instance and the key the grant is bound to.
func mintInstanceGrant(t *testing.T, s *Server, agent *types.RegisteredAgent, scopes []string, session, action, resource string, c *types.GrantConstraints) (string, string, *instances.Instance, ed25519.PrivateKey) {
	t.Helper()
	pub, key := testPresenterKey(t)
	in := testInstance(t, s, agent, pub, "")
	scoped := *agent
	scoped.PublicKey = pub
	tok, _, id, err := s.minter.MintGrant(&scoped, "hash", scopes, session, action, resource, c, "v1", "",
		authz.ForInstance(in.ID, in.Parent, in.Assurance))
	if err != nil {
		t.Fatal(err)
	}
	return tok, id, in, key
}

// delegateAs asks to delegate from parentToken (bound to parentKey) to a new subagent instance.
func delegateAs(t *testing.T, s *Server, agent *types.RegisteredAgent, parentInst *instances.Instance, parentKey ed25519.PrivateKey, parentToken string, req types.DelegateGrantRequest) *httptest.ResponseRecorder {
	t.Helper()
	pub, key := testPresenterKey(t)
	child := testInstance(t, s, agent, pub, parentInst.ID)
	uri := s.minter.Issuer() + "/api/v1/grants/delegate"
	childProof, _ := jose.NewDPoP(key, http.MethodPost, uri, parentToken, time.Now())
	parentProof, _ := jose.NewDPoP(parentKey, http.MethodPost, uri, parentToken, time.Now())
	req.ParentToken, req.ChildInstance, req.ChildPublicKey, req.ChildProof = parentToken, child.ID, pub, childProof
	body, _ := json.Marshal(req)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/grants/delegate", bytes.NewReader(body))
	r.Header.Set("DPoP", parentProof)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}
