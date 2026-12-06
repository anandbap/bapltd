package api

import (
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/types"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type readinessAgent struct {
	agent      *types.RegisteredAgent
	credential string
	key        ed25519.PrivateKey
}

func readinessSessionFixture(t *testing.T) (*Server, readinessAgent, readinessAgent) {
	t.Helper()
	// These tests are about run ownership, so they use the host-key grant flow that a production
	// server retires by default; opt in explicitly.
	t.Setenv("BAP_RETIRE_HOST_KEY_GRANTS", "0")
	s := setupTestServer()
	s.SetAdminSecurity("readiness-admin", true)
	s.SetEnvironmentMode("prod")
	enroll := func(label string) readinessAgent {
		pub, key := testPresenterKey(t)
		pending, err := s.registry.PreRegister(types.PreRegisterRequest{AppID: "readiness-" + label, AgentName: label, OwnerEmail: label + "@example.test", PermittedScopes: []string{"HTTP:GET", "/orders/101/shipment-status"}})
		if err != nil {
			t.Fatal(err)
		}
		agent, err := s.registry.Enroll(pending.AgentID, "hash", pub, "fixture", "windows", "amd64", "instance-"+label)
		if err != nil {
			t.Fatal(err)
		}
		credential, _, err := s.minter.MintWorkstationSession(agent, "hash")
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.sessionStore.Start(session.SessionStartRequest{SessionID: "run-" + label, AppID: agent.AppID, InstanceID: agent.InstanceID, UserEmail: agent.OwnerEmail})
		if err != nil {
			t.Fatal(err)
		}
		return readinessAgent{agent, credential, key}
	}
	return s, enroll("A"), enroll("B")
}

func readinessAcquire(t *testing.T, s *Server, agent readinessAgent, run string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(types.AcquireGrantRequest{AgentID: agent.agent.AgentID, BinaryHash: "hash", SessionID: run, Action: "HTTP:GET", Resource: "/orders/101/shipment-status"})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/grants/acquire", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+agent.credential)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func TestReadinessGrantCannotClaimAnotherRun(t *testing.T) {
	s, a, b := readinessSessionFixture(t)
	if w := readinessAcquire(t, s, a, "run-A"); w.Code != 200 {
		t.Fatalf("legitimate run: %d %s", w.Code, w.Body.String())
	}
	for _, run := range []string{"run-A", "invented-run", ""} {
		w := readinessAcquire(t, s, b, run)
		if w.Code != 403 {
			t.Errorf("B claimed run %q: status=%d, expected 403", run, w.Code)
		}
	}
}

func TestReadinessEndedOrRevokedRunCannotUseIssuedGrant(t *testing.T) {
	for _, change := range []string{"ended", "revoked", "user-revoked"} {
		t.Run(change, func(t *testing.T) {
			s, a, _ := readinessSessionFixture(t)
			w := readinessAcquire(t, s, a, "run-A")
			if w.Code != 200 {
				t.Fatalf("issuance: %d %s", w.Code, w.Body.String())
			}
			var grant types.AcquireGrantResponse
			if err := json.Unmarshal(w.Body.Bytes(), &grant); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "ended":
				_ = s.sessionStore.End("run-A", "fixture ended")
			case "revoked":
				_ = s.sessionStore.RevokeSession("run-A", "fixture revoked")
			case "user-revoked":
				s.sessionStore.RevokeUser(a.agent.OwnerEmail, "fixture user revoked")
			}
			out := testUse(s.Handler(), map[string]string{"Authorization": "Bearer readiness-admin"}, testDPoP(t, a.key, grant.Token), grant.Token, "HTTP:GET", "/orders/101/shipment-status", "run-A", "")
			if out.Code != 403 {
				t.Errorf("%s run used issued grant: %d, expected 403", change, out.Code)
			}
			if after := readinessAcquire(t, s, a, "run-A"); after.Code != 403 {
				t.Errorf("%s run acquired new grant: %d, expected 403", change, after.Code)
			}
		})
	}
}
