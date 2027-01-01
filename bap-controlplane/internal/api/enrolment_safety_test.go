package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/types"
)

func TestEnrolmentFailsWhenMintFails(t *testing.T) {
	s, agent, _ := oauthFixture(t)
	agent.RecoveryOnly = true
	if _, _, err := s.minter.Mint(agent, "hash", nil); err == nil {
		t.Fatal("fixture did not cause a mint failure")
	}
	w := httptest.NewRecorder()
	s.finishEdgeEnrollment(w, agent, types.RegisterEdgeRequest{BinaryHash: "hash"}, "")
	if w.Code < 400 {
		t.Fatalf("failed mint reported HTTP %d", w.Code)
	}
}

func TestProductionEnrolmentNeedsKey(t *testing.T) {
	s := setupTestServer()
	s.SetEnvironmentMode("prod")
	a, err := s.registry.PreRegister(types.PreRegisterRequest{AppID: "device", OwnerEmail: "a@example.test", AgentName: "machine"})
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := s.otcStore.Generate(a.AgentID, time.Minute, 1)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(types.RegisterEdgeRequest{Code: code, BinaryHash: "hash", InstanceID: "machine-a", Hostname: "host", OS: "windows", Arch: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.handleRegisterEdge(w, httptest.NewRequest("POST", "/api/v1/agents/register", strings.NewReader(string(body))))
	if (w.Code != 400 && w.Code != 403) || !strings.Contains(strings.ToLower(w.Body.String()), "key") {
		t.Fatalf("expected missing-key refusal, got HTTP %d", w.Code)
	}
}

func TestNewMachineHasNoScopes(t *testing.T) {
	s := setupTestServer()
	w := httptest.NewRecorder()
	s.handleDevOTCRequest(w, httptest.NewRequest("POST", "/api/v1/auth/otc/dev-request", strings.NewReader("{}")))
	var out types.DevOTCResponse
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("development registration failed: %d", w.Code)
	}
	a, err := s.registry.Get(out.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.PermittedScopes) != 0 {
		t.Fatalf("unassigned workstation received scopes %v", a.PermittedScopes)
	}
}
