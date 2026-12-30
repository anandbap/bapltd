package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"bap-controlplane/internal/audit"
	"bap-controlplane/pkg/types"
)

func adminPost(t *testing.T, s *Server, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	r.Header.Set("X-BAP-Admin-Token", "test-admin")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func enrollMachine(t *testing.T, s *Server, instanceID, assetID string) string {
	t.Helper()
	w := adminPost(t, s, "/api/v1/agents/pre-register", types.PreRegisterRequest{
		AppID: "app-" + instanceID, OwnerEmail: "alice@company.internal", AgentName: "a", EnvProfile: types.ProfileDev,
		Enclave: "payments"})
	var pre types.PreRegisterResponse
	if err := json.NewDecoder(w.Body).Decode(&pre); err != nil || pre.Code == "" {
		t.Fatalf("pre-register: %d %v", w.Code, err)
	}
	key, _ := testPresenterKey(t)
	w = adminPost(t, s, "/api/v1/agents/register", types.RegisterEdgeRequest{
		Code: pre.Code, PublicKey: key, InstanceID: instanceID, Hostname: instanceID, AssetID: assetID, BinaryHash: "h"})
	if w.Code != http.StatusOK {
		t.Fatalf("register: %d %s", w.Code, w.Body.String())
	}
	return pre.AgentID
}

func tenancyServer(t *testing.T) (*Server, string) {
	t.Helper()
	s := setupTestServer()
	s.SetAdminSecurity("test-admin", true)
	e, err := s.tenancy.AddEnclave("payments")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.tenancy.AssignMachine("hw-1", e.ID); err != nil {
		t.Fatal(err)
	}
	return s, e.ID
}

func TestAgentInheritsMachineEnclave(t *testing.T) {
	s, enclaveID := tenancyServer(t)
	for _, c := range []struct{ instance, asset, enclave string }{
		{"worker-1", "hw-1", enclaveID},
		{"worker-2", "hw-2", enclaveID}, // placed by its code
	} {
		agent, err := s.registry.Get(enrollMachine(t, s, c.instance, c.asset))
		if err != nil {
			t.Fatal(err)
		}
		if agent.RealmID != s.tenancy.Realm().ID || agent.EnclaveID != c.enclave {
			t.Errorf("%s: realm %q enclave %q", c.instance, agent.RealmID, agent.EnclaveID)
		}
	}
}

func TestIngestIgnoresCallerEnclave(t *testing.T) {
	s, enclaveID := tenancyServer(t)
	enrollMachine(t, s, "worker-1", "hw-1")
	w := adminPost(t, s, "/api/v1/audit/ingest", []audit.Event{
		{EventID: "mine", InstanceID: "worker-1", RealmID: "forged", EnclaveID: "forged"},
		{EventID: "unknown", InstanceID: "nobody", RealmID: "forged", EnclaveID: enclaveID},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("ingest: %d %s", w.Code, w.Body.String())
	}
	want := map[string]string{"mine": enclaveID, "unknown": ""}
	seen := 0
	for _, ev := range s.auditStore.List(0) {
		enclave, ok := want[ev.EventID]
		if !ok {
			continue
		}
		seen++
		if ev.RealmID != s.tenancy.Realm().ID || ev.EnclaveID != enclave {
			t.Errorf("%s: realm %q enclave %q", ev.EventID, ev.RealmID, ev.EnclaveID)
		}
	}
	if seen != len(want) {
		t.Fatalf("saw %d of %d events", seen, len(want))
	}
}
