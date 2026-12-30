package api

import (
	"net/http"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/syncstate"
)

func healthOf(t *testing.T, s *Server, id string) healthCheck {
	t.Helper()
	var got struct {
		Checks []healthCheck `json:"checks"`
	}
	if code := readAs(t, s, "/api/v1/admin/health", &got); code != http.StatusOK {
		t.Fatalf("health: %d", code)
	}
	for _, c := range got.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no check %q in %+v", id, got.Checks)
	return healthCheck{}
}

func TestHealthLogChain(t *testing.T) {
	s := setupTestServer()
	s.auditStore = audit.NewStore()
	if c := healthOf(t, s, "log_chain"); c.State != healthNotReported {
		t.Fatalf("empty log: %+v", c)
	}
	ingest(t, s, issuedGrant("g1", "i1", time.Minute))
	if c := healthOf(t, s, "log_chain"); c.State != healthOK {
		t.Fatalf("%+v", c)
	}
}

func TestHealthDurableStorage(t *testing.T) {
	if c := healthOf(t, setupTestServer(), "durable_storage"); c.State != healthWarning {
		t.Fatalf("%+v", c)
	}
}

func TestHealthWorkstations(t *testing.T) {
	s := setupTestServer()
	if c := healthOf(t, s, "workstations"); c.State != healthNotReported {
		t.Fatalf("%+v", c)
	}
	s.auditSync.Hello("ws-1", syncstate.Manifest{Unsent: 3}, time.Now())
	if c := healthOf(t, s, "workstations"); c.State != healthWarning {
		t.Fatalf("%+v", c)
	}
}

func TestHealthGateways(t *testing.T) {
	s := setupTestServer()
	if c := healthOf(t, s, "gateways"); c.State != healthNotReported {
		t.Fatalf("%+v", c)
	}
	s.gatewayReports = map[string]storedResources{"gw": {at: time.Now()}}
	if c := healthOf(t, s, "gateways"); c.State != healthOK {
		t.Fatalf("%+v", c)
	}
	s.gatewayReports["gw"] = storedResources{at: time.Now().Add(-time.Hour)}
	if c := healthOf(t, s, "gateways"); c.State != healthWarning {
		t.Fatalf("%+v", c)
	}
}

func TestHealthGatewayRefusals(t *testing.T) {
	s := setupTestServer()
	s.telemetryToken = ""
	if c := healthOf(t, s, "gateway_refusals"); c.State != healthWarning {
		t.Fatalf("%+v", c)
	}
	s.telemetryToken = "0123456789012345678901234567890123"
	if c := healthOf(t, s, "gateway_refusals"); c.State != healthOK {
		t.Fatalf("%+v", c)
	}
}

func TestHealthNeverClaimsSIEM(t *testing.T) {
	s := setupTestServer()
	for _, id := range []string{"siem", "outside_copy"} {
		if c := healthOf(t, s, id); c.State != healthNotConnected {
			t.Fatalf("%+v", c)
		}
	}
}

func TestHealthRoles(t *testing.T) {
	s, cookie := promptFixture(t)
	for role, want := range map[string]int{roleAdmin: 200, roleViewer: 200, roleEnclave: 403} {
		w := serve(s, "GET", "/api/v1/admin/health", nil, cookie("p@example.test", role))
		if w.Code != want && !(want == 403 && w.Code == 401) {
			t.Errorf("%q: %d", role, w.Code)
		}
	}
	if w := serve(s, "GET", "/api/v1/admin/health", nil, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("nobody: %d", w.Code)
	}
}
