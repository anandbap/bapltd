package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

const gatewayTestToken = "gateway-test-token-0123456789abcdef0123456789"

func ordersReport() map[string]any {
	return map[string]any{"gateway": "https://gw.test", "apis": []any{map[string]any{
		"name": "orders-api", "origin": "http://orders.internal:9000", "credential_env": "ORDERS_API_TOKEN",
		"credential_header": "Authorization", "actions": map[string]any{"orders.read": []string{"GET /orders/*"}},
	}}}
}

type resourceAnswer struct {
	Gateways  []listedGateway  `json:"gateways"`
	Databases []listedDatabase `json:"databases"`
}

func report(s *Server, token string, body any) (int, string) {
	w := call(s, http.MethodPost, "/api/v1/gateway/resources", body, map[string]string{"X-BAP-Gateway-Token": token})
	return w.Code, w.Body.String()
}

func readResources(t *testing.T, s *Server) resourceAnswer {
	t.Helper()
	var got resourceAnswer
	if code := readAs(t, s, "/api/v1/resources", &got); code != http.StatusOK {
		t.Fatalf("resources: %d", code)
	}
	return got
}

func TestOnlyAGatewayReportsResources(t *testing.T) {
	t.Setenv("BAP_GATEWAY_TOKEN", gatewayTestToken)
	s := setupTestServer()
	s.SetAdminSecurity("test-admin", true)
	for name, headers := range map[string]map[string]string{
		"no token":      nil,
		"wrong token":   {"X-BAP-Gateway-Token": "nope"},
		"administrator": {"X-BAP-Admin-Token": "test-admin"},
	} {
		if w := call(s, http.MethodPost, "/api/v1/gateway/resources", ordersReport(), headers); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if code, body := report(s, gatewayTestToken, ordersReport()); code != http.StatusNoContent {
		t.Fatalf("gateway: %d %s", code, body)
	}
}

func TestAReportIsListedWithoutSecrets(t *testing.T) {
	t.Setenv("BAP_GATEWAY_TOKEN", gatewayTestToken)
	s := setupTestServer()
	if code, body := report(s, gatewayTestToken, ordersReport()); code != http.StatusNoContent {
		t.Fatalf("report: %d %s", code, body)
	}
	raw, _ := json.Marshal(readResources(t, s))
	for _, want := range []string{"orders-api", "ORDERS_API_TOKEN", "GET /orders/*"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("missing %q: %s", want, raw)
		}
	}
	leaky := map[string]any{"gateway": "https://gw.test", "token": "s3cret"}
	if code, _ := report(s, gatewayTestToken, leaky); code != http.StatusBadRequest {
		t.Fatalf("an unknown field: %d", code)
	}
}

func TestAGatewayThatStoppedReportingIsStale(t *testing.T) {
	t.Setenv("BAP_GATEWAY_TOKEN", gatewayTestToken)
	s := setupTestServer()
	report(s, gatewayTestToken, ordersReport())
	stored := s.gatewayReports["https://gw.test"]
	stored.at = stored.at.Add(-6 * time.Minute)
	s.gatewayReports["https://gw.test"] = stored
	got := readResources(t, s)
	if len(got.Gateways) != 1 || !got.Gateways[0].Stale || len(got.Gateways[0].APIs) != 1 {
		t.Fatalf("%+v", got.Gateways)
	}
}

func TestDatabasesAreListedFromIssuedCertificates(t *testing.T) {
	s := setupTestServer()
	const db = "postgres://bankdb/finance_reader"
	s.auditDatabaseCertificate("ALLOW", "instance-a", db, "issued")
	s.auditDatabaseCertificate("ALLOW", "instance-b", db, "issued")
	s.auditDatabaseCertificate("DENY", "instance-c", "postgres://bankdb/other", "refused")
	got := readResources(t, s)
	if len(got.Databases) != 1 || got.Databases[0].Certificates != 2 || got.Databases[0].Instances != 2 {
		t.Fatalf("%+v", got.Databases)
	}
}

func TestNoCertificatesMeansNoDatabases(t *testing.T) {
	got := readResources(t, setupTestServer())
	if got.Databases == nil || len(got.Databases) != 0 || got.Gateways == nil || len(got.Gateways) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestAViewerReadsResourcesAndAnEnclaveDoesNot(t *testing.T) {
	s, _, _ := rolesServer(t)
	if code, body := as(s, cookieFor(s, roleViewer), http.MethodGet, "/api/v1/resources", nil); code != http.StatusOK {
		t.Fatalf("viewer: %d %s", code, body)
	}
	if code, _ := as(s, cookieFor(s, roleEnclave, "payments-admins"), http.MethodGet, "/api/v1/resources", nil); code != http.StatusUnauthorized && code != http.StatusForbidden {
		t.Fatalf("enclave: %d", code)
	}
}
