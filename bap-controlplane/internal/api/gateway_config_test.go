package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func consoleAPI(gateway, name, url string) map[string]any {
	return map[string]any{"gateway": gateway, "name": name, "url": url, "secret_name": "ORDERS_TOKEN",
		"actions": map[string]any{name + ".read": []string{"GET /" + name + "/*"}}}
}

func consoleAPIs(apis ...map[string]any) map[string]any {
	return map[string]any{"apis": apis}
}

func gatewayConfigFor(t *testing.T, s *Server, headers map[string]string) (gatewayConfigReply, string) {
	t.Helper()
	w := call(s, http.MethodGet, "/api/v1/gateway/config", nil, headers)
	var out gatewayConfigReply
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("gateway config: %d %s", w.Code, w.Body.String())
	}
	return out, w.Body.String()
}

func TestGatewaySeesOnlyItsOwnAPIs(t *testing.T) {
	clearSetupFiles(t)
	s, _ := newSettingsServer(t, t.TempDir())
	payments := newGatewayKey(t, s, "payments", "urn:bap:gateway:payments")
	support := newGatewayKey(t, s, "support", "urn:bap:gateway:support")
	both := consoleAPIs(consoleAPI("payments", "orders", "https://orders.internal"), consoleAPI("support", "tickets", "https://tickets.internal"))
	if w := setupPut(s, "apis", 0, both); w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	for key, want := range map[string]string{payments: "orders", support: "tickets"} {
		got, _ := gatewayConfigFor(t, s, map[string]string{"X-BAP-Gateway-Token": key})
		if len(got.APIs) != 1 || got.APIs[0].Name != want || got.Version == "" {
			t.Fatalf("want only %s: %+v", want, got)
		}
	}
	if w := call(s, http.MethodGet, "/api/v1/gateway/config", nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("no credential: %d", w.Code)
	}
	if w := call(s, http.MethodGet, "/api/v1/gateway/config", nil, map[string]string{"X-BAP-Gateway-Token": "wrong"}); w.Code != http.StatusForbidden {
		t.Fatalf("wrong credential: %d", w.Code)
	}
}

func TestSharedGatewayTokenSeesEveryAPI(t *testing.T) {
	clearSetupFiles(t)
	t.Setenv("BAP_GATEWAY_TOKEN", "a-shared-gateway-token")
	s, _ := newSettingsServer(t, t.TempDir())
	if w := setupPut(s, "apis", 0, consoleAPIs(consoleAPI("", "orders", "https://orders.internal"))); w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	got, _ := gatewayConfigFor(t, s, map[string]string{"X-BAP-Gateway-Token": "a-shared-gateway-token"})
	if len(got.APIs) != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestConfigNeverHoldsASecretValue(t *testing.T) {
	clearSetupFiles(t)
	t.Setenv("ORDERS_TOKEN", "the-secret-value")
	t.Setenv("BAP_GATEWAY_TOKEN", "a-shared-gateway-token")
	s, _ := newSettingsServer(t, t.TempDir())
	if w := setupPut(s, "apis", 0, consoleAPIs(consoleAPI("", "orders", "https://orders.internal"))); w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	_, body := gatewayConfigFor(t, s, map[string]string{"X-BAP-Gateway-Token": "a-shared-gateway-token"})
	if strings.Contains(body, "the-secret-value") || !strings.Contains(body, `"secret_name":"ORDERS_TOKEN"`) {
		t.Fatalf("names only: %s", body)
	}
	for field, value := range map[string]any{"secret": "x", "token": "x"} {
		api := consoleAPI("", "orders", "https://orders.internal")
		api[field] = value
		if w := setupPut(s, "apis", 1, consoleAPIs(api)); w.Code != http.StatusBadRequest {
			t.Errorf("a %s field was kept: %d", field, w.Code)
		}
	}
}

func TestConsoleAPIsAreChecked(t *testing.T) {
	clearSetupFiles(t)
	s, _ := newSettingsServer(t, t.TempDir())
	with := func(field string, value any) map[string]any {
		api := consoleAPI("", "orders", "https://orders.internal")
		api[field] = value
		return api
	}
	bad := map[string]map[string]any{
		"http away from localhost": with("url", "http://orders.internal"),
		"credentials in the url":   with("url", "https://u:p@orders.internal"),
		"a path in the url":        with("url", "https://orders.internal/v1"),
		"the gateway's own token":  with("secret_name", "BAP_GATEWAY_TOKEN"),
		"a cloud credential":       with("secret_name", "AWS_SECRET_ACCESS_KEY"),
		"a lower case secret name": with("secret_name", "orders_token"),
		"markup in the name":       with("name", "<img src=x>"),
		"no actions":               with("actions", map[string]any{}),
		"a wildcard action":        with("actions", map[string]any{"*": []string{"GET /orders"}}),
		"a wildcard first segment": with("actions", map[string]any{"a.read": []string{"GET /*"}}),
		"fields for no action":     with("fields", map[string]any{"other": []string{"amount"}}),
	}
	for _, reserved := range []string{"api", "aws", "egress", "health", ".well-known"} {
		bad["reserved name "+reserved] = with("name", reserved)
		bad["reserved path "+reserved] = with("actions", map[string]any{"a.read": []string{"GET /" + reserved + "/x"}})
	}
	for name, api := range bad {
		if w := setupPut(s, "apis", 0, consoleAPIs(api)); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	twice := consoleAPIs(consoleAPI("", "orders", "https://a.internal"), consoleAPI("", "orders", "https://b.internal"))
	if w := setupPut(s, "apis", 0, twice); w.Code != http.StatusBadRequest {
		t.Errorf("one name twice: %d", w.Code)
	}
	if w := setupPut(s, "apis", 0, consoleAPIs(consoleAPI("", "orders", "http://127.0.0.1:9000"))); w.Code != http.StatusOK {
		t.Errorf("localhost: %d %s", w.Code, w.Body.String())
	}
}

func TestGatewayConfigListsItsMCPServers(t *testing.T) {
	s := mcpConsole(t)
	key := newGatewayKey(t, s, "payments", "urn:bap:gateway:payments")
	mcp := consoleMCP(mcpTestResource)
	server := mcp["resources"].([]any)[0].(map[string]any)
	server["gateway"], server["backend"] = "payments", "http://mcp.internal:8000/mcp"
	if w := setupPut(s, "mcp", 0, mcp); w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	got, body := gatewayConfigFor(t, s, map[string]string{"X-BAP-Gateway-Token": key})
	if len(got.MCPServers) != 1 || got.MCPServers[0].Resource != mcpTestResource || got.MCPServers[0].URL != "http://mcp.internal:8000/mcp" {
		t.Fatalf("%s", body)
	}
	if strings.Contains(body, "developers") {
		t.Fatalf("who may use it stays here: %s", body)
	}
}

func TestResourcesShowWhatAGatewayCannotServe(t *testing.T) {
	clearSetupFiles(t)
	t.Setenv("BAP_GATEWAY_TOKEN", "a-shared-gateway-token")
	s, _ := newSettingsServer(t, t.TempDir())
	report := map[string]any{"gateway": "https://gw.test", "apis": []any{}, "buckets": []any{}, "github": false,
		"api_status": []any{map[string]any{"name": "orders", "credential_present": false, "problem": "Its secret is not on this gateway."}}}
	if w := call(s, http.MethodPost, "/api/v1/gateway/resources", report, map[string]string{"X-BAP-Gateway-Token": "a-shared-gateway-token"}); w.Code != http.StatusNoContent {
		t.Fatalf("report: %d %s", w.Code, w.Body.String())
	}
	w := call(s, http.MethodGet, "/api/v1/resources", nil, setupAdmin)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"credential_present":false`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
