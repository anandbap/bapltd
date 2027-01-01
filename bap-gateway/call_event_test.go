package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGatewayEventNamesTheGrantAndTheResourcesAnswer(t *testing.T) {
	keepGatewayState(t)
	controlplane := fakeControlPlane(t, func(url.Values) map[string]any { return activeFor("grant-7", "agent-7", "app") })
	handler := pepGuard(withIssuer(GatewayConfig{ControlPlane: controlplane.URL, UseConsume: true}),
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusCreated) })
	last := func() map[string]any {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(gatewayStateDir(), "audit.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		var ev map[string]any
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &ev); err != nil {
			t.Fatal(err)
		}
		return ev
	}

	r := httptest.NewRequest(http.MethodGet, "/orders/7?token=secret", nil)
	authorize(r, makeTestToken(TokenClaims{GrantID: "grant-7", Sub: "agent-7", AppID: "app", Action: "HTTP:GET", Resource: "/orders/7?token=secret"}, tenantSecret))
	w := httptest.NewRecorder()
	handler(w, r)
	ev := last()
	if w.Code != http.StatusCreated || ev["grant_id"] != "grant-7" || ev["canonical_action"] != "HTTP:GET" ||
		ev["canonical_resource"] != "/orders/7" || ev["exit_code"] != float64(201) {
		t.Fatalf("%d %v", w.Code, ev)
	}

	handler(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/orders/7", nil))
	if ev := last(); ev["grant_id"] != nil || ev["decision"] != "deny" {
		t.Fatalf("a request with no grant: %v", ev)
	}
}

func TestAGatewayThatCannotReportSaysSoAtStartup(t *testing.T) {
	t.Setenv("BAP_TELEMETRY_TOKEN", "")
	if got := telemetryWarning(); !strings.Contains(got, "BAP_TELEMETRY_TOKEN") {
		t.Fatalf("%q", got)
	}
	t.Setenv("BAP_TELEMETRY_TOKEN", strings.Repeat("t", 32))
	if got := telemetryWarning(); got != "" {
		t.Fatalf("%q", got)
	}
}
