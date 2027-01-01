package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func pulled(name, backend, secret string) pulledAPI {
	return pulledAPI{Name: name, URL: backend, SecretName: secret,
		Actions: map[string][]string{name + ".read": {"GET /" + name + "/*"}}}
}

func secretsOf(values map[string]string) func(string) (string, error) {
	return func(name string) (string, error) {
		if v, ok := values[name]; ok {
			return v, nil
		}
		return "", fmt.Errorf("no secret %s", name)
	}
}

// pullGateway is a gateway with no table yet, whose control plane accepts every grant.
func pullGateway(t *testing.T) (*gatewayState, *apiTable) {
	t.Helper()
	t.Setenv("BAP_STATE_DIR", t.TempDir())
	grant := 0
	cp := fakeControlPlane(t, func(url.Values) map[string]any {
		grant++
		return activeFor(fmt.Sprintf("pull-%d", grant), "agent-A", "app-A")
	})
	table := &apiTable{}
	return newGatewayState(withIssuer(GatewayConfig{ControlPlane: cp.URL, GatewayToken: "gw-token", UseConsume: true}), table), table
}

var pullGrants atomic.Int64

// getWithGrant makes a GET that holds a grant for exactly that call.
func getWithGrant(handler http.Handler, action, path string) *httptest.ResponseRecorder {
	token := makeTestToken(TokenClaims{GrantID: fmt.Sprintf("pull-grant-%d", pullGrants.Add(1)), Sub: "agent-A", AppID: "app-A",
		Action: action, Resource: path}, tenantSecret)
	r := httptest.NewRequest(http.MethodGet, path, nil)
	authorize(r, token)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func plain(handler http.Handler, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

func backendNamed(t *testing.T, name string) (*httptest.Server, *atomic.Value) {
	t.Helper()
	sent := &atomic.Value{}
	sent.Store("")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Store(r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(name))
	}))
	t.Cleanup(s.Close)
	return s, sent
}

func TestChangedConfigTakesEffectWithoutARestart(t *testing.T) {
	g, table := pullGateway(t)
	orders, _ := backendNamed(t, "old")
	g.apply(gatewayConfig{Version: "1", APIs: []pulledAPI{pulled("orders", orders.URL, "ORDERS_TOKEN")}}, secretsOf(map[string]string{"ORDERS_TOKEN": "one"}))
	if w := getWithGrant(table, "orders.read", "/orders/1"); w.Code != http.StatusOK || w.Body.String() != "old" {
		t.Fatalf("first: %d %s", w.Code, w.Body.String())
	}
	tickets, sent := backendNamed(t, "new")
	next := gatewayConfig{Version: "2", APIs: []pulledAPI{pulled("tickets", tickets.URL, "TICKETS_TOKEN")}}
	g.apply(next, secretsOf(map[string]string{"TICKETS_TOKEN": "two"}))
	if w := getWithGrant(table, "tickets.read", "/tickets/1"); w.Code != http.StatusOK || w.Body.String() != "new" || sent.Load() != "Bearer two" {
		t.Fatalf("added: %d %s %v", w.Code, w.Body.String(), sent.Load())
	}
	if w := plain(table, "/orders/1"); w.Code != http.StatusForbidden {
		t.Fatalf("removed: %d", w.Code)
	}
	// A secret set later takes effect with no change to the settings.
	g.apply(next, secretsOf(map[string]string{"TICKETS_TOKEN": "three"}))
	if w := getWithGrant(table, "tickets.read", "/tickets/1"); w.Code != http.StatusOK || sent.Load() != "Bearer three" {
		t.Fatalf("new secret: %d %v", w.Code, sent.Load())
	}
}

func TestAPIWithoutItsSecretIsOffAndOthersWork(t *testing.T) {
	g, table := pullGateway(t)
	backend, _ := backendNamed(t, "ok")
	status := g.apply(gatewayConfig{Version: "1", APIs: []pulledAPI{
		pulled("orders", backend.URL, "ORDERS_TOKEN"), pulled("tickets", backend.URL, "TICKETS_TOKEN"),
	}}, secretsOf(map[string]string{"TICKETS_TOKEN": "t"}))
	if w := plain(table, "/orders/1"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("no secret: %d", w.Code)
	}
	if w := getWithGrant(table, "tickets.read", "/tickets/1"); w.Code != http.StatusOK {
		t.Fatalf("the other API: %d %s", w.Code, w.Body.String())
	}
	if len(status) != 2 || status[0].Name != "orders" || status[0].CredentialPresent || status[0].Problem == "" ||
		status[1].Name != "tickets" || !status[1].CredentialPresent || status[1].Problem != "" {
		t.Fatalf("%+v", status)
	}
}

func TestReservedAPINamesAreRefused(t *testing.T) {
	g, table := pullGateway(t)
	backend, _ := backendNamed(t, "ok")
	for _, reserved := range reservedAPIPrefixes {
		byName := pulled("orders", backend.URL, "ORDERS_TOKEN")
		byName.Name = reserved
		byPath := pulled("orders", backend.URL, "ORDERS_TOKEN")
		byPath.Actions = map[string][]string{"x.read": {"GET /" + reserved + "/x"}}
		for i, api := range []pulledAPI{byName, byPath} {
			status := g.apply(gatewayConfig{Version: fmt.Sprint(reserved, i), APIs: []pulledAPI{api}}, secretsOf(map[string]string{"ORDERS_TOKEN": "t"}))
			if len(status) != 1 || status[0].Problem == "" {
				t.Errorf("%s: %+v", reserved, status)
			}
		}
	}
	if w := plain(table, "/orders/1"); w.Code != http.StatusForbidden {
		t.Fatalf("nothing is served: %d", w.Code)
	}
}

func TestOneBadAPIDoesNotStopTheOthers(t *testing.T) {
	g, table := pullGateway(t)
	backend, _ := backendNamed(t, "ok")
	overlap := pulled("orders2", backend.URL, "T")
	overlap.Actions = map[string][]string{"o.read": {"GET /orders/*"}}
	status := g.apply(gatewayConfig{Version: "1", APIs: []pulledAPI{
		pulled("orders", backend.URL, "T"), overlap, pulled("own", backend.URL, "BAP_GATEWAY_TOKEN"), pulled("tickets", backend.URL, "T"),
	}}, secretsOf(map[string]string{"T": "t", "BAP_GATEWAY_TOKEN": "gw-token"}))
	for i, wantProblem := range []bool{false, true, true, false} {
		if (status[i].Problem != "") != wantProblem {
			t.Errorf("%+v", status[i])
		}
	}
	if w := getWithGrant(table, "tickets.read", "/tickets/1"); w.Code != http.StatusOK {
		t.Fatalf("%d", w.Code)
	}
}

// configServer is a control plane that serves gateway settings and can be taken down.
type configServer struct {
	down atomic.Bool
	cfg  atomic.Value
}

func (c *configServer) start(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c.down.Load() || r.URL.Path != "/api/v1/gateway/config" || r.Header.Get("X-BAP-Gateway-Token") != "gw-token" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(c.cfg.Load())
	}))
	t.Cleanup(s.Close)
	return s
}

func TestControlPlaneDownAtStartRefusesCalls(t *testing.T) {
	g, table := pullGateway(t)
	backend, _ := backendNamed(t, "ok")
	cp := &configServer{}
	cp.cfg.Store(gatewayConfig{Version: "1", APIs: []pulledAPI{pulled("orders", backend.URL, "T")}})
	cp.down.Store(true)
	server := cp.start(t)
	secrets := secretsOf(map[string]string{"T": "t"})
	if err := g.pull(context.Background(), server.Client(), server.URL, secrets); err == nil {
		t.Fatal("a pull from a control plane that is down succeeded")
	}
	w := plain(table, "/orders/1")
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "This gateway has no settings yet.") {
		t.Fatalf("before: %d %s", w.Code, w.Body.String())
	}
	cp.down.Store(false)
	if err := g.pull(context.Background(), server.Client(), server.URL, secrets); err != nil {
		t.Fatal(err)
	}
	if w := getWithGrant(table, "orders.read", "/orders/1"); w.Code != http.StatusOK {
		t.Fatalf("after: %d %s", w.Code, w.Body.String())
	}
}

func TestControlPlaneDownLaterKeepsTheLastConfig(t *testing.T) {
	g, table := pullGateway(t)
	backend, _ := backendNamed(t, "ok")
	cp := &configServer{}
	cp.cfg.Store(gatewayConfig{Version: "1", APIs: []pulledAPI{pulled("orders", backend.URL, "T")}})
	server := cp.start(t)
	secrets := secretsOf(map[string]string{"T": "t"})
	if err := g.pull(context.Background(), server.Client(), server.URL, secrets); err != nil {
		t.Fatal(err)
	}
	cp.down.Store(true)
	if err := g.pull(context.Background(), server.Client(), server.URL, secrets); err == nil {
		t.Fatal("no error")
	}
	if w := getWithGrant(table, "orders.read", "/orders/1"); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestAPIsFileWinsOverThePulledConfig(t *testing.T) {
	cfg := GatewayConfig{ControlPlane: "http://127.0.0.1:1", GatewayToken: "gw-token"}
	if !pullsConfig(cfg, "") {
		t.Fatal("a gateway with a control plane and a token pulls its list")
	}
	withBackend, noToken := cfg, cfg
	withBackend.BackendURL, noToken.GatewayToken = "http://127.0.0.1:2", ""
	if pullsConfig(cfg, "apis.json") || pullsConfig(withBackend, "") || pullsConfig(noToken, "") {
		t.Fatal("a file or a backend flag wins, and a pull needs the token")
	}
}

func TestPulledAPIsAreReported(t *testing.T) {
	g, _ := pullGateway(t)
	report := map[string]any{}
	g.addTo(report)
	if _, ok := report["api_status"]; ok {
		t.Fatal("nothing pulled yet")
	}
	g.apply(gatewayConfig{Version: "1", APIs: []pulledAPI{pulled("orders", "http://127.0.0.1:1", "ORDERS_TOKEN")}},
		secretsOf(map[string]string{"ORDERS_TOKEN": "very-secret"}))
	g.addTo(report)
	raw, err := json.Marshal(report)
	if err != nil || strings.Contains(string(raw), "very-secret") || !strings.Contains(string(raw), `"credential_present":true`) ||
		!strings.Contains(string(raw), `"credential_env":"ORDERS_TOKEN"`) {
		t.Fatalf("%v %s", err, raw)
	}
}

func TestPulledMCPServerIsProtected(t *testing.T) {
	g, table := pullGateway(t)
	g.cfg.GatewayToken = "a-gateway-token-of-16"
	status := g.apply(gatewayConfig{Version: "1", MCPServers: []pulledMCP{
		{Name: "files", Resource: "http://127.0.0.1/mcp", URL: "http://127.0.0.1:1/mcp"},
		{Name: "again", Resource: "http://127.0.0.1/mcp", URL: "http://127.0.0.1:1/mcp"},
		{Name: "bad", Resource: "http://127.0.0.1/health", URL: "http://127.0.0.1:1/mcp"},
	}}, secretsOf(nil))
	if len(status) != 3 || status[0].Problem != "" || status[1].Problem == "" || status[2].Problem == "" {
		t.Fatalf("%+v", status)
	}
	if w := plain(table, "/mcp"); w.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", w.Code)
	}
}

func TestPulledSettingsAreNotWrittenToDisk(t *testing.T) {
	g, _ := pullGateway(t)
	dir := os.Getenv("BAP_STATE_DIR")
	g.apply(gatewayConfig{Version: "1", APIs: []pulledAPI{pulled("orders", "http://127.0.0.1:1", "T")}}, secretsOf(map[string]string{"T": "very-secret"}))
	matches, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, m := range matches {
		if raw, err := os.ReadFile(m); err == nil && strings.Contains(string(raw), "very-secret") {
			t.Fatalf("%s holds the secret", m)
		}
	}
}
