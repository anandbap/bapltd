package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeAPIs(t *testing.T, body string) (*apiTable, error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "apis.json")
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return loadAPIs(file, func(k string) string {
		if k == "TOK" {
			return "backend-secret"
		}
		return ""
	})
}

func apisDoc(actions string) string {
	return `{"apis":[{"name":"orders","url":"http://127.0.0.1:1","token_env":"TOK","actions":` + actions + `}]}`
}

func TestAPIMatch(t *testing.T) {
	table, err := writeAPIs(t, apisDoc(`{"orders.read":["GET /orders","GET /orders/*"],"orders.refund":["POST /orders/*/refund"]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ method, path, want string }{
		{"GET", "/orders", "orders.read"},
		{"GET", "/orders/1001", "orders.read"},
		{"POST", "/orders/1001/refund", "orders.refund"},
		{"POST", "/orders/1001", ""},
		{"DELETE", "/orders/1001", ""},
		{"GET", "/orders/1001/refund", ""},
		{"GET", "/orders/1001/../1002", ""},
		{"GET", "/orders//1001", ""},
		{"GET", "/orders/1001/", ""},
		{"GET", "/orders/%2e%2e", ""},
		{"GET", "/orders/a%2Frefund", ""},
		{"GET", "/orders/1001;x=1", ""},
		{"GET", `/orders/..\admin`, ""},
		{"GET", "/Orders/1001", ""},
		{"GET", "/users/1", ""},
		{"GET", "/", ""},
	} {
		got := ""
		if r, ok := table.match(c.method, c.path); ok {
			got = r.action
		}
		if got != c.want {
			t.Errorf("%s %s: action %q, want %q", c.method, c.path, got, c.want)
		}
	}
}

func TestAPIConfigRefused(t *testing.T) {
	for name, doc := range map[string]string{
		"overlapping patterns": apisDoc(`{"orders.read":["GET /orders/*"],"orders.export":["GET /orders/export"]}`),
		"wildcard root":        apisDoc(`{"any.read":["GET /*"]}`),
		"reserved prefix":      apisDoc(`{"admin.read":["GET /api/v1/things"]}`),
		"partial wildcard":     apisDoc(`{"orders.read":["GET /orders/ab*"]}`),
		"bad method":           apisDoc(`{"orders.read":["FETCH /orders"]}`),
		"wildcard action":      apisDoc(`{"*":["GET /orders"]}`),
		"no token":             `{"apis":[{"name":"o","url":"http://h","token_env":"MISSING","actions":{"a.read":["GET /a"]}}]}`,
		"url with path":        `{"apis":[{"name":"o","url":"http://h/x","token_env":"TOK","actions":{"a.read":["GET /a"]}}]}`,
		"misspelled field":     `{"apis":[{"name":"o","url":"http://h","token_env":"TOK","acts":{}}]}`,
		"empty":                `{"apis":[]}`,
	} {
		if _, err := writeAPIs(t, doc); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAPIRequestsNeedAGrant(t *testing.T) {
	hits := 0
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer backend.Close()
	table, err := writeAPIs(t, strings.Replace(apisDoc(`{"orders.read":["GET /orders/*"]}`), "http://127.0.0.1:1", backend.URL, 1))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	table.mount(mux, GatewayConfig{})
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/orders/1", http.StatusUnauthorized},
		{"DELETE", "/orders/1", http.StatusForbidden},
		{"GET", "/unconfigured", http.StatusForbidden},
	} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(c.method, c.path, nil))
		if w.Code != c.want {
			t.Errorf("%s %s: HTTP %d, want %d", c.method, c.path, w.Code, c.want)
		}
	}
	if hits != 0 {
		t.Fatalf("the backend was reached %d time(s) without a grant", hits)
	}
}

func TestAPIProxySendsOnlyTheBackendCredential(t *testing.T) {
	var got http.Header
	backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
	defer backend.Close()
	table, err := writeAPIs(t, strings.Replace(apisDoc(`{"orders.read":["GET /orders/*"]}`), "http://127.0.0.1:1", backend.URL, 1))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/orders/1", nil)
	req.Header.Set("Authorization", "DPoP agent-grant")
	req.Header.Set("DPoP", "agent-proof")
	req.Header.Set("X-HTTP-Method-Override", "DELETE")
	table.routes[0].proxy.ServeHTTP(httptest.NewRecorder(), req)
	if got.Get("Authorization") != "Bearer backend-secret" || got.Get("DPoP") != "" || got.Get("X-HTTP-Method-Override") != "" {
		t.Fatalf("backend received %v", got)
	}
}

func TestAPIOperationLookup(t *testing.T) {
	table, err := writeAPIs(t, apisDoc(`{"orders.refund":["POST /orders/*/refund"]}`))
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	table.handleOperation(w, httptest.NewRequest("GET", "/.well-known/bap-operation?method=POST&path=/orders/7/refund", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "orders.refund") || !strings.Contains(w.Body.String(), "/orders/7/refund") {
		t.Fatalf("HTTP %d: %s", w.Code, w.Body)
	}
}
