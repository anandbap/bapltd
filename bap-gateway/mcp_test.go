package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testResource = "http://localhost:8090/mcp"

func TestMCPRouteHoldsAClientToItsTools(t *testing.T) {
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth2/introspect" || r.Header.Get("X-BAP-Gateway-Token") != "gateway-token-for-tests" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.PostFormValue("token") {
		case "bap_mcp_good", "bap_mcp_elsewhere":
			aud := testResource
			if r.PostFormValue("token") == "bap_mcp_elsewhere" {
				aud = "http://localhost:8090/other"
			}
			tool := r.PostFormValue("bap_action")
			writeJSON(w, 200, map[string]any{"active": true, "aud": aud, "username": "dev@example.test", "scope": "read_file",
				"bap_allowed": tool == "" || tool == "read_file"})
		default:
			writeJSON(w, 200, map[string]any{"active": false})
		}
	}))
	defer cp.Close()
	var seen http.Header
	var body string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		raw, _ := io.ReadAll(r.Body)
		body = string(raw)
		writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{}})
	}))
	defer backend.Close()

	mux := http.NewServeMux()
	cfg := GatewayConfig{ControlPlane: cp.URL, GatewayToken: "gateway-token-for-tests", Issuer: "https://bap.example.test"}
	if err := mcpRoutes(mux, cfg, testResource, backend.URL+"/mcp"); err != nil {
		t.Fatal(err)
	}
	call := func(token, payload string) *httptest.ResponseRecorder {
		body = ""
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(payload))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		r.Header.Set("X-BAP-User", "admin@example.test")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	tool := func(name string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `"}}`
	}

	w := call("", tool("read_file"))
	if w.Code != 401 || !strings.Contains(w.Header().Get("WWW-Authenticate"), "resource_metadata=\"http://localhost:8090/.well-known/oauth-protected-resource/mcp\"") {
		t.Fatalf("no token: %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
	for _, token := range []string{"bap_mcp_bad", "bap_mcp_elsewhere", "a-grant"} {
		if w := call(token, tool("read_file")); w.Code != 401 || body != "" {
			t.Fatalf("%s: %d, forwarded %q", token, w.Code, body)
		}
	}
	if w := call("bap_mcp_good", tool("read_file")); w.Code != 200 {
		t.Fatalf("allowed tool: %d %s", w.Code, w.Body.String())
	}
	if seen.Get("Authorization") != "" || seen.Get("X-BAP-User") != "dev@example.test" {
		t.Fatalf("the server received %v", seen)
	}
	for _, payload := range []string{
		tool("delete_file"),
		`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}`,
		`[` + tool("read_file") + `,` + tool("delete_file") + `]`,
		`{"method":"tools/call","params":{"name":"delete_file"}} {"method":"ping"}`,
	} {
		if w := call("bap_mcp_good", payload); w.Code != 403 || body != "" {
			t.Fatalf("%s: %d, forwarded %q", payload, w.Code, body)
		}
	}
	// Keys differing only in case must not let a checked message differ from the forwarded one.
	if w := call("bap_mcp_good", `{"method":"ping","Method":"tools/call","params":{"name":"delete_file"}}`); w.Code == 200 {
		var sent map[string]any
		if json.Unmarshal([]byte(body), &sent) != nil || sent["method"] != "ping" {
			t.Fatalf("forwarded %q", body)
		}
	}

	meta := httptest.NewRecorder()
	mux.ServeHTTP(meta, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil))
	if meta.Code != 200 || !strings.Contains(meta.Body.String(), "https://bap.example.test") {
		t.Fatalf("metadata: %d %s", meta.Code, meta.Body.String())
	}
}

// A tool that takes longer than the gateway's ordinary timeouts still answers.
func TestASlowToolCallOutlivesTheServerTimeouts(t *testing.T) {
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"active": true, "aud": testResource, "scope": "*", "bap_allowed": true})
	}))
	defer cp.Close()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(900 * time.Millisecond):
			writeJSON(w, 200, map[string]any{"result": "slow"})
		case <-r.Context().Done():
		}
	}))
	defer backend.Close()
	mux := http.NewServeMux()
	cfg := GatewayConfig{ControlPlane: cp.URL, GatewayToken: "gateway-token-for-tests", Issuer: "https://bap.example.test"}
	if err := mcpRoutes(mux, cfg, testResource, backend.URL); err != nil {
		t.Fatal(err)
	}
	server := newGatewayServer(cfg, "", mux, "observe")
	server.ReadTimeout, server.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
	gateway := httptest.NewUnstartedServer(mux)
	gateway.Config = server
	gateway.Start()
	defer gateway.Close()
	req, _ := http.NewRequest(http.MethodPost, gateway.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow"}}`))
	req.Header.Set("Authorization", "Bearer bap_mcp_good")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "slow") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}
