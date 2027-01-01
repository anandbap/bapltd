package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestApprovedAgentChangesTheDiscoveryList(t *testing.T) {
	clearSetupFiles(t)
	t.Setenv("BAP_AGENT_REGISTRY_FILE", "")
	s, _ := newSettingsServer(t, t.TempDir())
	const list = "/api/v1/discovery/shadow-it/registry"
	if w := call(s, http.MethodGet, list, nil, setupAdmin); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("before: %d %s", w.Code, w.Body.String())
	}
	approved := map[string]any{"approved": []any{map[string]any{"name": "filesystem-tool", "kind": "mcp_config"}}}
	if w := setupPut(s, "agents", 0, approved); w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	if w := call(s, http.MethodGet, list, nil, setupAdmin); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "filesystem-tool") {
		t.Fatalf("after: %d %s", w.Code, w.Body.String())
	}
}
