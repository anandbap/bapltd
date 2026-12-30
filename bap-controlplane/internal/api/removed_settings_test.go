package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// The console must not offer what the server no longer has.
func TestTheConsoleNoLongerCallsTheOldSettings(t *testing.T) {
	for _, file := range []string{"../dashboardui/web/admin.js", "../dashboardui/web/v3.html", "agents_ui/app.js", "agents_ui/index.html"} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, gone := range []string{"policy/recommendations", "policy/suggestions", "policy/approvals", "permission_", "program_exception", "approval_mode", "approvalmode", "data.danger", "dzAsset", "permList", "peList", "recommendationList"} {
			if strings.Contains(string(data), gone) {
				t.Errorf("%s still has %s", file, gone)
			}
		}
	}
}

// The layers replace the old settings: nothing accepts or shows them any more.
func TestTheOldSettingsAreGone(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	const path = "/api/v1/admin/policy/settings"
	admin := map[string]string{"X-BAP-Admin-Token": "admin-secret-test"}
	adminPost := func(t *testing.T, s *Server, route string, body any) *httptest.ResponseRecorder {
		t.Helper()
		return call(s, http.MethodPost, route, body, admin)
	}
	for _, route := range []string{"/api/v1/policy/recommendations", "/api/v1/admin/policy/recommendations", "/api/v1/admin/policy/suggestions", "/api/v1/admin/policy/approvals"} {
		if w := adminPost(t, s, route, map[string]any{}); w.Code != http.StatusNotFound {
			t.Errorf("%s answered %d", route, w.Code)
		}
	}
	for name, body := range map[string]map[string]any{
		"approval mode":     {"approval_mode": "passkey"},
		"program exception": {"program_exception": map[string]any{"remove": "x"}},
		"danger":            {"danger": map[string]any{"asset_id": "a", "option": "audit-mode"}},
		"preset":            {"permission_preset": "developer"},
		"reset":             {"permission_reset": true},
		"toggle":            {"permission_tier": map[string]any{"id": "git-push", "tier": "allow"}},
	} {
		if w := adminPost(t, s, path, body); w.Code != http.StatusBadRequest {
			t.Errorf("%s answered %d: %s", name, w.Code, w.Body.String())
		}
	}
	if w := adminPost(t, s, path, map[string]any{"permission_tier": map[string]any{"id": "cmd.certutil", "tier": "deny"}}); w.Code != http.StatusOK {
		t.Fatalf("a command can still be denied: %d %s", w.Code, w.Body.String())
	}
	shown := call(s, http.MethodGet, path, nil, admin).Body.String()
	for _, key := range []string{"approved_effects", "permission_catalog", "permission_presets", "program_exceptions", "approval_mode", `"danger"`} {
		if strings.Contains(shown, key) {
			t.Errorf("settings still show %s", key)
		}
	}
}
