package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

type setupReply struct {
	Source    string          `json:"source"`
	Path      string          `json:"path"`
	Version   int             `json:"version"`
	Data      json.RawMessage `json:"data"`
	UpdatedBy string          `json:"updated_by"`
	Error     string          `json:"error"`
}

var setupAdmin = map[string]string{"X-BAP-Admin-Token": "admin-secret-test"}

// clearSetupFiles keeps the developer's own settings out of a test.
func clearSetupFiles(t *testing.T) {
	t.Helper()
	for _, name := range []string{"BAP_CALL_RULES_FILE", "BAP_REQUIRE_TASK", "BAP_GATEWAYS_FILE", "BAP_GATEWAY_TOKEN"} {
		t.Setenv(name, "")
	}
}

func setupGet(t *testing.T, s *Server, section string) setupReply {
	t.Helper()
	w := call(s, http.MethodGet, "/api/v1/setup/"+section, nil, setupAdmin)
	var out setupReply
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("GET %s: %d %s", section, w.Code, w.Body.String())
	}
	return out
}

func setupPut(s *Server, section string, expected int, data any) *httptest.ResponseRecorder {
	return call(s, http.MethodPut, "/api/v1/setup/"+section, map[string]any{"expected_version": expected, "data": data}, setupAdmin)
}

func TestSetupConflictIs409(t *testing.T) {
	clearSetupFiles(t)
	s, _ := newSettingsServer(t, t.TempDir())
	if got := setupGet(t, s, "tasks"); got.Source != "none" || got.Version != 0 {
		t.Fatalf("a new install has no settings: %+v", got)
	}
	if w := setupPut(s, "tasks", 0, map[string]any{"required": true}); w.Code != http.StatusOK {
		t.Fatalf("first save: %d %s", w.Code, w.Body.String())
	}
	w := setupPut(s, "tasks", 0, map[string]any{"required": false})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "reload") {
		t.Fatalf("second save: %d %s", w.Code, w.Body.String())
	}
	if got := setupGet(t, s, "tasks"); string(got.Data) != `{"required":true}` || got.UpdatedBy != "admin" {
		t.Fatalf("the first value must stay: %+v", got)
	}
}

func TestSetupRefusesWhatAFileWouldRefuse(t *testing.T) {
	clearSetupFiles(t)
	s, _ := newSettingsServer(t, t.TempDir())
	for name, data := range map[string]any{
		"unknown field": map[string]any{"rules": []any{}, "extra": 1},
		"no type":       map[string]any{"rules": []any{map[string]any{"action": "pay", "fields": map[string]any{"amount": map[string]any{}}}}},
	} {
		if w := setupPut(s, "call_rules", 0, data); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	if w := setupPut(s, "nothing", 0, map[string]any{}); w.Code != http.StatusNotFound {
		t.Errorf("unknown section: %d", w.Code)
	}
}

func TestSetupIsReadOnlyWhileAFileIsSet(t *testing.T) {
	clearSetupFiles(t)
	setCallRules(t, refundRules)
	s, _ := newSettingsServer(t, t.TempDir())
	if got := setupGet(t, s, "call_rules"); got.Source != "file" || got.Path != os.Getenv("BAP_CALL_RULES_FILE") || !strings.Contains(string(got.Data), "orders.refund") {
		t.Fatalf("%+v", got)
	}
	w := setupPut(s, "call_rules", 0, map[string]any{"rules": []any{}})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "Bring these settings into the console") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestImportMovesTheFileIntoTheConsole(t *testing.T) {
	clearSetupFiles(t)
	setCallRules(t, refundRules)
	s, _ := newSettingsServer(t, t.TempDir())
	if w := call(s, http.MethodPost, "/api/v1/setup/call_rules/import", nil, setupAdmin); w.Code != http.StatusOK {
		t.Fatalf("import: %d %s", w.Code, w.Body.String())
	}
	if err := os.WriteFile(os.Getenv("BAP_CALL_RULES_FILE"), []byte(`{"rules":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := setupGet(t, s, "call_rules"); got.Source != "console" || got.Version != 1 {
		t.Fatalf("%+v", got)
	}
	if rules, err := s.matchingCallRules("orders.refund", "/orders/7/refund"); err != nil || len(rules) != 1 {
		t.Fatalf("editing the file must change nothing: %v %d", err, len(rules))
	}
	if w := call(s, http.MethodPost, "/api/v1/setup/call_rules/import", nil, setupAdmin); w.Code != http.StatusConflict {
		t.Fatalf("a second import: %d", w.Code)
	}
}

func TestBrokenRulesFileStillRefusesCalls(t *testing.T) {
	clearSetupFiles(t)
	s, grant := markedFixture(t, "")
	s.SetAdminSecurity("admin-secret-test", false)
	setCallRules(t, `{"rules":`)
	if code, _ := markedCall(t, s, grant, `{"amount":50}`, refundDigest); code != http.StatusForbidden {
		t.Fatalf("the call ran: %d", code)
	}
	got := setupGet(t, s, "call_rules")
	if got.Source != "file" || got.Path == "" || !strings.Contains(got.Error, "call rules") {
		t.Fatalf("the screen must say which file and why: %+v", got)
	}
}

func TestTaskSwitchFromTheConsoleTakesEffect(t *testing.T) {
	clearSetupFiles(t)
	s, _ := newSettingsServer(t, t.TempDir())
	q := permissionQuery{skipKillSwitch: true, skipRoleTrust: true, skipRules: true, skipScopes: true,
		checkTask: true, sessionID: "sess-task", action: "GET", env: "dev"}
	if layer, _ := s.permissionRefusal(q); layer != "" {
		t.Fatalf("before: %s", layer)
	}
	if w := setupPut(s, "tasks", 0, map[string]any{"required": true}); w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	if layer, _ := s.permissionRefusal(q); layer != layerTask {
		t.Fatalf("a call with no task must be refused: %q", layer)
	}
}

func TestSetupChangeIsInTheAuditLog(t *testing.T) {
	clearSetupFiles(t)
	s, _ := newSettingsServer(t, t.TempDir())
	if w := setupPut(s, "tasks", 0, map[string]any{"required": true}); w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	for _, ev := range s.auditStore.List(0) {
		if ev.Executable == "setup_change" && ev.UserEmail == "admin" && strings.Contains(ev.FullCommand, "tasks") {
			return
		}
	}
	t.Fatal("the change is not in the log")
}

func TestViewerCannotChangeSetup(t *testing.T) {
	clearSetupFiles(t)
	s, _, _ := rolesServer(t)
	viewer := cookieFor(s, roleViewer)
	if code, body := as(s, viewer, http.MethodGet, "/api/v1/setup/tasks", nil); code != http.StatusOK {
		t.Fatalf("a viewer may read: %d %s", code, body)
	}
	for method, path := range map[string]string{http.MethodPut: "/api/v1/setup/tasks", http.MethodPost: "/api/v1/setup/tasks/import"} {
		if code, body := as(s, viewer, method, path, map[string]any{"expected_version": 0, "data": map[string]any{"required": false}}); code != http.StatusUnauthorized && code != http.StatusForbidden {
			t.Errorf("%s %s: %d %s", method, path, code, body)
		}
	}
}
