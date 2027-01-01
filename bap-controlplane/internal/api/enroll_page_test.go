package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The roles page issues a code with this body. A laptop using it must be enrolled under the
// person's email, and the code must work once.
func TestEnrollmentCodeFromRolesPage(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("test-admin", true)
	post := func(path, admin, body string) (int, map[string]any) {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if admin != "" {
			r.Header.Set("X-BAP-Admin-Token", admin)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	issue := `{"app_id":"workstation-desktop","agent_name":"Workstation","owner_email":"ann@example.test","permitted_scopes":["cli:exec","mcp:access"],"ttl_minutes":60}`
	if code, _ := post("/api/v1/agents/pre-register", "", issue); code != http.StatusUnauthorized && code != http.StatusForbidden {
		t.Fatalf("a code was issued without the admin token: %d", code)
	}
	code, issued := post("/api/v1/agents/pre-register", "test-admin", issue)
	otc, _ := issued["one_time_code"].(string)
	if code != http.StatusCreated || otc == "" || issued["expires_at"] == nil {
		t.Fatalf("issue: %d %v", code, issued)
	}
	enroll := `{"one_time_code":"` + otc + `","hostname":"ann-laptop","binary_hash":"` + strings.Repeat("0", 64) + `"}`
	code, enrolled := post("/api/v1/agents/register-edge", "", enroll)
	if code != http.StatusOK || enrolled["user_email"] != "ann@example.test" {
		t.Fatalf("enroll: %d %v", code, enrolled)
	}
	// The stored record, which the roles page lists, carries the person too.
	id, _ := enrolled["agent_id"].(string)
	stored, err := s.registry.Get(id)
	if err != nil || stored.UserEmail != "ann@example.test" || !strings.HasPrefix(stored.AgentName, "ann@example.test @ ann-laptop") {
		t.Fatalf("stored record: %+v %v", stored, err)
	}
	if code, _ = post("/api/v1/agents/register-edge", "", enroll); code != http.StatusUnauthorized {
		t.Fatalf("the code worked twice: %d", code)
	}
	for _, path := range []string{"/dashboard/", "/agents/app.js"} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		want := map[string]string{"/dashboard/": `id="enrollform"`, "/agents/app.js": "/api/v1/agents/pre-register"}[path]
		if !strings.Contains(w.Body.String(), want) {
			t.Fatalf("%s does not offer enrollment codes", path)
		}
	}
}
