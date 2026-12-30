package api

import (
	"net/http"
	"testing"
)

// The console hides what a role may not do; this checks that the server is what refuses it.
func TestTheServerRefusesWhatV4Hides(t *testing.T) {
	s, _, _ := rolesServer(t)
	refused := func(who map[string]string, name, method, path string) {
		t.Helper()
		var body any
		if method == http.MethodPost {
			body = map[string]any{}
		}
		if code, got := as(s, who, method, path, body); code != http.StatusUnauthorized && code != http.StatusForbidden {
			t.Errorf("%s %s %s: %d %s", name, method, path, code, got)
		}
	}

	viewer := cookieFor(s, roleViewer)
	for _, path := range []string{
		"/api/v1/control/kill-switch", "/api/v1/control/quarantine", "/api/v1/agents/deregister",
		"/api/v1/admin/sync/request", "/api/v1/control/agent/kill", "/api/v1/instances/revoke",
		"/api/v1/grants/revoke", "/api/v1/admin/policy/settings",
	} {
		refused(viewer, "viewer", http.MethodPost, path)
	}
	refused(viewer, "viewer", http.MethodGet, "/api/v1/sts/inspector")
	refused(viewer, "viewer", http.MethodGet, "/api/v1/admin/agents/overview")

	enclave := cookieFor(s, roleEnclave, "payments-admins")
	for _, path := range []string{"/api/v1/home", "/api/v1/calls", "/api/v1/assurance", "/api/v1/sessions", "/api/v1/agents", "/api/v1/resources", "/api/v1/access/grants", "/api/v1/admin/health"} {
		refused(enclave, "enclave", http.MethodGet, path)
	}
	if code, body := as(s, enclave, http.MethodGet, "/api/v1/tenancy", nil); code != http.StatusOK {
		t.Errorf("enclave reading its tree: %d %s", code, body)
	}
}
