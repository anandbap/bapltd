package api

import (
	"net/http"
	"strings"
	"testing"
)

// A page served to a local program must not carry the admin token: an agent on this machine could
// read it and approve its own requests.
func TestDashboardPagesDoNotCarryTheAdminToken(t *testing.T) {
	s := setupTestServer()
	s.adminToken = "admin-token-that-must-stay-private"
	for _, page := range []string{"/dashboard/", "/dashboard/?v=v2", "/dashboard/?v=legacy"} {
		w := serve(s, "GET", page, nil, nil) // serve() calls from loopback
		if w.Code != 200 {
			t.Fatalf("%s: %d", page, w.Code)
		}
		if strings.Contains(w.Body.String(), s.adminToken) {
			t.Errorf("%s carries the admin token", page)
		}
	}
	for _, old := range []string{"/dashboard/v1", "/dashboard/v1/", "/dashboard/legacy"} {
		if w := serve(s, "GET", old, nil, nil); w.Code != 307 || w.Header().Get("Location") != "/dashboard/" {
			t.Errorf("%s: %d %s", old, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestDashboardServesTheOneConsole(t *testing.T) {
	s := setupTestServer()
	for path, marker := range map[string]string{"/dashboard/": `id="homeWaiting"`, "/dashboard/calls.js": "BapCalls", "/dashboard/assurance.js": "BapAssurance",
		"/dashboard/nav.js": "BapNav", "/dashboard/v4.js": "BapShell", "/dashboard/home.js": "BapHome", "/dashboard/freeze.js": "BapFreeze", "/dashboard/setup.js": "BapSetup", "/dashboard/policy.js": "BapPolicy",
		"/dashboard/add-api.js": "BapAddApi", "/dashboard/inbox.js": "BapInbox", "/dashboard/sessions.js": "BapSessions",
		"/dashboard/machines.js": "BapMachines", "/dashboard/tokens.js": "BapTokens",
		"/dashboard/resources.js": "BapResources", "/dashboard/grants.js": "BapGrants",
		"/dashboard/health.js": "BapHealth", "/dashboard/ui.js": "BapUI", "/dashboard/console.css": ".side"} {
		if w := get(t, s, path); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), marker) {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

func TestOldConsoleAddressesRedirect(t *testing.T) {
	s := setupTestServer()
	for _, path := range []string{"/dashboard/v2", "/dashboard/v2/", "/dashboard/v3", "/dashboard/v3/", "/dashboard/v4", "/dashboard/v4/"} {
		if w := get(t, s, path); w.Code != http.StatusFound || w.Header().Get("Location") != "/dashboard/" {
			t.Errorf("%s: %d %s", path, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestOldPagesRedirectIntoTheConsole(t *testing.T) {
	s := setupTestServer()
	for path, want := range map[string]string{"/agents": "/dashboard/#agents", "/write-approvals": "/dashboard/#inbox"} {
		if w := get(t, s, path); w.Code != http.StatusFound || w.Header().Get("Location") != want {
			t.Errorf("%s: %d %s", path, w.Code, w.Header().Get("Location"))
		}
	}
}
