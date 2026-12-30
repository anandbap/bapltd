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
	for _, page := range []string{"/dashboard/", "/dashboard/?v=v2", "/dashboard/?v=legacy", "/dashboard/v2/", "/dashboard/v3/", "/dashboard/v4/"} {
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

func TestV4IsServedAndV3IsStillTheDefault(t *testing.T) {
	s := setupTestServer()
	for path, title := range map[string]string{"/dashboard/v4/": "BAP Console v4", "/dashboard/": "Agent Watch V3", "/dashboard/calls.js": "BapCalls", "/dashboard/assurance.js": "BapAssurance",
		"/dashboard/nav.js": "BapNav", "/dashboard/v4.js": "BapShell", "/dashboard/home.js": "BapHome", "/dashboard/sessions.js": "BapSessions",
		"/dashboard/machines.js": "BapMachines", "/dashboard/tokens.js": "BapTokens",
		"/dashboard/resources.js": "BapResources", "/dashboard/grants.js": "BapGrants",
		"/dashboard/health.js": "BapHealth"} {
		if w := get(t, s, path); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), title) {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	if w := get(t, s, "/dashboard/v4?session=a"); w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != "/dashboard/v4/?session=a" {
		t.Errorf("/dashboard/v4: %d %s", w.Code, w.Header().Get("Location"))
	}
}
