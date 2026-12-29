package api

import (
	"strings"
	"testing"
)

// A page served to a local program must not carry the admin token: an agent on this machine could
// read it and approve its own requests.
func TestDashboardPagesDoNotCarryTheAdminToken(t *testing.T) {
	s := setupTestServer()
	s.adminToken = "admin-token-that-must-stay-private"
	for _, page := range []string{"/dashboard/", "/dashboard/?v=v2", "/dashboard/?v=legacy", "/dashboard/v2/", "/dashboard/v3/"} {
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
