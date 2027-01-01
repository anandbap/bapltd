package dashboardui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestTheConsoleHasAPolicyLayersView(t *testing.T) {
	up, _ := url.Parse("http://127.0.0.1:1")
	handler := Handler(up, http.DefaultTransport, false)
	get := func(path string) string {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d", path, w.Code)
		}
		return w.Body.String()
	}
	for path, markers := range map[string][]string{
		"/dashboard/": {`data-view="policies/layers"`, `src="/dashboard/layers.js"`,
			`id="layTree"`, `id="layLevels"`, `id="layExceptions"`, `id="layWhatIf"`},
		"/dashboard/layers.js": {"/api/v1/tenancy", "/api/v1/tenancy/layer?node=", "/api/v1/tenancy/what-if"},
	} {
		body := get(path)
		for _, m := range markers {
			if !strings.Contains(body, m) {
				t.Errorf("%s lacks %s", path, m)
			}
		}
	}
}

// The control plane sees the dashboard's own address, so the dashboard has to hold this line.
func TestDashboardRefusesRemoteTenancyRequests(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})
	up, _ := url.Parse("http://control.test")
	for remote, allow := range map[bool]bool{false: false, true: true} {
		handler := Handler(up, &mockRoundTripper{handler: upstream}, remote)
		for _, path := range []string{"/api/v1/tenancy", "/api/v1/tenancy/layer", "/api/v1/tenancy/what-if"} {
			r := httptest.NewRequest("GET", path, nil)
			r.RemoteAddr = "203.0.113.7:40000"
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if (w.Code == http.StatusOK) != allow {
				t.Errorf("remote admin %v, %s: %d", remote, path, w.Code)
			}
		}
	}
}
