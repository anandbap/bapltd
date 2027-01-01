package dashboardui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type mockRoundTripper struct {
	handler http.Handler
}

func (m *mockRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	m.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestDashboardServesAssetsAndProxiesAPI(t *testing.T) {
	var expectedHost string
	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != expectedHost {
			t.Errorf("proxy did not rewrite host: %q", r.Host)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"upstream"}`))
	})
	upstream := httptest.NewServer(upstreamHandler)
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	expectedHost = target.Host
	handler := Handler(target, &mockRoundTripper{handler: upstreamHandler}, false)
	for path, marker := range map[string]string{"/dashboard/showcase.html": "Five-layer defense showcase", "/dashboard/showcase.js": "bap-defense-showcase/v1"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest("GET", path, nil))
		if response.Code != 200 || !strings.Contains(response.Body.String(), marker) {
			t.Fatalf("showcase asset %s: %d", path, response.Code)
		}
	}

	// The roles script comes from the control plane, on the dashboard's own port.
	script := httptest.NewRecorder()
	handler.ServeHTTP(script, httptest.NewRequest("GET", "/agents/app.js", nil))
	if script.Code != 200 || !strings.Contains(script.Body.String(), "upstream") {
		t.Fatalf("/agents/app.js was not forwarded: %d", script.Code)
	}

	api := httptest.NewRecorder()
	handler.ServeHTTP(api, httptest.NewRequest("GET", "/api/v1/health", nil))
	if api.Code != 200 || !strings.Contains(api.Body.String(), "upstream") {
		t.Fatalf("proxied API response: %d %s", api.Code, api.Body.String())
	}

	config := httptest.NewRecorder()
	handler.ServeHTTP(config, httptest.NewRequest("GET", "/dashboard-config", nil))
	if config.Code != 200 || !strings.Contains(config.Body.String(), upstream.URL) {
		t.Fatalf("dashboard config response: %d %s", config.Code, config.Body.String())
	}

	inspector := httptest.NewRecorder()
	handler.ServeHTTP(inspector, httptest.NewRequest("GET", "/inspector", nil))
	if inspector.Code != 302 || !strings.Contains(inspector.Header().Get("Location"), "/dashboard/") {
		t.Fatalf("expected redirect to /dashboard/, got: %d %s", inspector.Code, inspector.Body.String())
	}

	inspectorV2 := httptest.NewRecorder()
	handler.ServeHTTP(inspectorV2, httptest.NewRequest("GET", "/inspector_v2", nil))
	if inspectorV2.Code != 302 || !strings.Contains(inspectorV2.Header().Get("Location"), "/dashboard/") {
		t.Fatalf("expected redirect to /dashboard/, got: %d %s", inspectorV2.Code, inspectorV2.Body.String())
	}

	// Retired v1 addresses land on the console.
	for _, path := range []string{"/dashboard/v1", "/dashboard/v1/?persona=cio", "/dashboard/legacy", "/dashboard/legacy/"} {
		old := httptest.NewRecorder()
		handler.ServeHTTP(old, httptest.NewRequest("GET", path, nil))
		if old.Code != 307 || old.Header().Get("Location") != "/dashboard/" {
			t.Fatalf("%s: %d %s", path, old.Code, old.Header().Get("Location"))
		}
	}
	legacy := httptest.NewRecorder()
	handler.ServeHTTP(legacy, httptest.NewRequest("GET", "/dashboard/?v=legacy", nil))
	if legacy.Code != 200 || !strings.Contains(legacy.Body.String(), `id="homeWaiting"`) {
		t.Fatalf("?v=legacy should serve the console: %d", legacy.Code)
	}
}

func TestRemoteAdministrativeProxyIsDeniedByDefault(t *testing.T) {
	target, _ := url.Parse("http://127.0.0.1:1")
	handler := Handler(target, http.DefaultTransport, false)
	r := httptest.NewRequest("POST", "/api/v1/control/kill-switch", strings.NewReader(`{"enabled":true}`))
	r.RemoteAddr = "203.0.113.9:1234"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("remote admin request status %d, want 403", w.Code)
	}
}

func TestDashboardServesTheOneConsole(t *testing.T) {
	target, _ := url.Parse("http://127.0.0.1:1")
	handler := Handler(target, http.DefaultTransport, false)
	for _, path := range []string{"/dashboard/", "/dashboard/?v=v2", "/dashboard/?persona=cio"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `id="homeWaiting"`) {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
}

func TestOldConsoleAddressesRedirect(t *testing.T) {
	target, _ := url.Parse("http://127.0.0.1:1")
	handler := Handler(target, http.DefaultTransport, false)
	for path, want := range map[string]string{
		"/dashboard/v2": "/dashboard/", "/dashboard/v2/": "/dashboard/",
		"/dashboard/v3": "/dashboard/", "/dashboard/v3/": "/dashboard/",
		"/dashboard/v4": "/dashboard/", "/dashboard/v4/": "/dashboard/",
		"/agents": "/dashboard/#agents", "/write-approvals": "/dashboard/#inbox",
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusFound || w.Header().Get("Location") != want {
			t.Errorf("%s: %d %q", path, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestAdminAssetAndRemoteApprovalBoundary(t *testing.T) {
	target, _ := url.Parse("http://127.0.0.1:1")
	handler := Handler(target, http.DefaultTransport, false)
	for _, path := range []string{"/api/v1/escalation/resolve", "/api/v1/escalation/requests", "/api/v1/policies/cedar/deploy", "/api/v1/policies/cedar/simulate", "/api/v1/setup/tasks", "/api/v1/setup/check", "/api/v1/policy/restore"} {
		r := httptest.NewRequest("POST", path, strings.NewReader(`{}`))
		r.RemoteAddr = "203.0.113.9:1234"
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("remote %s: %d", path, w.Code)
		}
	}
	for path, content := range map[string]string{"/dashboard/": "id=\"viewAdmin\"", "/dashboard/admin.js": "escalation_id:id"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), content) {
			t.Fatalf("admin asset %s: %d", path, w.Code)
		}
	}
}
