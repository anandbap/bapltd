package dashboardui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// The control plane refuses a foreign origin, so the dashboard may only translate its own.
func TestDashboardTranslatesOnlyItsOwnOrigin(t *testing.T) {
	var got string
	upstream := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Get("Origin") })
	up, _ := url.Parse("http://control.test")
	handler := Handler(up, &mockRoundTripper{handler: upstream}, false)
	const own = "https://dash.test:8443" // the address the browser asked, over TLS
	for sent, want := range map[string]string{
		own:                         "http://control.test",
		"https://dash.test:9999":    "https://dash.test:9999",
		"http://dash.test:8443":     "http://dash.test:8443",
		"https://elsewhere.example": "https://elsewhere.example",
		"null":                      "null",
		"":                          "",
	} {
		for _, path := range []string{"/api/v1/tenancy/what-if", "/agents/app.js"} {
			got = "not forwarded"
			r := httptest.NewRequest("POST", own+path, nil)
			r.RemoteAddr = "127.0.0.1:40000"
			if sent != "" {
				r.Header.Set("Origin", sent)
			}
			handler.ServeHTTP(httptest.NewRecorder(), r)
			if got != want {
				t.Errorf("%s with origin %q: forwarded %q, want %q", path, sent, got, want)
			}
		}
	}
}
