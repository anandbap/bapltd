package dashboardui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// A sign-in made at the control plane is one cookie for the host, so the dashboard's own port has to
// forward the question of who it belongs to.
func TestDashboardForwardsWhoIsSignedIn(t *testing.T) {
	var cookie string
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie = r.Header.Get("Cookie")
		w.WriteHeader(http.StatusAccepted)
	})
	up, _ := url.Parse("http://control.test")
	for _, c := range []struct {
		path, from  string
		allowRemote bool
		want        int
	}{
		{"/admin/me", "127.0.0.1:40000", false, http.StatusAccepted},
		{"/admin/signout", "127.0.0.1:40000", false, http.StatusAccepted},
		{"/admin/me", "203.0.113.7:40000", false, http.StatusForbidden},
		{"/admin/me", "203.0.113.7:40000", true, http.StatusAccepted},
	} {
		cookie = ""
		handler := Handler(up, &mockRoundTripper{handler: upstream}, c.allowRemote)
		r := httptest.NewRequest("GET", c.path, nil)
		r.RemoteAddr = c.from
		r.Header.Set("Cookie", "session=abc")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != c.want || c.want == http.StatusAccepted && cookie != "session=abc" {
			t.Errorf("%s from %s, remote admin %v: %d, cookie %q", c.path, c.from, c.allowRemote, w.Code, cookie)
		}
	}
}
