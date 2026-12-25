package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestSignInStateBelongsToTheBrowserThatConfirmed(t *testing.T) {
	confirmed := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oauth/start", nil)
	confirmed.AddCookie(&http.Cookie{Name: deviceConfirmCookie, Value: "attacker-browser"})
	state := deviceState(confirmed, "ABCD-1234")

	for cookie, want := range map[string]bool{"attacker-browser": true, "victim-browser": false, "": false} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/auth/callback/google?state="+url.QueryEscape(state), nil)
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: deviceConfirmCookie, Value: cookie})
		}
		if _, ok := deviceStateCode(r); ok != want {
			t.Errorf("browser %q: accepted = %v, want %v", cookie, ok, want)
		}
	}
}
