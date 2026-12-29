package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type providerEmailKey struct{}

// The sign-in state names the device code and proves that this browser confirmed it. A provider
// link that someone else built carries their code but cannot carry this browser's value.
func deviceStateProof(cookie, userCode string) string {
	sum := sha256.Sum256([]byte(cookie + "|" + userCode))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// deviceState is the state to send to a provider. The caller has checked deviceConfirmed.
func deviceState(r *http.Request, userCode string) string {
	c, err := r.Cookie(deviceConfirmCookie)
	if err != nil {
		return ""
	}
	return userCode + "." + deviceStateProof(c.Value, userCode)
}

// deviceStatePrefix marks a device sign-in that returns to the company provider's one callback.
const deviceStatePrefix = "device."

// deviceStateCode returns the device code of a callback that belongs to this browser.
func deviceStateCode(r *http.Request) (string, bool) {
	state := strings.TrimPrefix(r.URL.Query().Get("state"), deviceStatePrefix)
	i := strings.LastIndex(state, ".")
	c, err := r.Cookie(deviceConfirmCookie)
	if i <= 0 || err != nil {
		return "", false
	}
	userCode := state[:i]
	return userCode, subtle.ConstantTimeCompare([]byte(state[i+1:]), []byte(deviceStateProof(c.Value, userCode))) == 1
}

// withProviderIdentity asks the identity provider who signed in, before the request takes its turn
// for the authority lock: a slow provider must not stop the control plane.
func (s *Server) withProviderIdentity(r *http.Request) *http.Request {
	var lookup func(r *http.Request, code string) string
	switch r.URL.Path {
	case "/api/v1/auth/callback/google":
		lookup = googleEmail
	case "/api/v1/auth/callback/github":
		lookup = githubEmail
		if state := r.URL.Query().Get("state"); strings.HasPrefix(state, myStatePrefix) || strings.HasPrefix(state, adminStatePrefix) {
			lookup = githubVerifiedEmail
		}
	default:
		return r
	}
	code := r.URL.Query().Get("code")
	_, device := deviceStateCode(r)
	if (!device && !s.mySignInState(r) && !s.adminSignInState(r)) || code == "" {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), providerEmailKey{}, lookup(r, code)))
}

func providerSetting(name string) string {
	if v := strings.TrimSpace(os.Getenv("BAP_" + name)); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(name))
}

// providerJSON sends one request to an identity provider and reads its answer.
func providerJSON(method, address, bearer string, form url.Values, out any) bool {
	req, err := http.NewRequest(method, address, strings.NewReader(form.Encode()))
	if err != nil {
		return false
	}
	req.Header.Set("Accept", "application/json")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := idpClient(5 * time.Second).Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(out) == nil
}

type providerToken struct {
	AccessToken string `json:"access_token"`
}

// googleEmail returns the verified email of the Google account behind code, or "".
func googleEmail(r *http.Request, code string) string {
	id, secret := providerSetting("GOOGLE_CLIENT_ID"), providerSetting("GOOGLE_CLIENT_SECRET")
	if id == "" || secret == "" {
		return ""
	}
	scheme := "http"
	if requestIsHTTPS(r) {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = "localhost:8080"
	}
	var token providerToken
	form := url.Values{"code": {code}, "client_id": {id}, "client_secret": {secret},
		"redirect_uri": {scheme + "://" + host + "/api/v1/auth/callback/google"}, "grant_type": {"authorization_code"}}
	if !providerJSON(http.MethodPost, "https://oauth2.googleapis.com/token", "", form, &token) || token.AccessToken == "" {
		return ""
	}
	var user struct {
		Email         string `json:"email"`
		VerifiedEmail bool   `json:"verified_email"`
	}
	if !providerJSON(http.MethodGet, "https://www.googleapis.com/oauth2/v2/userinfo", token.AccessToken, nil, &user) || !user.VerifiedEmail {
		return ""
	}
	return user.Email
}

// githubEmail returns the email of the GitHub account behind code, or "".
func githubEmail(_ *http.Request, code string) string {
	id, secret := providerSetting("GITHUB_CLIENT_ID"), providerSetting("GITHUB_CLIENT_SECRET")
	if id == "" || secret == "" {
		return ""
	}
	var token providerToken
	form := url.Values{"code": {code}, "client_id": {id}, "client_secret": {secret}}
	if !providerJSON(http.MethodPost, "https://github.com/login/oauth/access_token", "", form, &token) || token.AccessToken == "" {
		return ""
	}
	var user struct {
		Login string `json:"login"`
		Email string `json:"email"`
	}
	if !providerJSON(http.MethodGet, "https://api.github.com/user", token.AccessToken, nil, &user) {
		return ""
	}
	if user.Email != "" {
		return user.Email
	}
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if providerJSON(http.MethodGet, "https://api.github.com/user/emails", token.AccessToken, nil, &emails) {
		for _, e := range emails {
			if e.Primary && e.Verified && e.Email != "" {
				return e.Email
			}
		}
	}
	if user.Login != "" {
		return user.Login + "@users.noreply.github.com"
	}
	return ""
}

type githubAddress struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}

// githubVerifiedEmail is githubEmail for reading one's own history: only an address GitHub says it
// has verified, never the profile's text or a made-up one.
func githubVerifiedEmail(_ *http.Request, code string) string {
	id, secret := providerSetting("GITHUB_CLIENT_ID"), providerSetting("GITHUB_CLIENT_SECRET")
	if id == "" || secret == "" {
		return ""
	}
	var token providerToken
	form := url.Values{"code": {code}, "client_id": {id}, "client_secret": {secret}}
	if !providerJSON(http.MethodPost, "https://github.com/login/oauth/access_token", "", form, &token) || token.AccessToken == "" {
		return ""
	}
	var user struct {
		Email string `json:"email"`
	}
	var emails []githubAddress
	if !providerJSON(http.MethodGet, "https://api.github.com/user", token.AccessToken, nil, &user) ||
		!providerJSON(http.MethodGet, "https://api.github.com/user/emails", token.AccessToken, nil, &emails) {
		return ""
	}
	return pickVerified(user.Email, emails)
}

// pickVerified prefers the public address, which enrollment uses, and else the primary one.
func pickVerified(public string, emails []githubAddress) string {
	primary := ""
	for _, e := range emails {
		if !e.Verified {
			continue
		}
		if strings.EqualFold(e.Email, public) {
			return e.Email
		}
		if e.Primary {
			primary = e.Email
		}
	}
	return primary
}
