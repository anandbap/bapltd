package api

// Named administrators: they sign in at the company's identity provider, and their group says whether
// they may change things or only look. Off unless BAP_ADMIN_GROUPS or BAP_VIEWER_GROUPS is set; the
// admin token keeps working, as the way in when the identity provider is down.
//
//	GET /admin/signin    to the identity provider
//	GET /admin/callback  back from it
//	GET /admin/me        who is signed in
//	GET /admin/signout
//
// A sign-in lasts an hour. Someone removed from the group keeps access until it ends. The control
// plane's origin check applies to these requests as to any other.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
)

const (
	adminSessionCookie = "bap_admin_session"
	adminStateCookie   = "bap_admin_signin"
	adminSessionTime   = time.Hour
	adminAuditedHeader = "X-Bap-Admin-Audited"
	roleAdmin          = "admin"
	roleViewer         = "viewer"
)

type adminSession struct {
	Email string `json:"e"`
	Role  string `json:"r"`
	Exp   int64  `json:"x"`
}

func envList(name string) []string {
	var out []string
	for _, v := range strings.Split(os.Getenv(name), ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func adminSignInOn() bool {
	return len(envList("BAP_ADMIN_GROUPS"))+len(envList("BAP_VIEWER_GROUPS")) > 0
}

func (s *Server) registerAdminSignIn() {
	s.mux.HandleFunc("/admin/signin", s.handleAdminSignIn)
	s.mux.HandleFunc("/admin/callback", s.handleAdminCallback)
	s.mux.HandleFunc("/admin/me", s.handleAdminMe)
	s.mux.HandleFunc("/admin/signout", s.handleAdminSignOut)
}

func (s *Server) adminCookie(w http.ResponseWriter, name, value string, sameSite http.SameSite, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true,
		Secure: strings.HasPrefix(s.minter.Issuer(), "https://"), SameSite: sameSite, MaxAge: age})
}

func (s *Server) handleAdminSignIn(w http.ResponseWriter, r *http.Request) {
	cfg := s.GetOIDCConfig()
	if !adminSignInOn() || cfg.IssuerURL == "" || cfg.ClientID == "" {
		http.NotFound(w, r)
		return
	}
	state := newSignedState(s.mcpKey("admin-signin"))
	to, err := s.adminAuthorizeURL(state)
	if err != nil {
		writeError(w, http.StatusBadGateway, "The identity provider could not be reached")
		return
	}
	s.adminCookie(w, adminStateCookie, state, http.SameSiteLaxMode, 600)
	http.Redirect(w, r, to, http.StatusFound)
}

// adminAuthorizeURL is where the company provider signs someone in, returning to /admin/callback.
func (s *Server) adminAuthorizeURL(state string) (string, error) {
	cfg := s.GetOIDCConfig()
	disc, err := discoverOIDC(cfg.IssuerURL)
	if err != nil || disc.AuthorizationEndpoint == "" {
		return "", errors.New("the identity provider could not be reached")
	}
	challenge := sha256.Sum256([]byte(keyed(s.mcpKey("admin-verifier"), state)))
	sep := "?"
	if strings.Contains(disc.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return disc.AuthorizationEndpoint + sep + url.Values{
		"response_type": {"code"}, "client_id": {cfg.ClientID}, "redirect_uri": {s.minter.Issuer() + "/admin/callback"},
		"scope": {"openid profile email"}, "state": {state}, "nonce": {keyed(s.mcpKey("admin-nonce"), state)},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}.Encode(), nil
}

func (s *Server) handleAdminCallback(w http.ResponseWriter, r *http.Request) {
	if state := r.URL.Query().Get("state"); strings.HasPrefix(state, myStatePrefix) {
		email := ""
		if s.mySignInState(r) {
			if who, err := s.oidcUser(r.URL.Query().Get("code"), s.minter.Issuer()+"/admin/callback",
				keyed(s.mcpKey("admin-verifier"), state), keyed(s.mcpKey("admin-nonce"), state)); err == nil {
				email = who.Email
			}
		}
		s.finishMySignIn(w, r, email, "company")
		return
	}
	if !adminSignInOn() {
		http.NotFound(w, r)
		return
	}
	state := r.URL.Query().Get("state")
	c, err := r.Cookie(adminStateCookie)
	if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 ||
		!signedStateValid(s.mcpKey("admin-signin"), state, 10*time.Minute) {
		writeError(w, http.StatusForbidden, "This sign-in expired or was not started in this browser")
		return
	}
	who, err := s.oidcUser(r.URL.Query().Get("code"), s.minter.Issuer()+"/admin/callback",
		keyed(s.mcpKey("admin-verifier"), state), keyed(s.mcpKey("admin-nonce"), state))
	if err != nil {
		log.Printf("[bapcontrolplane] admin sign-in: %v", err)
		writeError(w, http.StatusForbidden, "The sign-in could not be verified")
		return
	}
	in := func(env string) bool {
		return slices.ContainsFunc(envList(env), func(g string) bool { return slices.Contains(who.Groups, g) })
	}
	role := ""
	switch {
	case in("BAP_ADMIN_GROUPS"):
		role = roleAdmin
	case in("BAP_VIEWER_GROUPS"):
		role = roleViewer
	}
	if role == "" || who.Email == "" {
		writeError(w, http.StatusForbidden, "This account is in no administrator or viewer group")
		return
	}
	log.Printf("[bapcontrolplane] %s signed in as %s", who.Email, role)
	s.adminCookie(w, adminSessionCookie, s.seal("admin-session", adminSession{Email: who.Email, Role: role, Exp: time.Now().Add(adminSessionTime).Unix()}),
		http.SameSiteStrictMode, int(adminSessionTime.Seconds()))
	s.adminCookie(w, adminStateCookie, "", http.SameSiteLaxMode, -1)
	http.Redirect(w, r, "/", http.StatusFound)
}

// signedIn returns the signed-in person, if the request carries a live session.
func (s *Server) signedIn(r *http.Request) (adminSession, bool) {
	var who adminSession
	c, err := r.Cookie(adminSessionCookie)
	if err != nil || !adminSignInOn() || !s.open("admin-session", c.Value, &who) || time.Now().Unix() > who.Exp {
		return adminSession{}, false
	}
	return who, true
}

// holdsTokens marks the reads that return credentials, which only an administrator may see.
func holdsTokens(path string) bool {
	return strings.HasPrefix(path, "/api/v1/saas/") || strings.HasPrefix(path, "/api/v1/sts/")
}

func readOnly(r *http.Request) bool {
	return r.Method == http.MethodGet || r.Method == http.MethodHead
}

// signedInAdmin accepts an administrator, and records under their name each change they ask for.
func (s *Server) signedInAdmin(r *http.Request) bool {
	who, ok := s.signedIn(r)
	if !ok || who.Role != roleAdmin {
		return false
	}
	if !readOnly(r) && r.Header.Get(adminAuditedHeader) == "" && s.auditStore != nil {
		r.Header.Set(adminAuditedHeader, "1") // one record per request; the server removes any a caller sends
		_, _ = s.auditStore.Ingest([]audit.Event{{
			EventID: "admin-" + randomURLToken(12), Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Source: "controlplane-admin",
			UserEmail: who.Email, Executable: "admin.request", Decision: "allowed", FullCommand: auditName(r.Method + " " + r.URL.Path),
		}})
	}
	return true
}

func (s *Server) handleAdminMe(w http.ResponseWriter, r *http.Request) {
	who, ok := s.signedIn(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "Not signed in")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"email": who.Email, "role": who.Role})
}

func (s *Server) handleAdminSignOut(w http.ResponseWriter, r *http.Request) {
	s.adminCookie(w, adminSessionCookie, "", http.SameSiteStrictMode, -1)
	http.Redirect(w, r, "/", http.StatusFound)
}
