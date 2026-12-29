package api

// Named administrators: they sign in, and their group at the company's identity provider says whether
// they may change things or only look. BAP_ADMIN_EMAILS names administrators by address, which is the
// only way with Google or GitHub: those sign-ins carry no groups. Off unless one of these is set; the
// admin token keeps working, as the way in when the identity provider is down.
//
//	GET /admin/signin    to the identity provider
//	GET /admin/callback  back from it
//	GET /admin/me        who is signed in
//	GET /admin/signout
//
// A sign-in lasts an hour. Revoking the person ends it at once; removal from a group or the list takes
// effect when it ends. The control
// plane's origin check applies to these requests as to any other.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"html/template"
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
	roleAdmin          = "realm-admin"
	roleViewer         = "realm-viewer"
	roleEnclave        = "enclave" // a session with no Realm role; its groups say which Enclaves
	adminStatePrefix   = "admin."
)

type adminSession struct {
	Email string `json:"e"`
	Role  string `json:"r"`
	// Groups are the ones an Enclave maps to a role. What they allow is looked up on each request.
	Groups []string `json:"g,omitempty"`
	Exp    int64    `json:"x"`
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

func (s *Server) adminSignInOn() bool {
	return len(envList("BAP_ADMIN_GROUPS"))+len(envList("BAP_VIEWER_GROUPS"))+len(envList("BAP_ADMIN_EMAILS")) > 0 || s.enclavesHaveAdministrators()
}

func (s *Server) registerAdminSignIn() {
	s.mux.HandleFunc("/admin/signin", s.handleAdminSignIn)
	s.mux.HandleFunc("/admin/callback", s.handleAdminCallback)
	s.mux.HandleFunc("/admin/me", s.handleAdminMe)
	s.mux.HandleFunc("/admin/signout", s.handleAdminSignOut)
}

func (s *Server) adminCookie(w http.ResponseWriter, r *http.Request, name, value string, sameSite http.SameSite, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true,
		Secure: requestIsHTTPS(r) || strings.HasPrefix(s.minter.Issuer(), "https://"), SameSite: sameSite, MaxAge: age})
}

func (s *Server) handleAdminSignIn(w http.ResponseWriter, r *http.Request) {
	providers := s.signInProviders()
	if !s.adminSignInOn() || len(providers) == 0 {
		http.NotFound(w, r)
		return
	}
	provider := r.URL.Query().Get("provider")
	if provider == "" && len(providers) == 1 {
		provider = providers[0]
	}
	if provider == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = adminChoicePage.Execute(w, providers)
		return
	}
	if !slices.Contains(providers, provider) {
		http.NotFound(w, r)
		return
	}
	state := adminStatePrefix + newSignedState(s.mcpKey("admin-signin"))
	to, err := s.authorizeURL(r, provider, state)
	if err != nil {
		writeError(w, http.StatusBadGateway, "The identity provider could not be reached")
		return
	}
	s.adminCookie(w, r, adminStateCookie, state, http.SameSiteLaxMode, 600)
	http.Redirect(w, r, to, http.StatusFound)
}

var adminChoicePage = template.Must(template.New("admin").Parse(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Administrator sign-in</title><meta name="viewport" content="width=device-width,initial-scale=1"><style>` + pageStyle + `</style></head>
<body><h1>Administrator sign-in</h1><ul>{{range .}}<li><a href="/admin/signin?provider={{.}}">Sign in with {{.}}</a></li>{{end}}</ul></body></html>`))

// adminSignInState reports whether a callback belongs to an administrator sign-in this browser started.
func (s *Server) adminSignInState(r *http.Request) bool {
	state := r.URL.Query().Get("state")
	c, err := r.Cookie(adminStateCookie)
	return err == nil && s.adminSignInOn() && strings.HasPrefix(state, adminStatePrefix) && subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) == 1 &&
		signedStateValid(s.mcpKey("admin-signin"), strings.TrimPrefix(state, adminStatePrefix), 10*time.Minute)
}

// finishAdminSignIn gives the person a role by their group or their address, or none.
func (s *Server) finishAdminSignIn(w http.ResponseWriter, r *http.Request, email, provider string, groups []string) {
	if !s.adminSignInState(r) || !slices.Contains(s.signInProviders(), provider) {
		writeError(w, http.StatusForbidden, "This sign-in expired or was not started in this browser")
		return
	}
	in := func(env string) bool {
		return slices.ContainsFunc(envList(env), func(g string) bool { return slices.Contains(groups, g) })
	}
	// An address makes an administrator only from Google or GitHub, which verify it. A company provider
	// may let people edit theirs without saying so, and it has groups.
	named := provider != "company" && slices.ContainsFunc(envList("BAP_ADMIN_EMAILS"), func(a string) bool { return strings.EqualFold(a, email) })
	role := ""
	switch {
	case named || in("BAP_ADMIN_GROUPS"):
		role = roleAdmin
	case in("BAP_VIEWER_GROUPS"):
		role = roleViewer
	}
	mapped := s.enclaveGroups(groups)
	if role == "" && len(mapped) > 0 {
		role = roleEnclave
	}
	if role == "" || email == "" || (s.sessionStore != nil && s.sessionStore.IsUserRevoked(email)) {
		writeError(w, http.StatusForbidden, "This account is not an administrator or viewer")
		return
	}
	log.Printf("[bapcontrolplane] %s signed in as %s with %s", email, role, provider)
	s.adminCookie(w, r, adminSessionCookie, s.seal("admin-session", adminSession{Email: email, Role: role, Groups: mapped, Exp: time.Now().Add(adminSessionTime).Unix()}),
		http.SameSiteStrictMode, int(adminSessionTime.Seconds()))
	s.adminCookie(w, r, adminStateCookie, "", http.SameSiteLaxMode, -1)
	http.Redirect(w, r, "/", http.StatusFound)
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
	if state := r.URL.Query().Get("state"); strings.HasPrefix(state, deviceStatePrefix) {
		s.finishDeviceSignIn(w, r, state)
		return
	}
	if !s.adminSignInOn() {
		http.NotFound(w, r)
		return
	}
	state := r.URL.Query().Get("state")
	if !s.adminSignInState(r) {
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
	s.finishAdminSignIn(w, r, who.Email, "company", who.Groups)
}

// signedIn returns the signed-in person, if the request carries a live session.
func (s *Server) signedIn(r *http.Request) (adminSession, bool) {
	var who adminSession
	c, err := r.Cookie(adminSessionCookie)
	if err != nil || !s.adminSignInOn() || !s.open("admin-session", c.Value, &who) || time.Now().Unix() > who.Exp ||
		(s.sessionStore != nil && s.sessionStore.IsUserRevoked(who.Email)) {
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
	nodes, err := s.tenancy.Enclaves()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	role, enclaves := who.Role, []map[string]string{}
	for _, n := range nodes {
		if held := enclaveRole(n, who.Groups); held != "" {
			enclaves = append(enclaves, map[string]string{"id": n.ID, "name": n.Name, "role": held})
			if role == roleEnclave || held == enclaveAdmin && role == enclaveViewer {
				role = held
			}
		}
	}
	if role == roleEnclave {
		writeError(w, http.StatusUnauthorized, "Not signed in")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"email": who.Email, "role": role, "enclaves": enclaves})
}

func (s *Server) handleAdminSignOut(w http.ResponseWriter, r *http.Request) {
	s.adminCookie(w, r, adminSessionCookie, "", http.SameSiteStrictMode, -1)
	http.Redirect(w, r, "/", http.StatusFound)
}
