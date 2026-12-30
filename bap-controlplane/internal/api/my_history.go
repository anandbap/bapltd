package api

import (
	"crypto/subtle"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/session"
)

// "My history": a person signs in and reads their own sessions, prompts included, and nothing else.
// The sign-in is the grant: read-only, short, and tied to the verified email, not to a machine, so
// that an agent holding a workstation credential gets nothing from it.
//
// It uses the sign-ins already set up: Google and GitHub with the device portal's callback addresses,
// a company provider with the administrator sign-in's. The state says which this is.
const (
	myStatePrefix = "my."
	myStateCookie = "bap_my_state"
	myCookie      = "bap_my"
	myTime        = 15 * time.Minute
)

type mySession struct {
	Email string `json:"e"`
	Exp   int64  `json:"x"`
}

func (s *Server) registerMyHistory() {
	s.mux.HandleFunc("/my", s.handleMyHistory)
	s.mux.HandleFunc("/my/signin", s.handleMySignIn)
	s.mux.HandleFunc("/api/v1/my/link", s.handleMyLink)
	s.mux.HandleFunc("/my/machine", s.handleMyMachine)
}

// signInProviders lists who may vouch for a person. A company provider, once set up, is the only one: a
// personal account still listing a work address must not outlive the company account.
func (s *Server) signInProviders() []string {
	if cfg := s.GetOIDCConfig(); cfg.IssuerURL != "" && cfg.ClientID != "" {
		return []string{"company"}
	}
	var out []string
	for _, p := range []string{"google", "github"} {
		name := strings.ToUpper(p)
		if providerSetting(name+"_CLIENT_ID") != "" && providerSetting(name+"_CLIENT_SECRET") != "" {
			out = append(out, p)
		}
	}
	return out
}

func (s *Server) handleMySignIn(w http.ResponseWriter, r *http.Request) {
	provider := r.URL.Query().Get("provider")
	if !slices.Contains(s.signInProviders(), provider) {
		http.NotFound(w, r)
		return
	}
	state := myStatePrefix + newSignedState(s.mcpKey("my-signin"))
	to, err := s.authorizeURL(r, provider, state)
	if err != nil {
		writeError(w, http.StatusBadGateway, "The identity provider could not be reached")
		return
	}
	s.adminCookie(w, r, myStateCookie, state, http.SameSiteLaxMode, 600)
	if next := r.URL.Query().Get("next"); myNextAllowed(next) {
		s.adminCookie(w, r, myNextCookie, next, http.SameSiteLaxMode, 600)
	}
	http.Redirect(w, r, to, http.StatusFound)
}

// authorizeURL is where one of signInProviders signs someone in.
func (s *Server) authorizeURL(r *http.Request, provider, state string) (string, error) {
	if provider == "company" {
		return s.adminAuthorizeURL(state)
	}
	scheme := "http"
	if requestIsHTTPS(r) {
		scheme = "https"
	}
	social := url.Values{"response_type": {"code"}, "state": {state}, "redirect_uri": {scheme + "://" + r.Host + "/api/v1/auth/callback/" + provider},
		"client_id": {providerSetting(strings.ToUpper(provider) + "_CLIENT_ID")}}
	if provider == "github" {
		social.Set("scope", "user:email")
		return "https://github.com/login/oauth/authorize?" + social.Encode(), nil
	}
	social.Set("scope", "openid email")
	return "https://accounts.google.com/o/oauth2/v2/auth?" + social.Encode(), nil
}

// mySignInState reports whether a callback belongs to a sign-in this browser started here.
func (s *Server) mySignInState(r *http.Request) bool {
	state := r.URL.Query().Get("state")
	c, err := r.Cookie(myStateCookie)
	return err == nil && strings.HasPrefix(state, myStatePrefix) && subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) == 1 &&
		signedStateValid(s.mcpKey("my-signin"), strings.TrimPrefix(state, myStatePrefix), 10*time.Minute)
}

// finishMySignIn signs in the person the provider vouched for.
func (s *Server) finishMySignIn(w http.ResponseWriter, r *http.Request, email, provider string) {
	if !s.mySignInState(r) || email == "" || !slices.Contains(s.signInProviders(), provider) || s.sessionStore.IsUserRevoked(email) {
		writeError(w, http.StatusForbidden, "This sign-in could not be verified; start again at /my")
		return
	}
	log.Printf("[bapcontrolplane] %s signed in to their own history with %s", email, provider)
	s.adminCookie(w, r, myStateCookie, "", http.SameSiteLaxMode, -1)
	// Lax: the browser arrives here from the provider's site and must send it on the next page.
	s.adminCookie(w, r, myCookie, s.seal("my-history", mySession{Email: email, Exp: time.Now().Add(myTime).Unix()}), http.SameSiteLaxMode, int(myTime.Seconds()))
	to := "/my"
	if c, err := r.Cookie(myNextCookie); err == nil {
		if myNextAllowed(c.Value) {
			to = c.Value
		}
		s.adminCookie(w, r, myNextCookie, "", http.SameSiteLaxMode, -1)
	}
	http.Redirect(w, r, to, http.StatusFound)
}

var myPage = template.Must(template.New("my").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>My history</title>
<style>` + pageStyle + `</style></head><body>
<h1>My history</h1>
{{if not .Email}}<p>Sign in to see your own sessions.</p><ul>{{range .Providers}}<li><a href="/my/signin?provider={{.}}">Sign in with {{.}}</a></li>{{end}}</ul>
{{else}}<p>Signed in as {{.Email}}.</p>
{{if .Timeline}}<p><a href="/my">All sessions</a></p><table><tr><th>Time</th><th>What</th><th>Outcome</th></tr>
{{range .Timeline.Entries}}<tr><td>{{.Time}}</td><td class="text">{{if .Text}}{{.Kind}}: {{.Text}}{{else}}{{.Attempted}}{{end}}</td><td>{{.Outcome}}</td></tr>{{end}}</table>
{{else}}<table><tr><th>Session</th><th>Agent</th><th>Started</th></tr>
{{range .Sessions}}<tr><td><a href="/my?session_id={{.SessionID}}">{{.SessionID}}</a></td><td>{{.AppID}}</td><td>{{.StartedAt.Format "2006-01-02 15:04 MST"}}</td></tr>
{{else}}<tr><td colspan="3">No sessions are recorded under this email.</td></tr>{{end}}</table>{{end}}{{end}}
</body></html>`))

func (s *Server) handleMyHistory(w http.ResponseWriter, r *http.Request) {
	providers := s.signInProviders()
	if len(providers) == 0 || s.sessionStore == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	data := map[string]any{"Providers": providers}
	var who mySession
	if c, err := r.Cookie(myCookie); err == nil && s.open("my-history", c.Value, &who) && time.Now().Unix() <= who.Exp && who.Email != "" && !s.sessionStore.IsUserRevoked(who.Email) {
		data["Email"] = who.Email
		mine := func(sess *session.Session) bool { return sess != nil && strings.EqualFold(sess.UserEmail, who.Email) }
		if id := r.URL.Query().Get("session_id"); id != "" {
			sess, err := s.sessionStore.Get(id)
			if err != nil || !mine(sess) || s.auditStore == nil {
				writeError(w, http.StatusNotFound, "No such session")
				return
			}
			events := session.CanonicalPromptEvents(s.auditStore.ListBySession(id))
			// Recorded without the session ID, so that it does not show up in that session's own history.
			s.auditStore.Ingest([]audit.Event{{
				EventID: "evt-my-" + audit.UniqueSuffix(), Timestamp: time.Now().UTC().Format(time.RFC3339), UserEmail: who.Email,
				Source: "my_history", Executable: "history.self_view", FullCommand: "read own session " + id, Decision: "ALLOW",
			}})
			data["Timeline"] = buildSessionHistory(id, events, sess, s.sessionGrantEntries(id), true)
		} else {
			var list []*session.Session
			for _, sess := range s.sessionStore.List(0) {
				if mine(sess) && len(list) < 200 {
					list = append(list, sess)
				}
			}
			data["Sessions"] = list
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	if err := myPage.Execute(w, data); err != nil {
		log.Printf("[bapcontrolplane] my history page: %v", err)
	}
}
