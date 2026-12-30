package api

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
)

// Enrollment from a workstation: `bapedge passkey enroll` asks for a one-time link with its
// workstation credential and the person adds a passkey in the browser, with no identity provider.
// The credential proves the machine, not the person, and any program on it may be the one asking,
// so the first passkey added this way waits for an administrator to confirm it.

const (
	passkeyLinkPath   = "/api/v1/my/passkey-link"
	passkeyEnrollPage = "/my/passkeys/enroll"
	enrollCookie      = "bap_passkey_enroll"
)

// enrollPass says whose passkey may be added, and from where. It opens nothing else: not the
// history and not the approval page.
type enrollPass struct {
	ID          string `json:"i"`
	Email       string `json:"e"`
	Workstation string `json:"w"`
	App         string `json:"a"`
	Exp         int64  `json:"x"`
}

func (s *Server) handlePasskeyLink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	claims, err := s.workstationIdentity(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "A workstation credential is required")
		return
	}
	if claims.UserEmail == "" {
		writeError(w, http.StatusForbidden, "This workstation has no user; enroll it with an email address")
		return
	}
	_, origin, err := s.passkeyRP()
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	// Lives no longer than used links are remembered.
	ticket := s.seal("passkey-link", enrollPass{ID: audit.UniqueSuffix(), Email: strings.ToLower(claims.UserEmail),
		Workstation: claims.InstanceID, App: claims.AppID, Exp: time.Now().Add(machineLinkTime).Unix()})
	writeJSON(w, http.StatusOK, map[string]string{"url": origin + passkeyEnrollPage + "?ticket=" + url.QueryEscape(ticket)})
}

// handlePasskeyEnrollLink spends the link and moves the pass into a cookie, out of the address bar.
func (s *Server) handlePasskeyEnrollLink(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var p enrollPass
	if !s.open("passkey-link", r.URL.Query().Get("ticket"), &p) || time.Now().Unix() > p.Exp ||
		s.minter.MarkDPoPUsed("passkey-link", p.ID, time.Now().Unix()) != nil {
		writeError(w, http.StatusForbidden, "This link has expired or was already used; run `bapedge passkey enroll` again")
		return
	}
	p.Exp = time.Now().Add(enrollTime).Unix()
	s.adminCookie(w, r, enrollCookie, s.seal("passkey-enroll-pass", p), http.SameSiteStrictMode, int(enrollTime.Seconds()))
	http.Redirect(w, r, "/my/passkeys", http.StatusFound)
}

// enroller is who may add a passkey here: the person signed in, or the person of the workstation
// that opened this browser. workstation is set only in the second case.
func (s *Server) enroller(r *http.Request) (email, workstation string, ok bool) {
	if email, ok := s.personSignedIn(r); ok {
		return email, "", true
	}
	var p enrollPass
	c, err := r.Cookie(enrollCookie)
	if err != nil || !s.open("passkey-enroll-pass", c.Value, &p) || time.Now().Unix() > p.Exp || p.Email == "" ||
		(s.sessionStore != nil && s.sessionStore.IsUserRevoked(p.Email)) || s.registry.WorkstationBlocked(p.Workstation, p.App, false) {
		return "", "", false
	}
	return p.Email, p.Workstation, true
}
