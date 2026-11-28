package api

import (
	"net/http"
	"strings"

	"bap-controlplane/internal/authz"
)

// sessionReader identifies who is reading session data: an enrolled workstation by its claims, or
// the administrator by nil claims. Anyone else is refused.
func (s *Server) sessionReader(w http.ResponseWriter, r *http.Request) (*authz.GrantClaims, bool) {
	if claims, err := s.workstationIdentity(r); err == nil {
		return claims, true
	}
	return nil, admitted(s.requireAdminViewer, w, r)
}

// ownsSession reports whether a session belongs to the workstation, whatever its status.
func (s *Server) ownsSession(claims *authz.GrantClaims, sessionID string) bool {
	sess, err := s.sessionStore.GetSummary(sessionID)
	return err == nil && sess.InstanceID == claims.InstanceID
}

// mayReadSession admits the administrator, and a workstation to its own sessions.
func (s *Server) mayReadSession(w http.ResponseWriter, r *http.Request, sessionID string) bool {
	claims, ok := s.sessionReader(w, r)
	if ok && claims != nil && !s.ownsSession(claims, sessionID) {
		writeError(w, http.StatusForbidden, "Session belongs to another workstation")
		return false
	}
	return ok
}

// presentsWorkstationCredential reports whether the request carries an enrollment credential this
// control plane signed. A workstation that has been blocked still counts: it has to be able to read
// that it is blocked.
func (s *Server) presentsWorkstationCredential(r *http.Request) (*authz.GrantClaims, bool) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	claims, err := s.minter.Verify(token)
	if err != nil || !authz.IsWorkstationCredential(claims) {
		return nil, false
	}
	return claims, true
}

// withoutEmails drops the entries that are email addresses.
func withoutEmails(entries []string) []string {
	kept := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !strings.Contains(entry, "@") {
			kept = append(kept, entry)
		}
	}
	return kept
}
