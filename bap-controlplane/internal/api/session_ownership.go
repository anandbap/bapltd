package api

import (
	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/session"
)

// usableSession returns a session the caller may obtain or check tokens for. It must be registered,
// neither revoked nor closed, and, unless the caller is the administrator (nil claims), belong to
// the caller's workstation.
func (s *Server) usableSession(claims *authz.GrantClaims, sessionID string) (*session.Session, bool) {
	if s.sessionStore.IsRevoked(sessionID) {
		return nil, false
	}
	sess, err := s.sessionStore.GetSummary(sessionID)
	if err != nil || sess.Status == "revoked" || sess.Status == "closed" {
		return nil, false
	}
	if claims != nil && sess.InstanceID != claims.InstanceID {
		return nil, false
	}
	return sess, true
}
