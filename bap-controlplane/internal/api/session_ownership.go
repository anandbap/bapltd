package api

import (
	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/intent"
	"bap-controlplane/internal/session"
)

// visibleIntent returns a task's attestation if the caller may see it: the administrator (nil
// claims) any, a workstation those bound to its own usable sessions.
func (s *Server) visibleIntent(claims *authz.GrantClaims, taskID string) (*intent.IntentAttestation, bool) {
	att, err := s.intentMgr.GetAttestation(taskID)
	if err != nil {
		return nil, false
	}
	if claims != nil {
		if _, usable := s.usableSession(claims, att.SessionID); !usable {
			return nil, false
		}
	}
	return att, true
}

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
