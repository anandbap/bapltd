package api

import (
	"net/http"

	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/intent"
	"bap-controlplane/internal/session"
)

// admitted reports whether a route guard lets this request through. If not, the guard has already
// written its refusal. It protects one method or sub-path of a handler.
func admitted(guard func(http.HandlerFunc) http.HandlerFunc, w http.ResponseWriter, r *http.Request) bool {
	ok := false
	guard(func(http.ResponseWriter, *http.Request) { ok = true })(w, r)
	return ok
}

// workstationUser is the person a workstation credential speaks for. One enrolled with a one-time
// code carries no email of its own, so the registered agent's owner stands in.
func (s *Server) workstationUser(claims *authz.GrantClaims) string {
	if claims.UserEmail != "" {
		return claims.UserEmail
	}
	agent, err := s.registry.Get(workstationAgent(claims))
	if err != nil {
		return ""
	}
	if agent.UserEmail != "" {
		return agent.UserEmail
	}
	return agent.OwnerEmail
}

// workstationAgent is the agent a workstation credential speaks for.
func workstationAgent(claims *authz.GrantClaims) string {
	if claims.AgentID != "" {
		return claims.AgentID
	}
	return claims.Sub
}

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
