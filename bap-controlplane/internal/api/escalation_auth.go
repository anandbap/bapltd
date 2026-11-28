package api

import (
	"net/http"

	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/hitl"
)

// resolvedWithAdminToken records how an escalation was decided. The token is shared and names no
// person.
const resolvedWithAdminToken = "administrator-token"

// adminOrWorkstation authenticates a caller of the escalation and token service routes: the
// administrator, for whom the claims are nil, or an enrolled workstation.
func (s *Server) adminOrWorkstation(w http.ResponseWriter, r *http.Request) (*authz.GrantClaims, bool) {
	if s.isAdminCaller(r) {
		return nil, true
	}
	claims, err := s.workstationIdentity(r)
	if err != nil {
		drainSmallRequestBody(r)
		writeError(w, http.StatusUnauthorized, "Valid enrolled workstation credential required")
		return nil, false
	}
	if s.registry.WorkstationBlocked(claims.InstanceID, claims.AppID, true) {
		drainSmallRequestBody(r)
		writeError(w, http.StatusForbidden, "Workstation frozen by administrator")
		return nil, false
	}
	return claims, true
}

func escalationRequester(claims *authz.GrantClaims) hitl.Requester {
	return hitl.Requester{InstanceID: claims.InstanceID, AppID: claims.AppID, UserEmail: claims.UserEmail}
}
