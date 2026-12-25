package api

import (
	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/authz"
	"fmt"
	"time"
)

// This records admission only. A resource log or receipt is still required to
// establish that the operation actually reached and completed at the backend.
func (s *Server) recordResourceAuthorization(claims *authz.GrantClaims, action, resource, digest string, denied error, keyExchanges ...string) error {
	if s.auditStore == nil {
		return fmt.Errorf("audit store unavailable")
	}
	event := audit.Event{EventID: fmt.Sprintf("resource-auth-%s", audit.UniqueSuffix()), Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Source: "resource_authorization", ReportingLayer: "control-plane", Executable: "resource_authorization",
		CanonicalAction: bounded(action), CanonicalResource: bounded(recordedResource(resource)), Decision: "ADMITTED",
		Reason: "Verified presenter and grant; backend outcome is recorded separately", EvidenceGrade: "mediated"}
	if len(keyExchanges) > 0 {
		event.KeyExchange = keyExchanges[0]
	}
	if denied != nil {
		event.Decision = "DENIED"
		event.Reason = "Presenter, grant lifecycle or resource scope refused; no backend admission"
	}
	if claims != nil {
		event.GrantID = claims.GrantID
		// The instance the grant was issued to. On a refusal the presenter is unproven (it may hold a
		// stolen copy), so nothing that ties the attempt to a session or a person is recorded.
		event.SPIFFEID = claims.Instance
		if denied == nil {
			event.AgentID = claims.Sub
			event.InstanceID = claims.InstanceID
			event.SessionID = claims.SessionID
			event.UserEmail = claims.UserEmail
		}
		event.FullCommand = fmt.Sprintf("RESOURCE_AUTH grant=%s policy=%s expires=%d request_digest=%s", claims.GrantID, claims.PolicyVersion, claims.Exp, digest)
	}
	_, err := s.auditStore.Ingest([]audit.Event{event})
	return err
}
