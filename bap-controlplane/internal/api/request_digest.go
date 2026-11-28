package api

import (
	"fmt"
	"net/url"
	"regexp"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/authz"
)

var requestDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// recordConsumedRequest records which request a grant was used for. The action, resource and
// digest are what the caller of the consume route reported; that route does not authenticate it.
func (s *Server) recordConsumedRequest(claims *authz.GrantClaims, action, resource, digest string) {
	if s.auditStore == nil {
		return
	}
	action, resource = bounded(action), bounded(recordedResource(resource))
	_, _ = s.auditStore.Ingest([]audit.Event{{
		EventID:           fmt.Sprintf("evt-consume-%s-%d", claims.GrantID, time.Now().UnixNano()),
		Timestamp:         time.Now().UTC().Format(time.RFC3339),
		Source:            "grant_consume",
		AgentID:           claims.Sub,
		SessionID:         claims.SessionID,
		GrantID:           claims.GrantID,
		CanonicalAction:   action,
		CanonicalResource: resource,
		Executable:        "grant_consume",
		FullCommand:       fmt.Sprintf("GRANT_CONSUME grant=%s action=%q resource=%q request_digest=%s", claims.GrantID, action, resource, digest),
		Decision:          "CONSUMED",
		Reason:            "Request as reported by the caller of the consume route",
	}})
}

// recordedResource drops the parts of a URL that can carry a secret. The digest still covers the
// query.
func recordedResource(resource string) string {
	u, err := url.Parse(resource)
	if err != nil {
		return "[unrecordable resource]"
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	return u.String()
}

func bounded(value string) string {
	if len(value) > 512 {
		return value[:512] + "[truncated]"
	}
	return value
}
