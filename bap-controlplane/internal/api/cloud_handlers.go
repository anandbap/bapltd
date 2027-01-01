package api

// Cloud access through token trust (ADR-018): a second issuer that only clouds trust, and the route where
// the gateway trades an agent's grant for a role token.

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/cloudtoken"
)

// cloudIssuer is built from BAP_CLOUD_ISSUER_URL. It is nil, and the reply written, when cloud access is off.
func (s *Server) cloudIssuer(w http.ResponseWriter) *cloudtoken.Issuer {
	issuerURL := strings.TrimSpace(os.Getenv("BAP_CLOUD_ISSUER_URL"))
	if issuerURL == "" {
		writeError(w, http.StatusNotFound, "Cloud access is not configured")
		return nil
	}
	issuer, err := cloudtoken.New(s.minter.CloudKeySeed(), issuerURL)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return nil
	}
	return issuer
}

// handleCloudDiscovery and handleCloudJWKS are public: a cloud fetches them to check a token.
func (s *Server) handleCloudDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if issuer := s.cloudIssuer(w); issuer != nil {
		writeJSON(w, http.StatusOK, issuer.Discovery())
	}
}

func (s *Server) handleCloudJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if issuer := s.cloudIssuer(w); issuer != nil {
		writeJSON(w, http.StatusOK, issuer.JWKS())
	}
}

var iamRoleARN = regexp.MustCompile(`^arn:aws:iam::([0-9]{12}):role/([A-Za-z0-9+=,.@_/-]{1,128})$`)

// roleResource is the name grant rules use for an AWS role.
func roleResource(arn string) (string, error) {
	m := iamRoleARN.FindStringSubmatch(arn)
	if m == nil {
		return "", errors.New("role_arn must be an IAM role ARN")
	}
	return "aws://" + m[1] + "/role/" + m[2], nil
}

// roleID drops the session from an instance ID, so that a cloud trust policy can name the role.
func roleID(instanceID string) string {
	role, _, _ := strings.Cut(instanceID, "/session/")
	return role
}

// handleCloudToken gives the gateway, and only the gateway, a role token for an agent that holds a grant.
func (s *Server) handleCloudToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	gateway, ok := s.gatewayFor(r.Header.Get("X-BAP-Gateway-Token"))
	if !ok {
		writeError(w, http.StatusUnauthorized, "The gateway credential is required")
		return
	}
	r = withGateway(r, gateway)
	issuer := s.cloudIssuer(w)
	if issuer == nil {
		return
	}
	var req struct {
		Grant   string `json:"grant"`
		RoleARN string `json:"role_arn"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Body must be JSON with grant and role_arn")
		return
	}
	resource, err := roleResource(req.RoleARN)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	claims, err := s.minter.Verify(req.Grant)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "The grant is not valid")
		return
	}
	refuse := func(layer, reason string) {
		s.auditRefusal(layer, "CloudToken", "cloud.token "+resource+" for "+claims.Instance, reason)
		writeError(w, http.StatusForbidden, reason)
	}
	if !s.gatewayServesGrant(r, req.Grant) {
		writeError(w, http.StatusForbidden, wrongGatewayReason)
		return
	}
	if gateway != nil {
		s.auditGateway(gateway.ID, "ALLOW", "asked for a cloud token with grant "+claims.GrantID)
	}
	if !strings.HasPrefix(claims.Action, "aws.") {
		refuse(layerScopes, "the grant is not for an AWS call")
		return
	}
	if s.instances == nil || s.policyStore == nil {
		writeError(w, http.StatusServiceUnavailable, "Instance registry is unavailable")
		return
	}
	inst, ok := s.instances.Get(claims.Instance)
	if !ok || !s.instances.Usable(inst.ID) {
		refuse(layerRoleTrust, "the instance, or an ancestor of it, is unknown or revoked")
		return
	}
	if layer, reason := s.permissionRefusal(permissionQuery{inst: inst, action: "cloud.token", resource: resource,
		notEnforced: "cloud access needs enforced grant rules", skipScopes: true}); layer != "" {
		refuse(layer, reason)
		return
	}
	token, expires, err := issuer.Issue(roleID(inst.ID), time.Now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "The token could not be signed")
		return
	}
	if s.auditStore != nil {
		_, _ = s.auditStore.Ingest([]audit.Event{{
			Source: "controlplane-grants", Executable: "CloudToken", FullCommand: "cloud.token " + resource + " for " + inst.ID,
			Decision: "ALLOW", Reason: "grant " + claims.GrantID, Timestamp: time.Now().UTC().Format(time.RFC3339),
		}})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "expires_at": expires.Format(time.RFC3339)})
}
