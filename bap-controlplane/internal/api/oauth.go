package api

// Standards-based grant endpoints (ADR-012):
//
//   GET  /.well-known/oauth-authorization-server   RFC 8414 metadata
//   GET  /.well-known/jwks.json                     RFC 7517 issuer keys
//   POST /oauth2/token                              RFC 8693 token exchange (grants)
//   POST /oauth2/introspect                         RFC 7662 introspection (+ use)
//   GET  /oauth2/status/{epoch}                     Token Status List
//   GET  /.well-known/authzen-configuration         AuthZEN PDP metadata
//   POST /access/v1/evaluation                      AuthZEN Authorization API 1.0

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bap-controlplane/internal/authz"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

const tokenTypeJWT = "urn:ietf:params:oauth:token-type:jwt"

func (s *Server) registerOAuthRoutes() {
	s.mux.HandleFunc("/.well-known/oauth-authorization-server", s.handleASMetadata)
	s.mux.HandleFunc("/oauth2/authorize", s.ifMCP(s.handleMCPAuthorize))
	s.mux.HandleFunc("/oauth2/callback", s.ifMCP(s.handleMCPCallback))
	s.mux.HandleFunc("/.well-known/authzen-configuration", s.handleAuthZENMetadata)
	s.mux.HandleFunc("/oauth2/token", s.handleOAuthToken)
	s.mux.HandleFunc("/oauth2/introspect", s.requireGatewayOrAdmin(s.handleIntrospect))
	s.mux.HandleFunc("/oauth2/status/", s.handleStatusList)
	s.mux.HandleFunc("/access/v1/evaluation", s.requireGatewayOrAdmin(s.handleAuthZENEvaluation))
}

// handleASMetadata publishes RFC 8414 authorization server metadata.
func (s *Server) handleASMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	iss := s.minter.Issuer()
	meta := map[string]any{
		"issuer":                                iss,
		"jwks_uri":                              iss + "/.well-known/jwks.json",
		"token_endpoint":                        iss + "/oauth2/token",
		"introspection_endpoint":                iss + "/oauth2/introspect",
		"grant_types_supported":                 []string{types.RFC8693GrantTypeTokenExchange},
		"token_endpoint_auth_methods_supported": []string{"private_key_jwt"},
		"introspection_endpoint_auth_methods_supported": []string{"bearer"},
		"dpop_signing_alg_values_supported":             []string{jose.AlgEdDSA, jose.AlgES256},
		"authorization_details_types_supported":         []string{jose.OperationDetailType},
		"response_types_supported":                      []string{},
		"bap_default_grant_audience":                    s.minter.DefaultAudience(),
		"bap_status_list_uri":                           s.minter.StatusListURI(),
		"bap_access_evaluation_endpoint":                iss + "/access/v1/evaluation",
	}
	if mcp := s.mcpSettings(); mcp != nil {
		meta["authorization_endpoint"] = iss + "/oauth2/authorize"
		meta["response_types_supported"] = []string{"code"}
		meta["grant_types_supported"] = []string{"authorization_code", types.RFC8693GrantTypeTokenExchange}
		meta["code_challenge_methods_supported"] = []string{"S256"}
		meta["token_endpoint_auth_methods_supported"] = []string{"none", "private_key_jwt"}
		meta["client_id_metadata_document_supported"] = len(mcp.ClientMetadataHosts) > 0
		meta["authorization_response_iss_parameter_supported"] = true
	}
	writeJSON(w, http.StatusOK, meta)
}

// ifMCP hides a route until MCP sign-in is configured.
func (s *Server) ifMCP(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.mcpSettings() == nil {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

// handleGrantJWKS publishes the keys that verify grants (RFC 7517).
func (s *Server) handleGrantJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, s.minter.JWKS())
}

// handleStatusList serves this run's Token Status List.
func (s *Server) handleStatusList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	epoch := strings.TrimPrefix(r.URL.Path, "/oauth2/status/")
	tok, err := s.minter.StatusListToken(epoch, time.Now())
	if err != nil {
		// A list from an earlier run is gone; verifiers must refuse its grants.
		writeError(w, http.StatusNotFound, "Unknown status list")
		return
	}
	w.Header().Set("Content-Type", "application/statuslist+jwt")
	w.Header().Set("Cache-Control", "max-age=30")
	_, _ = w.Write([]byte(tok))
}

// presentation is one request to authorize against a grant.
type presentation struct {
	Token         string
	DPoP          string
	Method        string
	URI           string
	Action        string
	Resource      string
	SessionID     string
	RequestDigest string
	// Fields is the JSON object of the call's fields that call rules compare.
	Fields string
	// KeyExchange is that of the resource server's connection to this process, not of its client's.
	KeyExchange string
}

// authorizePresented verifies a grant and its presenter's proof, matches the
// operation, and spends one use. It is the single path behind introspection
// with use, AuthZEN evaluation and Envoy ext_authz.
func (s *Server) authorizePresented(w http.ResponseWriter, p presentation) (*authz.GrantClaims, bool, error) {
	if p.RequestDigest != "" && !requestDigestPattern.MatchString(p.RequestDigest) {
		return nil, false, errors.New("request digest must be sha256: followed by 64 lowercase hex digits")
	}
	done, ok := s.gateCall(w, p.Token, p.Action, p.Resource, p.RequestDigest, p.Fields)
	if !ok {
		return nil, true, nil
	}
	claims, err := s.consumePresentedGrant(p.Token, authz.PresentedRequest{DPoP: p.DPoP, Method: p.Method, URI: p.URI}, p.Action, p.Resource, p.SessionID, p.RequestDigest, p.KeyExchange)
	if err != nil {
		done("")
		return nil, false, err
	}
	done(claims.GrantID)
	if p.RequestDigest != "" {
		s.recordConsumedRequest(claims, p.Action, p.Resource, p.RequestDigest)
	}
	return claims, false, nil
}

// introspection returns the RFC 7662 response members for active claims.
func (s *Server) introspection(c *authz.GrantClaims, token string) map[string]any {
	j, _ := jose.Parse(token)
	out := map[string]any{}
	if j != nil {
		_ = json.Unmarshal(j.Payload, &out)
	}
	out["active"] = true
	out["token_type"] = "DPoP"
	if c.CnfJKT == "" {
		out["token_type"] = "Bearer"
	}
	return out
}

// handleIntrospect implements RFC 7662. A resource server that must count
// uses adds bap_use=true and the request it is authorizing; the grant is then
// matched, its presenter's DPoP proof verified, and one use spent atomically.
// Plain introspection spends nothing.
func (s *Server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil || r.PostForm.Get("token") == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "token is required (application/x-www-form-urlencoded)")
		return
	}
	f := r.PostForm
	token := f.Get("token")
	gateway := callingGateway(r)
	if strings.HasPrefix(token, mcpTokenPrefix) {
		var who mcpGrant
		if gateway != nil && s.mcpSettings() != nil && s.open("token", strings.TrimPrefix(token, mcpTokenPrefix), &who) && !gateway.serves(who.Resource) {
			s.auditGateway(gateway.ID, "DENY", "MCP token is for another server ("+who.Resource+")")
			writeJSON(w, http.StatusOK, map[string]any{"active": false, "bap_reason": wrongGatewayReason})
			return
		}
		s.introspectMCP(w, token, f.Get("bap_action"), mcpCall{
			ID: f.Get("bap_call_id"), Fields: f.Get("bap_fields"), Digest: f.Get("bap_request_digest"), Batched: f.Get("bap_batched") == "true",
			DPoP: f.Get("bap_dpop"), Method: f.Get("bap_htm"), Recheck: f.Get("bap_recheck") == "true",
		})
		return
	}
	if !s.gatewayServesGrant(r, token) {
		writeJSON(w, http.StatusOK, map[string]any{"active": false, "bap_reason": wrongGatewayReason})
		return
	}
	if f.Get("bap_use") != "true" {
		claims, err := s.activeGrantClaims(token)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"active": false})
			return
		}
		writeJSON(w, http.StatusOK, s.introspection(claims, token))
		return
	}
	if d := f.Get("bap_request_digest"); d != "" && !requestDigestPattern.MatchString(d) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "bap_request_digest must be sha256: followed by 64 lowercase hex digits")
		return
	}
	claims, handled, err := s.authorizePresented(w, presentation{
		Token: token, DPoP: f.Get("bap_dpop"), Method: f.Get("bap_htm"), URI: f.Get("bap_htu"),
		Action: f.Get("bap_action"), Resource: f.Get("bap_resource"), SessionID: f.Get("bap_session_id"),
		RequestDigest: f.Get("bap_request_digest"), Fields: f.Get("bap_fields"), KeyExchange: keyExchange(r),
	})
	if handled {
		return
	}
	if err != nil {
		// RFC 7662: an unusable token is reported inactive. The caller is an
		// authenticated resource server, so it also gets the reason to log.
		writeJSON(w, http.StatusOK, map[string]any{"active": false, "bap_reason": err.Error()})
		return
	}
	if gateway != nil {
		s.auditGateway(gateway.ID, "ALLOW", "used grant "+claims.GrantID)
	}
	resp := s.introspection(claims, token)
	resp["bap_used"] = true
	resp["bap_containment"] = claims.Containment
	writeJSON(w, http.StatusOK, resp)
}

// handleAuthZENMetadata publishes AuthZEN PDP metadata.
func (s *Server) handleAuthZENMetadata(w http.ResponseWriter, r *http.Request) {
	iss := s.minter.Issuer()
	writeJSON(w, http.StatusOK, map[string]any{
		"policy_decision_point":      iss,
		"access_evaluation_endpoint": iss + "/access/v1/evaluation",
	})
}

// authzenRequest is an AuthZEN Authorization API 1.0 evaluation request.
type authzenRequest struct {
	Subject struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"subject"`
	Action struct {
		Name string `json:"name"`
	} `json:"action"`
	Resource struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"resource"`
	Context struct {
		AccessToken   string `json:"access_token"`
		DPoP          string `json:"dpop"`
		Method        string `json:"htm"`
		URI           string `json:"htu"`
		SessionID     string `json:"session_id"`
		RequestDigest string `json:"request_digest"`
		Use           bool   `json:"use"`
		// Fields holds the call's fields that call rules compare.
		Fields json.RawMessage `json:"fields"`
	} `json:"context"`
}

// handleAuthZENEvaluation answers an AuthZEN access evaluation for a request
// that carries a BAP grant. The subject must be the grant's agent. With
// context.use the grant's use is spent, as with introspection.
func (s *Server) handleAuthZENEvaluation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req authzenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid AuthZEN request: "+err.Error())
		return
	}
	deny := func(reason string) {
		writeJSON(w, http.StatusOK, map[string]any{"decision": false, "context": map[string]any{"reason_admin": map[string]string{"en": reason}}})
	}
	if req.Context.AccessToken == "" {
		deny("context.access_token is required")
		return
	}
	if !s.gatewayServesGrant(r, req.Context.AccessToken) {
		deny(wrongGatewayReason)
		return
	}
	claims, err := s.activeGrantClaims(req.Context.AccessToken)
	if err != nil {
		deny(err.Error())
		return
	}
	if req.Subject.ID != "" && req.Subject.ID != claims.Workload() {
		deny("subject is not the grant's agent")
		return
	}
	if !req.Context.Use {
		if req.Context.SessionID != "" && claims.SessionID != "" && req.Context.SessionID != claims.SessionID {
			deny("session mismatch")
			return
		}
		if claims.Action != "" && req.Action.Name != "" && claims.Action != "*" && !strings.EqualFold(claims.Action, req.Action.Name) {
			deny("action not granted")
			return
		}
		if claims.Resource != "" && req.Resource.ID != "" && claims.Resource != "*" && !strings.EqualFold(claims.Resource, req.Resource.ID) {
			deny("resource not granted")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"decision": true, "context": map[string]any{"grant_id": claims.GrantID, "used": false}})
		return
	}
	claims, handled, err := s.authorizePresented(w, presentation{
		Token: req.Context.AccessToken, DPoP: req.Context.DPoP, Method: req.Context.Method, URI: req.Context.URI,
		Action: req.Action.Name, Resource: req.Resource.ID, SessionID: req.Context.SessionID, RequestDigest: req.Context.RequestDigest,
		Fields: string(req.Context.Fields), KeyExchange: keyExchange(r),
	})
	if handled {
		return
	}
	if err != nil {
		deny(err.Error())
		return
	}
	if g := callingGateway(r); g != nil {
		s.auditGateway(g.ID, "ALLOW", "used grant "+claims.GrantID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"decision": true, "context": map[string]any{"grant_id": claims.GrantID, "used": true}})
}

// handleOAuthToken is the RFC 8693 token endpoint: a request with a BAP operation in
// authorization_details is a grant request.
func (s *Server) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Failed to parse form: "+err.Error())
		return
	}
	if r.PostForm.Get("grant_type") == "authorization_code" && s.mcpSettings() != nil {
		s.handleMCPToken(w, r)
		return
	}
	if r.PostForm.Get("authorization_details") == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_authorization_details",
			"a grant request needs authorization_details of type "+jose.OperationDetailType)
		return
	}
	s.handleGrantExchange(w, r)
}

// handleGrantExchange issues a grant by RFC 8693 token exchange:
//
//	grant_type=urn:ietf:params:oauth:grant-type:token-exchange
//	subject_token=<workstation enrollment credential>  subject_token_type=urn:ietf:params:oauth:token-type:jwt
//	resource=<audience, RFC 8707>  authorization_details=[{"type":"urn:bap:operation:v1",...}]
//	session_id=<session>  DPoP: <proof with the key of a registered agent instance>
//
// The DPoP proof at the token endpoint says which agent instance is asking,
// and the grant is bound to that instance's key (RFC 9449 section 5).
func (s *Server) handleGrantExchange(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm
	if f.Get("grant_type") != types.RFC8693GrantTypeTokenExchange {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be "+types.RFC8693GrantTypeTokenExchange)
		return
	}
	if t := f.Get("subject_token_type"); t != tokenTypeJWT && t != types.RFC8693TokenTypeAccessToken {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "subject_token_type must be "+tokenTypeJWT)
		return
	}
	subjectToken := f.Get("subject_token")
	subject, err := s.minter.Verify(subjectToken)
	if err != nil || !authz.IsWorkstationCredential(subject) {
		if s.tryFederatedSVIDExchange(w, r, f, subjectToken) {
			return
		}
		writeOAuthError(w, http.StatusUnauthorized, "invalid_grant", "subject_token must be a valid workstation enrollment credential")
		return
	}
	// The DPoP header proves the instance's key; the credential needs the host's as well.
	if err := s.checkHostProof(r, f.Get("subject_token")); err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_grant", "subject_token is bound to a key; prove possession with an "+hostProofHeader+" header: "+err.Error())
		return
	}
	var details []jose.OperationDetail
	if err := json.Unmarshal([]byte(f.Get("authorization_details")), &details); err != nil || len(details) != 1 || details[0].Type != jose.OperationDetailType {
		writeOAuthError(w, http.StatusBadRequest, "invalid_authorization_details", "exactly one authorization_details entry of type "+jose.OperationDetailType+" is required")
		return
	}
	d := details[0]
	if len(d.Actions) > 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_authorization_details", "one action per grant")
		return
	}
	agent, ok := s.agentForCredential(subject)
	if !ok || agent.Status != types.StatusActive || agent.RecoveryOnly {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_grant", "subject_token does not belong to an active enrolled agent")
		return
	}
	inst, err := s.instanceForProof(r, agent)
	if errors.Is(err, errInstanceRevoked) || errors.Is(err, errWorkstationKey) {
		writeOAuthError(w, http.StatusForbidden, "access_denied", err.Error())
		return
	}
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_dpop_proof", err.Error())
		return
	}
	audience := f.Get("resource")
	if audience == "" && len(d.Locations) == 1 {
		audience = d.Locations[0]
	}
	req := types.AcquireGrantRequest{
		AgentID: agent.AgentID, BinaryHash: agent.EnrolledBinaryHash, SessionID: f.Get("session_id"),
		Resource: d.Identifier, Scopes: strings.Fields(f.Get("scope")), Audience: audience,
	}
	if len(d.Actions) == 1 {
		req.Action = d.Actions[0]
	}
	if d.Limits != nil {
		req.Constraints = &types.GrantConstraints{MaxUses: d.Limits.MaxUses, MaxAmount: d.Limits.MaxAmount}
	}
	if reason := s.grantRuleRefusal(inst, req.Action, req.Resource); reason != "" {
		s.recordAgentCall(inst, req.Action, req.Resource, req.SessionID, reason, nil)
		writeOAuthError(w, http.StatusForbidden, "access_denied", reason)
		return
	}
	scoped := *agent
	scoped.PublicKey = inst.PublicKey
	use := s.accessFor(inst, req.Action, req.Resource)
	resp, status, msg := s.issueGrant(r, &scoped, req, authz.ForInstance(inst.ID, inst.Parent, inst.Assurance, inst.Tier), authz.NotAfter(use.until))
	if status != http.StatusOK {
		s.recordAgentCall(inst, req.Action, req.Resource, req.SessionID, firstNonEmpty(msg, "the grant was not issued"), nil)
		writeOAuthError(w, status, "access_denied", msg)
		return
	}
	s.instances.RecordGrant(inst.ID, resp.GrantID, resp.ExpiresAt)
	s.auditAccessGrant(use, inst.ID, resp.GrantID)
	s.recordAgentCall(inst, req.Action, req.Resource, req.SessionID, "", &resp)
	issued, _ := s.minter.Verify(resp.Token)
	out := map[string]any{
		"access_token":      resp.Token,
		"issued_token_type": types.RFC8693TokenTypeAccessToken,
		"token_type":        "DPoP",
		"expires_in":        resp.TTLSecs,
		"scope":             strings.Join(issued.Scopes, " "),
	}
	if issued.CnfJKT == "" {
		out["token_type"] = "Bearer"
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// agentForCredential returns the registered agent a workstation credential
// was issued to.
func (s *Server) agentForCredential(c *authz.GrantClaims) (*types.RegisteredAgent, bool) {
	for _, agent := range s.registry.List() {
		subject := agent.AgentID
		if agent.SPIFFEID != "" {
			subject = agent.SPIFFEID
		}
		if subject == c.Sub && agent.AppID == c.AppID && agent.InstanceID == c.InstanceID {
			return agent, true
		}
	}
	return nil, false
}

// requestURI reconstructs the absolute URI a client sent, for DPoP htu.
func requestURI(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return (&url.URL{Scheme: scheme, Host: r.Host, Path: r.URL.Path, RawQuery: r.URL.RawQuery}).String()
}

// accessToken returns the token of an "Authorization: DPoP <t>" or
// "Authorization: Bearer <t>" header.
func accessToken(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	for _, scheme := range []string{"DPoP ", "Bearer "} {
		if len(h) > len(scheme) && strings.EqualFold(h[:len(scheme)], scheme) {
			return strings.TrimSpace(h[len(scheme):])
		}
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
