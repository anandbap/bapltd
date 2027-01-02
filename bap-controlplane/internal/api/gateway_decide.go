package api

import (
	"net/http"
	"time"

	"bap-controlplane/internal/authz"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

// handleGatewayDecide answers for one request an agent made to a gateway with its identity token. It
// makes the grant the agent would have asked for, spends it at once, and answers as introspection
// does. The agent never holds a grant.
func (s *Server) handleGatewayDecide(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil || r.PostForm.Get("token") == "" {
		writeError(w, http.StatusBadRequest, "token is required (application/x-www-form-urlencoded)")
		return
	}
	f := r.PostForm
	token, action, resource, digest := f.Get("token"), f.Get("action"), f.Get("resource"), f.Get("request_digest")
	gateway := callingGateway(r)
	inactive := func(reason string) {
		writeJSON(w, http.StatusOK, map[string]any{"active": false, "bap_reason": reason})
	}
	if action == "" || resource == "" {
		inactive("action and resource are required")
		return
	}
	if digest != "" && !requestDigestPattern.MatchString(digest) {
		inactive("request_digest must be sha256: followed by 64 lowercase hex digits")
		return
	}
	who, err := s.minter.VerifyIdentity(token)
	if err != nil {
		inactive(err.Error())
		return
	}
	if gateway != nil && !gateway.serves(who.Aud) {
		s.auditGateway(gateway.ID, "DENY", "identity "+who.BAP.Instance+" is for another gateway ("+who.Aud+")")
		inactive(wrongGatewayReason)
		return
	}
	// The proof the agent made for its request to the gateway, used once.
	proof, err := jose.VerifyDPoP(f.Get("dpop"), f.Get("htm"), f.Get("htu"), token, who.Cnf.JKT, time.Now(), authz.DPoPWindow)
	if err != nil {
		inactive(err.Error())
		return
	}
	if err := s.minter.MarkDPoPUsed(proof.JKT, proof.Claims.Jti, proof.Claims.Iat); err != nil {
		inactive(err.Error())
		return
	}
	inst, ok := s.instances.Get(who.BAP.Instance)
	if !ok || inst.JKT != who.Cnf.JKT {
		inactive("unknown instance")
		return
	}
	// The session is the signed one, whatever the gateway was told.
	sessionID := firstNonEmpty(who.Sid, f.Get("session_id"))
	refuse := func(reason string) {
		s.recordAgentCall(inst, action, resource, sessionID, reason, nil)
		if gateway != nil {
			s.auditGateway(gateway.ID, "DENY", "identity "+inst.ID+": "+reason)
		}
		inactive(reason)
	}
	if s.fleetFrozen() {
		refuse("Fleet is frozen")
		return
	}
	if !s.instances.Usable(inst.ID) {
		refuse("Instance, or an ancestor of it, is revoked")
		return
	}
	agent, err := s.registry.Get(inst.Host)
	if err != nil || agent.Status != types.StatusActive || agent.RecoveryOnly {
		refuse("Host is not active")
		return
	}
	if s.registry.WorkstationBlocked(agent.InstanceID, agent.AppID, true) {
		refuse("Workstation is frozen or blocked by administrator")
		return
	}
	if reason := s.grantRuleRefusal(inst, action, resource); reason != "" {
		refuse(reason)
		return
	}
	scoped := *agent
	scoped.PublicKey = inst.PublicKey
	use := s.accessFor(inst, action, resource)
	grant, st, msg := s.issueGrant(r, &scoped, types.AcquireGrantRequest{
		AgentID: agent.AgentID, SessionID: sessionID, Action: action, Resource: resource, Audience: who.Aud, BinaryHash: inst.BinaryHash,
	}, authz.ForInstance(inst.ID, inst.Parent, inst.Assurance, inst.Tier), authz.NotAfter(use.until))
	if st != http.StatusOK {
		refuse(firstNonEmpty(msg, "the grant was not issued"))
		return
	}
	s.instances.RecordGrant(inst.ID, grant.GrantID, grant.ExpiresAt)
	s.auditAccessGrant(use, inst.ID, grant.GrantID)

	// Call rules, then one use, exactly as for a grant the agent presented itself.
	done, ok := s.gateCallAs(w, grant.Token, "instance:"+inst.ID, action, resource, digest, f.Get("fields"))
	if !ok {
		s.recordAgentCall(inst, action, resource, sessionID, "a call rule refused it, or a person must approve it", nil)
		return
	}
	claims, err := s.consumeAndRecord(grant.Token, action, resource, digest, func() (*authz.GrantClaims, error) {
		return s.minter.ConsumeWithDetails(grant.Token, action, resource, sessionID)
	}, keyExchange(r))
	if err != nil {
		done("")
		refuse(err.Error())
		return
	}
	done(claims.GrantID)
	if digest != "" {
		s.recordConsumedRequest(claims, action, resource, digest)
	}
	s.recordAgentCall(inst, action, resource, sessionID, "", &grant)
	if gateway != nil {
		s.auditGateway(gateway.ID, "ALLOW", "used grant "+claims.GrantID+" decided for "+inst.ID)
	}
	resp := s.introspection(claims, grant.Token)
	resp["bap_used"] = true
	resp["bap_containment"] = claims.Containment
	writeJSON(w, http.StatusOK, resp)
}
