package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/policy"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

// hostFromBearer authenticates the enrolled host from its workstation credential. The host credential
// proves which machine is asking; it is not what authorizes work. Each instance proves its own key.
func (s *Server) hostFromBearer(r *http.Request) (*types.RegisteredAgent, string, int, string) {
	if reason := s.hostNetworkRefusal(r); reason != "" {
		return nil, "", http.StatusForbidden, reason
	}
	token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	claims, err := s.minter.Verify(token)
	if err != nil || !authz.IsWorkstationCredential(claims) || claims.TokenUse != "workstation" {
		return nil, "", http.StatusUnauthorized, "Enrolled host bearer credential required"
	}
	agent, err := s.registry.Get(claims.AgentID)
	if err != nil {
		return nil, "", http.StatusNotFound, "Host is not enrolled: enroll it again with `bapedge register`. A control plane without durable storage forgets hosts when it restarts"
	}
	subject := agent.AgentID
	if agent.SPIFFEID != "" {
		subject = agent.SPIFFEID
	}
	if claims.Sub != subject || claims.AppID != agent.AppID || claims.InstanceID != agent.InstanceID {
		return nil, "", http.StatusUnauthorized, "Enrolled host bearer credential required"
	}
	if agent.Status != types.StatusActive || agent.RecoveryOnly {
		return nil, "", http.StatusForbidden, "Host is not active"
	}
	if s.fleetFrozen() {
		return nil, "", http.StatusForbidden, "Fleet is frozen"
	}
	return agent, token, 0, ""
}

func (s *Server) trustDomainOf(agent *types.RegisteredAgent) string {
	if u, err := url.Parse(agent.SPIFFEID); err == nil && u.Host != "" {
		return u.Host
	}
	return "bap.internal"
}

// proveKey verifies a DPoP proof made by the key with the given thumbprint, bound to this endpoint and
// to the host credential, and marks it used.
func (s *Server) proveKey(proof, path, hostToken, jkt string) error {
	res, err := jose.VerifyDPoP(proof, http.MethodPost, s.minter.Issuer()+path, hostToken, jkt, time.Now(), authz.DPoPWindow)
	if err != nil {
		return err
	}
	return s.minter.MarkDPoPUsed(res.JKT, res.Claims.Jti, res.Claims.Iat)
}

// handleRegisterInstance registers one running agent instance under an enrolled host. The instance
// proves it holds its own key. A subagent also names its parent and the parent proves its key, so a
// process that only has the host credential cannot attach itself to someone else's tree.
func (s *Server) handleRegisterInstance(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	agent, hostToken, status, msg := s.hostFromBearer(r)
	if status != 0 {
		writeError(w, status, msg)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	var req struct {
		Definition     string `json:"definition"`
		PublicKey      string `json:"public_key"`
		Proof          string `json:"proof"`
		ParentInstance string `json:"parent_instance,omitempty"`
		ParentProof    string `json:"parent_proof,omitempty"`
		AssuranceClaim string `json:"assurance_claim,omitempty"`
		Fingerprint    string `json:"fingerprint,omitempty"`
		Kind           string `json:"kind,omitempty"`
		Program        string `json:"program,omitempty"`
		// Runtime is a script's interpreter, Env the variables the agent has beyond the base list.
		Runtime   string   `json:"runtime,omitempty"`
		Env       []string `json:"env,omitempty"`
		SPIRESVID string   `json:"spire_jwt_svid,omitempty"`
		// RequestApproval asks for a request to be filed when this program has none.
		RequestApproval bool   `json:"request_approval,omitempty"`
		LocalID         string `json:"local_id,omitempty"`
		// Protected says the identity service found the program's file and folder closed to its user.
		Protected bool `json:"protected,omitempty"`
		// ChildRun is a program the parent instance started, as opposed to a subagent it named.
		ChildRun bool `json:"child_run,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}
	jkt := authz.PresenterJKT(req.PublicKey)
	if jkt == "" || req.Proof == "" {
		writeError(w, http.StatusBadRequest, "public_key must be a base64 Ed25519 key and needs a proof signed by it")
		return
	}
	if err := s.proveKey(req.Proof, "/api/v1/instances/register", hostToken, jkt); err != nil {
		writeError(w, http.StatusUnauthorized, "The instance does not prove possession of its key: "+err.Error())
		return
	}
	env, ok := envNames(req.Env)
	if !ok || len(req.Runtime) > 128 {
		writeError(w, http.StatusBadRequest, "env takes at most 64 variable names, and runtime a hash")
		return
	}
	caller := policy.RoleCaller{Name: req.Definition, Fingerprint: req.Fingerprint, Host: agent.AgentID, Runtime: req.Runtime, Env: env}
	var parent *instances.Instance
	if req.ChildRun && req.ParentInstance == "" {
		writeError(w, http.StatusBadRequest, "a child run needs its parent instance")
		return
	}
	if req.ParentInstance != "" {
		var ok bool
		parent, ok = s.instances.Get(req.ParentInstance)
		if !ok || parent.Host != agent.AgentID {
			writeError(w, http.StatusForbidden, "Unknown parent instance for this host")
			return
		}
		if req.ParentProof == "" {
			writeError(w, http.StatusUnauthorized, "A subagent must be registered with a proof from its parent's key")
			return
		}
		if err := s.proveKey(req.ParentProof, "/api/v1/instances/register", hostToken, parent.JKT); err != nil {
			writeError(w, http.StatusUnauthorized, "The parent does not prove possession of its key: "+err.Error())
			return
		}
		if !s.stillTrusted(parent) {
			writeError(w, http.StatusForbidden, "agent approval required: the parent's role no longer trusts it, so it can start no subagents")
			return
		}
		caller.ParentRole = parent.Definition
	}
	if req.LocalID != "" && (!strings.HasPrefix(req.LocalID, "local:") || len(req.LocalID) > 300) {
		writeError(w, http.StatusBadRequest, "local_id must be a local: ID of at most 300 characters")
		return
	}
	caller.LocalID = req.LocalID
	var definition string
	// inherited is a child run of code no administrator approved: it acts in its parent's role.
	inherited := false
	if req.ChildRun {
		caller.Name = instances.Definition(caller.Name)
		if decision, _ := s.policyStore.AgentDecision(caller); decision == policy.DecisionBlocked {
			writeJSON(w, http.StatusForbidden, &refusal{Error: "agent approval required: an administrator blocked this program", Decision: decision})
			return
		}
		role, approved := s.policyStore.AssumableRole(caller)
		if approved && caller.Fingerprint != "" {
			definition = role
		} else {
			definition, inherited = parent.Definition, true
		}
	} else {
		role, refused := s.approvalRefusal(caller, req.Program, req.Kind, req.RequestApproval)
		if refused != nil {
			writeJSON(w, http.StatusForbidden, refused)
			return
		}
		definition = role
	}
	tier := instances.TierLocal
	if !inherited && req.Protected && req.Fingerprint != "" && policy.UnderTrustedPlace(req.Program, s.policyStore.TrustedPlaces()) {
		tier = instances.TierEnterprise
	}
	// A SPIRE identity that does not check out refuses the registration; it never registers the
	// instance at a lower assurance than the caller expects.
	attestor := ""
	if req.SPIRESVID != "" {
		var err error
		if attestor, err = s.attestedBy(req.SPIRESVID, definition); err != nil {
			writeError(w, http.StatusForbidden, "SPIRE identity refused: "+err.Error())
			return
		}
	}
	in, err := s.instances.Register(instances.Request{
		AttestedBy:  attestor,
		TrustDomain: s.trustDomainOf(agent), Host: agent.AgentID,
		Definition: definition, Parent: req.ParentInstance, JKT: jkt, PublicKey: req.PublicKey,
		Claim: req.AssuranceClaim, Fingerprint: req.Fingerprint, Runtime: req.Runtime, Env: env,
		Tier: tier, Inherited: inherited,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.events.add("instance", agent.InstanceID, "agent instance registered: "+in.Definition)
	writeJSON(w, http.StatusOK, in)
}

// handleInstanceGrant issues a grant to a registered instance. The grant is bound to the instance's
// key, so only that instance can present it.
func (s *Server) handleInstanceGrant(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	agent, hostToken, status, msg := s.hostFromBearer(r)
	if status != 0 {
		if msg == "Fleet is frozen" {
			s.auditRefusal(layerKillSwitch, "ISSUE_GRANT", "instance grant", msg)
		}
		writeError(w, status, msg)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		types.AcquireGrantRequest
		InstanceID string `json:"instance_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}
	inst, ok := s.instances.Get(req.InstanceID)
	if !ok || inst.Host != agent.AgentID {
		writeError(w, http.StatusForbidden, "Unknown instance for this host")
		return
	}
	if !s.instances.Usable(inst.ID) {
		s.recordAgentCall(inst, req.Action, req.Resource, req.SessionID, "Instance, or an ancestor of it, is revoked", nil)
		writeError(w, http.StatusForbidden, "Instance, or an ancestor of it, is revoked")
		return
	}
	if err := s.proveKey(r.Header.Get("DPoP"), "/api/v1/instances/grants", hostToken, inst.JKT); err != nil {
		w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
		writeError(w, http.StatusUnauthorized, "The instance does not prove possession of its key: "+err.Error())
		return
	}
	if reason := s.grantRuleRefusal(inst, req.Action, req.Resource); reason != "" {
		s.recordAgentCall(inst, req.Action, req.Resource, req.SessionID, reason, nil)
		writeError(w, http.StatusForbidden, reason)
		return
	}
	scoped := *agent
	scoped.PublicKey = inst.PublicKey
	acquire := req.AcquireGrantRequest
	acquire.AgentID = agent.AgentID
	use := s.accessFor(inst, req.Action, req.Resource)
	resp, st, m := s.issueGrant(r, &scoped, acquire, authz.ForInstance(inst.ID, inst.Parent, inst.Assurance, inst.Tier), authz.NotAfter(use.until))
	if st != http.StatusOK {
		s.recordAgentCall(inst, req.Action, req.Resource, req.SessionID, firstNonEmpty(m, "the grant was not issued"), nil)
		if m == "" {
			return
		}
		if strings.HasPrefix(m, "{") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st)
			_, _ = w.Write([]byte(m))
			return
		}
		writeError(w, st, m)
		return
	}
	s.instances.RecordGrant(inst.ID, resp.GrantID, resp.ExpiresAt)
	s.auditAccessGrant(use, inst.ID, resp.GrantID)
	s.recordAgentCall(inst, req.Action, req.Resource, req.SessionID, "", &resp)
	writeJSON(w, http.StatusOK, map[string]any{
		"grant": resp, "instance_id": inst.ID, "assurance": inst.Assurance,
	})
}

// handleEndInstance closes an instance whose agent has exited. It takes the instance's own proof, so
// the host credential alone cannot end another agent.
func (s *Server) handleEndInstance(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	agent, hostToken, status, msg := s.hostFromBearer(r)
	if status != 0 {
		writeError(w, status, msg)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	var req struct {
		InstanceID string `json:"instance_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.InstanceID == "" {
		writeError(w, http.StatusBadRequest, "instance_id is required")
		return
	}
	inst, ok := s.instances.Get(req.InstanceID)
	if !ok || inst.Host != agent.AgentID {
		writeError(w, http.StatusForbidden, "Unknown instance for this host")
		return
	}
	if err := s.proveKey(r.Header.Get("DPoP"), "/api/v1/instances/end", hostToken, inst.JKT); err != nil {
		writeError(w, http.StatusUnauthorized, "The instance does not prove possession of its key: "+err.Error())
		return
	}
	ended, grants, err := s.instances.EndSubtree(inst.ID)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	for _, g := range grants {
		s.minter.RevokeGrant(g, "the agent process exited")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ended_instances": ended})
}

// handleInstanceStatus tells an enrolled host whether one of its own instances may keep running. The
// host's launcher asks, so that revoking a contained agent also stops its processes.
func (s *Server) handleInstanceStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	agent, _, status, msg := s.hostFromBearer(r)
	if status != 0 {
		writeError(w, status, msg)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	var req struct {
		InstanceID string `json:"instance_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.InstanceID == "" {
		writeError(w, http.StatusBadRequest, "instance_id is required")
		return
	}
	inst, ok := s.instances.Get(req.InstanceID)
	if !ok || inst.Host != agent.AgentID {
		writeError(w, http.StatusForbidden, "Unknown instance for this host")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"instance_id": inst.ID, "usable": s.instances.Usable(inst.ID)})
}

func (s *Server) handleListInstances(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	list := s.instances.List(r.URL.Query().Get("host"))
	writeJSON(w, http.StatusOK, map[string]any{"instances": list, "count": len(list)})
}

// handleRevokeInstance revokes an instance, every instance below it, and all their grants.
func (s *Server) handleRevokeInstance(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	var req struct {
		InstanceID string `json:"instance_id"`
		Reason     string `json:"reason,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.InstanceID == "" {
		writeError(w, http.StatusBadRequest, "instance_id is required")
		return
	}
	reason := req.Reason
	if reason == "" {
		reason = "Instance revoked by administrator"
	}
	revoked, grants, err := s.instances.RevokeSubtree(req.InstanceID, reason)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	var revokedGrants []string
	for _, g := range grants {
		revokedGrants = append(revokedGrants, s.minter.RevokeGrant(g, reason)...)
	}
	if len(revokedGrants) > 0 {
		s.recordRevocation(r, revokedGrants, reason)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"instance_id": req.InstanceID, "revoked_instances": revoked, "revoked_grants": revokedGrants, "status": "revoked",
	})
}
