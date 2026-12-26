package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"bap-controlplane/internal/access"
	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/policy"
)

// accessUse is the approved access a grant relies on, if any.
type accessUse struct {
	id    string
	until time.Time
}

// accessFor is asked after the permission check, to end a grant when the access it relies on ends.
func (s *Server) accessFor(inst *instances.Instance, action, resource string) accessUse {
	reason, used := s.lineageRefusal(s.policyStore.GrantDecider(), inst, action, resource)
	if reason != "" {
		return accessUse{until: time.Now()} // lost since the check: the grant is born expired
	}
	if used == nil {
		return accessUse{}
	}
	return accessUse{id: used.ID, until: used.Until}
}

func (s *Server) auditAccess(decision, instanceID, user, what string) {
	if s.auditStore == nil {
		return
	}
	_, _ = s.auditStore.Ingest([]audit.Event{{
		Source: "controlplane-access", Executable: "ACCESS", InstanceID: instanceID, UserEmail: user,
		Decision: decision, FullCommand: what, Timestamp: time.Now().UTC().Format(time.RFC3339),
	}})
}

func (s *Server) auditAccessGrant(use accessUse, instanceID, grantID string) {
	if use.id != "" {
		s.auditAccess("ALLOW", instanceID, "", "grant "+grantID+" issued under access "+use.id)
	}
}

// handleAccessRequest lets a running instance ask for one operation no grant rule permits it.
func (s *Server) handleAccessRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	agent, hostToken, status, msg := s.hostFromBearer(r)
	if status != 0 {
		writeError(w, status, msg)
		return
	}
	var req struct {
		InstanceID string `json:"instance_id"`
		Action     string `json:"action"`
		Resource   string `json:"resource"`
		Purpose    string `json:"purpose"`
		Minutes    int    `json:"minutes,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}
	inst, ok := s.instances.Get(req.InstanceID)
	if !ok || inst.Host != agent.AgentID || !s.instances.Usable(inst.ID) {
		writeError(w, http.StatusForbidden, "Unknown or revoked instance for this host")
		return
	}
	if err := s.proveKey(r.Header.Get("DPoP"), "/api/v1/instances/access-requests", hostToken, inst.JKT); err != nil {
		w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
		writeError(w, http.StatusUnauthorized, "The instance does not prove possession of its key: "+err.Error())
		return
	}
	rules := s.policyStore.GrantDecider()
	if !rules.Enforced() {
		writeError(w, http.StatusConflict, "Grant rules are not enforced, so there is nothing to request")
		return
	}
	// An access fills only a missing permit, so refuse now what it could not change.
	if layer, reason := s.permissionRefusal(permissionQuery{inst: inst, action: req.Action, resource: req.Resource,
		scopes: agent.PermittedScopes, skipRules: true}); layer != "" {
		writeError(w, http.StatusForbidden, reason)
		return
	}
	if err := authz.CheckPermittedTarget(agent.PermittedScopes, req.Action, req.Resource); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	chain, ok := s.lineage(inst)
	if !ok {
		writeError(w, http.StatusForbidden, "grant rules: the instance's parent chain cannot be resolved")
		return
	}
	for _, level := range chain {
		subject := grantSubject(level)
		if reason := rules.Refusal(subject, req.Action, req.Resource); reason != "" && !rules.Unmatched(subject, req.Action, req.Resource) {
			writeError(w, http.StatusForbidden, reason)
			return
		}
	}
	if reason, used := s.lineageRefusal(rules, inst, req.Action, req.Resource); reason == "" && used == nil {
		writeError(w, http.StatusConflict, "The grant rules already allow this")
		return
	}
	// An access covers its holder and what it starts, never what started it.
	if len(chain) > 1 {
		if reason, _ := s.lineageRefusal(rules, chain[1], req.Action, req.Resource); reason != "" {
			writeError(w, http.StatusForbidden, "The agent that started this one must ask: its access covers its subagents. "+reason)
			return
		}
	}
	requester := firstNonEmpty(agent.UserEmail, agent.OwnerEmail)
	program := programKey(inst, requester)
	filed, adopted := s.access.Adopt(program, inst.ID, req.Action, req.Resource, s.agentExited)
	if !adopted {
		var err error
		filed, err = s.access.Open(access.Request{InstanceID: inst.ID, Requester: requester,
			Action: req.Action, Resource: req.Resource, Purpose: req.Purpose, Minutes: req.Minutes, Program: program})
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	s.auditAccess("REQUESTED", inst.ID, filed.Requester, "access "+filed.ID+" "+filed.Action+" "+filed.Resource)
	writeJSON(w, http.StatusOK, filed)
}

// programKey is the same for two runs of one program, on one host, for one person. Empty when the code
// could not be named.
func programKey(inst *instances.Instance, requester string) string {
	if inst.Fingerprint == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{inst.Host, inst.Definition, inst.Fingerprint, inst.Runtime,
		strings.Join(inst.Env, ","), strings.ToLower(requester)}, "\x00")))
	return hex.EncodeToString(sum[:16])
}

// agentExited is true only for an agent that ended by itself. One an administrator revoked leaves
// nothing behind.
func (s *Server) agentExited(id string) bool {
	inst, ok := s.instances.Get(id)
	return ok && inst.Status == "ended"
}

func (s *Server) handleListAccess(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	list := s.access.List()
	for i := range list {
		kept := list[i].Program != "" && (list[i].Status == access.Pending || list[i].Carry) && s.agentExited(list[i].InstanceID)
		if (list[i].Status == access.Active || list[i].Status == access.Pending) && !kept && !s.instances.Usable(list[i].InstanceID) {
			list[i].Status = access.Expired // it ended with its instance
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": list})
}

// handleAccessDecision serves {id}/decide and {id}/revoke, behind administrator authentication.
func (s *Server) handleAccessDecision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	id, verb, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/v1/access-requests/"), "/")
	who, signedIn := s.signedIn(r)
	signedIn = signedIn && who.Role == roleAdmin
	switch verb {
	case "revoke":
		by := "admin token"
		if signedIn {
			by = who.Email
		}
		before, _ := s.access.Get(id)
		ended, err := s.access.Revoke(id, by)
		if err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		if before.Status == access.Active {
			s.revokeInstanceGrants(ended.InstanceID, "Access "+ended.ID+" was revoked")
		}
		s.auditAccess("REVOKED", ended.InstanceID, by, "access "+ended.ID)
		writeJSON(w, http.StatusOK, ended)
	case "decide":
		if !signedIn {
			writeError(w, http.StatusForbidden, "Sign in as an administrator to decide: the admin token names no person")
			return
		}
		var body struct {
			Approve bool `json:"approve"`
			Minutes int  `json:"minutes,omitempty"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid JSON")
			return
		}
		target, err := s.access.Get(id)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		if body.Approve {
			if !s.instances.Usable(target.InstanceID) && (target.Program == "" || !s.agentExited(target.InstanceID)) {
				writeError(w, http.StatusConflict, "The agent that asked was revoked or cannot be identified again")
				return
			}
			setting := s.policyStore.WriteApproval()
			// An unknown requester may be the approver.
			if target.Requester == "" || strings.EqualFold(who.Email, target.Requester) {
				if setting.Approver == policy.ApproverOtherPerson {
					writeError(w, http.StatusForbidden, "Organization policy (other_person): someone else must approve, and the requester must be known")
					return
				}
				signedAt := who.Exp - int64(adminSessionTime/time.Second)
				if time.Now().Unix()-signedAt > int64(setting.SignInMaxAgeSeconds) {
					writeError(w, http.StatusUnauthorized, "Sign in again before approving your own request")
					return
				}
			}
		}
		decided, err := s.access.Decide(id, body.Approve, who.Email, body.Minutes)
		if err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		decision := "DENY"
		if body.Approve {
			decision = "APPROVED"
			if s.agentExited(decided.InstanceID) {
				s.access.Carry(decided.ID)
				decided.Carry = true
			}
		}
		s.auditAccess(decision, decided.InstanceID, who.Email, "access "+decided.ID+" "+decided.Action+" "+decided.Resource)
		writeJSON(w, http.StatusOK, decided)
	default:
		writeError(w, http.StatusNotFound, "Not found")
	}
}

// revokeInstanceGrants revokes the grants of an instance and of everything it started.
func (s *Server) revokeInstanceGrants(id, reason string) {
	list := s.instances.List("")
	parents := map[string]string{}
	for _, inst := range list {
		parents[inst.ID] = inst.Parent
	}
	for _, inst := range list {
		for at, hops := inst.ID, 0; at != "" && hops < 64; at, hops = parents[at], hops+1 {
			if at == id {
				for _, g := range inst.Grants {
					s.minter.RevokeGrant(g, reason)
				}
				break
			}
		}
	}
}
