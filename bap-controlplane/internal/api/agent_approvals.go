package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/policy"
)

// approvalRefusal returns the role to register this program under, and why it may not have an
// identity, or "". With approval on, the role is one an admin's entry trusts this caller with. A refusal
// records the request for an admin. The words "agent approval required" tell bapedge to run the program
// anyway.
func (s *Server) approvalRefusal(caller policy.RoleCaller, program string) (string, string) {
	if !s.policyStore.GrantRules().ApprovalRequired() {
		if instances.Definition(caller.Name) == "" {
			return "", "name this agent with --definition: only an admin's approval can name it, and approval is off"
		}
		return caller.Name, ""
	}
	caller.Name = instances.Definition(caller.Name)
	if caller.Fingerprint == "" {
		return "", "agent approval required: this program could not be fingerprinted (an interpreter needs the script as its first argument)"
	}
	if role, ok := s.policyStore.AssumableRole(caller); ok {
		return role, ""
	}
	a, err := s.policyStore.RequestAgentApproval(caller, program)
	if err != nil {
		return "", "agent approval required: the request could not be recorded: " + err.Error()
	}
	return "", fmt.Sprintf("agent approval required: %q is not approved (request %s is %s)", caller.Name, a.ID, a.Status)
}

// stillTrusted reports whether a running instance's role, and that of every instance above it, still
// trusts it. So a block, an expiry or a new condition also stops an agent already running, and its
// subagents with it.
func (s *Server) stillTrusted(inst *instances.Instance) bool {
	for hops := 0; hops < 64; hops++ {
		caller := policy.RoleCaller{Name: inst.Definition, Fingerprint: inst.Fingerprint, Host: inst.Host}
		var parent *instances.Instance
		if inst.Parent != "" {
			p, ok := s.instances.Get(inst.Parent)
			if !ok {
				return false
			}
			parent, caller.ParentRole = p, p.Definition
		}
		if _, ok := s.policyStore.AssumableRole(caller); !ok || inst.Definition == "" {
			return false
		}
		if parent == nil {
			return true
		}
		inst = parent
	}
	return false
}

// handleAgentApprovals lists the requests and records an admin's decision.
func (s *Server) handleAgentApprovals(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"approvals": s.policyStore.AgentApprovals()})
	case http.MethodPost:
		var req struct {
			ID       string `json:"id"`
			Decision string `json:"decision"`
			Days     int    `json:"days"`
			Name     string `json:"name"`
			// Trust conditions. Left out, an entry keeps the one it has; "" removes it.
			OnlyHost   *string `json:"only_host"`
			ParentRole *string `json:"parent_role"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
			return
		}
		if req.ParentRole != nil {
			role := instances.Definition(*req.ParentRole)
			// A name that does not survive cleaning must not quietly remove the condition.
			if role == "" && *req.ParentRole != "" {
				writeError(w, http.StatusBadRequest, "parent_role is not a role name")
				return
			}
			req.ParentRole = &role
		}
		a, err := s.policyStore.DecideAgentApproval(req.ID, req.Decision, req.Days, instances.Definition(req.Name),
			policy.RoleTrust{OnlyHost: req.OnlyHost, ParentRole: req.ParentRole})
		if errors.Is(err, policy.ErrAgentApproval) {
			writeError(w, http.StatusBadRequest, "needs a known id, decision approve or block, and at most 30 days")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Failed to persist the decision: "+err.Error())
			return
		}
		decision := "ADMITTED"
		if a.Status == "blocked" {
			decision = "DENY"
		}
		if s.auditStore != nil {
			_, _ = s.auditStore.Ingest([]audit.Event{{
				Source: "controlplane-grants", Executable: "AGENT_APPROVAL", FullCommand: req.Decision + " " + a.Name + " " + a.ID,
				Decision: decision, Reason: "admin decided agent approval", Timestamp: time.Now().UTC().Format(time.RFC3339),
			}})
		}
		writeJSON(w, http.StatusOK, a)
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}
