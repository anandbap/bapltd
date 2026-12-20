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

// approvalRefusal returns why this program may not have an identity, or "". A refusal records the
// request for an admin. The words "agent approval required" tell bapedge to run the program anyway.
func (s *Server) approvalRefusal(definition, fingerprint, program, host string) string {
	if !s.policyStore.GrantRules().ApprovalRequired() {
		return ""
	}
	name := instances.Definition(definition)
	if fingerprint == "" {
		return "agent approval required: this program could not be fingerprinted (an interpreter needs the script as its first argument)"
	}
	if s.policyStore.AgentApproved(name, fingerprint) {
		return ""
	}
	a, err := s.policyStore.RequestAgentApproval(name, fingerprint, program, host)
	if err != nil {
		return "agent approval required: the request could not be recorded: " + err.Error()
	}
	return fmt.Sprintf("agent approval required: %q is not approved (request %s is %s)", name, a.ID, a.Status)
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
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
			return
		}
		a, err := s.policyStore.DecideAgentApproval(req.ID, req.Decision, req.Days)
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
