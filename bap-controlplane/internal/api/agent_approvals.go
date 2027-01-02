package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/policy"
)

// refusal is why a program may not have an identity. bapedge acts on Decision; Error is for people.
type refusal struct {
	Error     string `json:"error"`
	Decision  string `json:"decision,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

// approvalRefusal returns the role to register this program under, or why it may not have an identity.
// The role is one an admin's entry trusts this caller with. A request is recorded for
// an admin only when file is set, so that a user who says no leaves none behind.
func (s *Server) approvalRefusal(caller policy.RoleCaller, program, kind string, file bool) (string, *refusal) {
	caller.Name = instances.Definition(caller.Name)
	// No decision: nothing can be requested for code that cannot be named.
	if caller.Fingerprint == "" {
		if kind == "script" && slices.Contains([]string{".ps1", ".py", ".js", ".mjs", ".cjs"}, strings.ToLower(path.Ext(program))) {
			return "", &refusal{Error: fmt.Sprintf("agent approval required: the script %q was not found or could not be read. Check the path", program)}
		}
		return "", &refusal{Error: "agent approval required: this launch is not an accepted form. Accepted: powershell -NoProfile -File C:/full/path/agent.ps1 (or pwsh); python -I /full/path/agent.py; node /full/path/agent.js; or a native program an administrator added. The script must exist. Shells and other interpreters are never agents"}
	}
	if role, ok := s.policyStore.AssumableRole(caller); ok {
		return role, nil
	}
	decision, id := s.policyStore.AgentDecision(caller)
	_, changed := s.policyStore.PreviousVersion(caller, program)
	note := ""
	if changed {
		note = ": it changed since an administrator decided about it"
	}
	if s.policyStore.Uncovered(caller) {
		note = ": it is approved, but not with this interpreter or these variables"
		if len(caller.Env) > 0 {
			note += " (" + strings.Join(caller.Env, ", ") + ")"
		}
	}
	// Only a script may ask. A native program could be anything, a renamed shell included.
	if decision == policy.DecisionUnknown && kind != "script" {
		return "", &refusal{Error: fmt.Sprintf("agent approval required: %q is a program no administrator has added%s. Run `bapedge identity fingerprint <path>` and have an administrator add it on /agents", caller.Name, note), Decision: "not_added"}
	}
	if decision == policy.DecisionUnknown && file {
		a, err := s.policyStore.RequestAgentApproval(caller, program)
		if err != nil {
			return "", &refusal{Error: "agent approval required: the request could not be recorded: " + err.Error()}
		}
		decision, id = policy.DecisionPending, a.ID
	}
	msg := fmt.Sprintf("agent approval required: %q is not approved (%s)", caller.Name, decision)
	if id != "" {
		msg = fmt.Sprintf("agent approval required: %q is not approved (request %s is %s)", caller.Name, id, decision)
	}
	return "", &refusal{Error: msg + note, Decision: decision, RequestID: id}
}

// stillTrusted reports whether a running instance's role, and that of every instance above it, still
// trusts it. So a block, an expiry or a new condition also stops an agent already running, and its
// subagents with it.
func (s *Server) stillTrusted(inst *instances.Instance) bool {
	for hops := 0; hops < 64; hops++ {
		caller := policy.RoleCaller{Name: inst.Definition, Fingerprint: inst.Fingerprint, Host: inst.Host, Runtime: inst.Runtime, Env: inst.Env}
		var parent *instances.Instance
		if inst.Parent != "" {
			p, ok := s.instances.Get(inst.Parent)
			if !ok {
				return false
			}
			parent, caller.ParentRole = p, p.Definition
		}
		if inst.Inherited {
			// Its own code was never approved; a later block of it still stops it.
			if decision, _ := s.policyStore.AgentDecision(caller); decision == policy.DecisionBlocked || parent == nil {
				return false
			}
		} else if _, ok := s.policyStore.AssumableRole(caller); !ok || inst.Definition == "" {
			return false
		}
		if parent == nil {
			return true
		}
		inst = parent
	}
	return false
}

// handleAgentRoles lists the roles, and lets an admin create, change or delete one.
func (s *Server) handleAgentRoles(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"roles": s.policyStore.AgentRoles()})
	case http.MethodPost:
		var req struct {
			policy.AgentRole
			Delete bool `json:"delete"`
			Months int  `json:"months"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
			return
		}
		role, verb := req.AgentRole, "save"
		role.Name = instances.Definition(role.Name)
		parent := instances.Definition(role.ParentRole)
		// A name that does not survive cleaning must not quietly remove the condition.
		if parent == "" && role.ParentRole != "" {
			writeError(w, http.StatusBadRequest, "parent_role is not a role name")
			return
		}
		role.ParentRole = parent
		if req.Months == 0 {
			req.Months = 12
		}
		if !policy.ValidMonths(req.Months) {
			writeError(w, http.StatusBadRequest, "months must be 1, 3, 6, 9 or 12")
			return
		}
		// The admin chooses how long, never an exact time.
		role.Until = time.Now().UTC().AddDate(0, req.Months, 0)
		var err error
		if req.Delete {
			verb, err = "delete", s.policyStore.DeleteAgentRole(role.Name)
		} else {
			err = s.policyStore.PutAgentRole(role)
		}
		if errors.Is(err, policy.ErrAgentApproval) {
			writeError(w, http.StatusBadRequest, "needs a role name; a role cannot be its own parent; only an existing role can be deleted")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Failed to persist the role: "+err.Error())
			return
		}
		if s.auditStore != nil {
			_, _ = s.auditStore.Ingest([]audit.Event{{
				Source: "controlplane-grants", Executable: "AGENT_ROLE",
				FullCommand: fmt.Sprintf("%s %s workstations=%v parent=%s", verb, role.Name, role.Workstations, role.ParentRole),
				Decision:    "ADMITTED", Reason: "admin changed an agent role", Timestamp: time.Now().UTC().Format(time.RFC3339),
			}})
		}
		writeJSON(w, http.StatusOK, map[string]any{"roles": s.policyStore.AgentRoles()})
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

// handleAgentApprovals lists the requests and records an admin's decision.
func (s *Server) handleAgentApprovals(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"approvals": s.policyStore.AgentApprovals()})
	case http.MethodPost:
		var req struct {
			ID         string `json:"id"`
			Decision   string `json:"decision"`
			Months     int    `json:"months"`
			Name       string `json:"name"`
			CreateRole bool   `json:"create_role"`
			// For decision "add": a native program nobody could ask for.
			Fingerprint string   `json:"fingerprint"`
			Program     string   `json:"program"`
			Env         []string `json:"env"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
			return
		}
		decide := req.Decision
		if req.Decision == "add" {
			caller := policy.RoleCaller{Name: instances.Definition(req.Name), Fingerprint: strings.ToLower(strings.TrimSpace(req.Fingerprint))}
			var ok bool
			if caller.Env, ok = envNames(req.Env); !ok {
				writeError(w, http.StatusBadRequest, "env takes at most 64 variable names")
				return
			}
			if raw, err := hex.DecodeString(caller.Fingerprint); err != nil || len(raw) != sha256.Size || caller.Name == "" || req.Program == "" {
				writeError(w, http.StatusBadRequest, "adding a program needs a role name, the program path and its 64-character fingerprint")
				return
			}
			// Checked before anything is recorded: a failed add must not leave a waiting request.
			hasRole := slices.ContainsFunc(s.policyStore.AgentRoles(), func(r policy.AgentRole) bool { return r.Name == caller.Name && time.Now().Before(r.Until) })
			if (req.Months != 0 && !policy.ValidMonths(req.Months)) || (!req.CreateRole && !hasRole) {
				writeError(w, http.StatusBadRequest, "choose 1, 3, 6, 9 or 12 months, and a current role or create_role")
				return
			}
			if was, _ := s.policyStore.AgentDecision(caller); was == policy.DecisionBlocked {
				writeError(w, http.StatusConflict, "this program is blocked: approve its entry under Requests instead")
				return
			}
			added, err := s.policyStore.RequestAgentApproval(caller, req.Program)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "Failed to record the program: "+err.Error())
				return
			}
			req.ID, decide = added.ID, "approve"
		}
		var a policy.AgentApproval
		var err error
		if decide == "dismiss" {
			a, err = s.policyStore.DismissAgentRequest(req.ID)
		} else {
			a, err = s.policyStore.DecideAgentApproval(req.ID, decide, req.Months, instances.Definition(req.Name), req.CreateRole)
		}
		if errors.Is(err, policy.ErrNoAgentRole) {
			writeError(w, http.StatusBadRequest, "create the role before approving anything for it")
			return
		}
		if errors.Is(err, policy.ErrAgentApproval) {
			writeError(w, http.StatusBadRequest, "needs a known id, decision approve or block, and months of 1, 3, 6, 9 or 12")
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

// envNames sorts the variable names a launch or an administrator states, and says whether they are names.
func envNames(names []string) ([]string, bool) {
	out := []string{}
	for _, n := range names {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		if len(n) > 128 || strings.ContainsAny(n, "= ,") {
			return nil, false
		}
		out = append(out, n)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out, len(out) <= 64
}
