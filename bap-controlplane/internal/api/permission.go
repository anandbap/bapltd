package api

import (
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/policy"
)

// The permission layers of ADR-016 that can refuse an agent. The task grant is what they guard, and
// delegation is checked where its proofs are. These are not the dashboard's defence layers.
const (
	layerKillSwitch = "kill_switch"
	layerRoleTrust  = "role_trust"
	layerGrantRules = "grant_rules"
	layerScopes     = "permitted_scopes"
	layerDelegation = "delegation"
)

// permissionQuery is what a path asks. A path names each layer it skips; an empty value never skips one.
type permissionQuery struct {
	inst             *instances.Instance
	action, resource string
	scopes           []string // the host's permitted scopes
	notEnforced      string   // if set, grant rules must be enforced, and this is the refusal when they are not

	skipKillSwitch, skipRoleTrust, skipRules, skipScopes bool

	// The task layer is asked for by the paths that issue a grant to a session.
	checkTask      bool
	sessionID, env string
}

// permissionRefusal returns the layer that refuses and why, or "", "". It records nothing: the caller
// audits, because some callers ask every few seconds.
func (s *Server) permissionRefusal(q permissionQuery) (layer, reason string) {
	if !q.skipKillSwitch && s.policyStore.GetBundle().KillSwitch {
		return layerKillSwitch, "the fleet is frozen"
	}
	var rules *policy.GrantDecider
	if !q.skipRules {
		rules = s.policyStore.GrantDecider()
		if q.notEnforced != "" && !rules.Enforced() {
			return layerGrantRules, q.notEnforced
		}
	}
	// Rechecked every time, so a block or an expiry also stops an agent already running.
	if !q.skipRoleTrust {
		if q.inst == nil {
			return layerRoleTrust, "agent approval required: there is no agent instance"
		}
		if !s.stillTrusted(q.inst) {
			return layerRoleTrust, "agent approval required: " + q.inst.Definition + " is not approved"
		}
	}
	if !q.skipRules {
		// A registration wide enough to ask for anything still gets one named operation at a time.
		if strings.Trim(q.action, "*/ ") == "" || strings.Trim(q.resource, "*/ ") == "" {
			return layerGrantRules, "a grant is for one action and resource: name both, and neither may be empty, * or /"
		}
		if q.inst == nil {
			return layerGrantRules, "grant rules: there is no agent instance"
		}
		if reason, _ := s.lineageRefusal(rules, q.inst, q.action, q.resource); reason != "" {
			return layerGrantRules, reason
		}
	}
	if !q.skipScopes {
		if err := authz.CheckBoundedTarget(q.scopes, q.action, q.resource); err != nil {
			return layerScopes, err.Error()
		}
	}
	// Last, so that a task can only take away from what the layers above allow.
	if q.checkTask {
		if _, reason := s.taskRefusal(q.sessionID, q.action, q.env); reason != "" {
			return layerTask, reason
		}
	}
	return "", ""
}

// auditRefusal records a refusal with the layer that made it. The reply to the caller does not name it.
func (s *Server) auditRefusal(layer, executable, subject, reason string) {
	if s.auditStore == nil {
		return
	}
	_, _ = s.auditStore.Ingest([]audit.Event{{
		Source: "controlplane-grants", Executable: executable, FullCommand: subject,
		Decision: "DENY", Reason: withLayer(layer, reason), Timestamp: time.Now().UTC().Format(time.RFC3339),
	}})
}

func withLayer(layer, reason string) string { return reason + " [layer: " + layer + "]" }

// fleetFrozen asks the kill-switch layer alone. Callers keep their own reply.
func (s *Server) fleetFrozen() bool {
	layer, _ := s.permissionRefusal(permissionQuery{skipRoleTrust: true, skipRules: true, skipScopes: true})
	return layer == layerKillSwitch
}
