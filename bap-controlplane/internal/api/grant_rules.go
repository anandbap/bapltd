package api

import (
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/policy"
)

// grantRuleRefusal returns why the grant rules refuse this instance the operation, or "" when they
// allow it. Every path that gives an agent instance authority must ask.
func (s *Server) grantRuleRefusal(inst *instances.Instance, action, resource string) string {
	reason := s.lineageRefusal(s.policyStore.GrantDecider(), inst, action, resource)
	// A registration wide enough to ask for anything still gets one named operation at a time.
	if strings.Trim(action, "*/ ") == "" || strings.Trim(resource, "*/ ") == "" {
		reason = "a grant is for one action and resource: name both, and neither may be empty, * or /"
	}
	// Rechecked at every grant, so a block or an expiry also stops an agent already running.
	if s.policyStore.GrantRules().ApprovalRequired() && !s.stillTrusted(inst) {
		reason = "agent approval required: " + inst.Definition + " is not approved"
	}
	if reason == "" {
		return ""
	}
	if s.auditStore != nil {
		_, _ = s.auditStore.Ingest([]audit.Event{{
			Source: "controlplane-grants", Executable: "GRANT_RULES", FullCommand: "grant " + inst.ID,
			Decision: "DENY", Reason: reason, Timestamp: time.Now().UTC().Format(time.RFC3339),
		}})
	}
	return reason
}

// lineageRefusal asks the policies about the instance and about every instance above it. An agent
// names the type of the subagents it starts, so a subagent's own type alone would let it pick up
// whatever any other type is allowed.
func (s *Server) lineageRefusal(d *policy.GrantDecider, inst *instances.Instance, action, resource string) string {
	if reason := d.Refusal(grantSubject(inst), action, resource); reason != "" || !d.Enforced() {
		return reason
	}
	for id, hops := inst.Parent, 0; id != ""; hops++ {
		ancestor, ok := s.instances.Get(id)
		if !ok || hops >= 64 {
			return "grant rules: the instance's parent chain cannot be resolved"
		}
		if reason := d.Refusal(grantSubject(ancestor), action, resource); reason != "" {
			return reason + " (checked for " + ancestor.ID + ", which started this subagent)"
		}
		id = ancestor.Parent
	}
	return ""
}

// grantSubject is what the grant policies may know about an instance. All of it comes from the
// control plane's own record.
func grantSubject(inst *instances.Instance) policy.GrantSubject {
	return policy.GrantSubject{AgentType: inst.Definition, Assurance: inst.Assurance, Subagent: inst.Parent != "", Depth: inst.Depth}
}

// revokeNarrowedGrants revokes the grants of every agent type that has just lost a permission, so
// that taking a rule away takes effect now and not when the grants expire.
func (s *Server) revokeNarrowedGrants(agentTypes []string) []string {
	if len(agentTypes) == 0 {
		return nil
	}
	affected := map[string]bool{}
	for _, t := range agentTypes {
		affected[t] = true
	}
	var revoked []string
	list := s.instances.List("")
	types := map[string]string{} // instance -> definition
	parents := map[string]string{}
	for _, inst := range list {
		types[inst.ID], parents[inst.ID] = inst.Definition, inst.Parent
	}
	// A subagent also loses what any instance above it loses.
	lost := func(id string) bool {
		for hops := 0; id != "" && hops < 64; id, hops = parents[id], hops+1 {
			if affected[types[id]] {
				return true
			}
		}
		return false
	}
	for _, inst := range list {
		if !affected["*"] && !lost(inst.ID) {
			continue
		}
		for _, g := range inst.Grants {
			revoked = append(revoked, s.minter.RevokeGrant(g, "Grant rules changed for agent type "+strings.TrimSpace(inst.Definition))...)
		}
	}
	return revoked
}
