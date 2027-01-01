package api

import (
	"strings"
	"time"

	"bap-controlplane/internal/access"
	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/policy"
)

// grantRuleRefusal returns why the grant rules refuse this instance the operation, or "" when they
// allow it. Every path that gives an agent instance authority must ask.
func (s *Server) grantRuleRefusal(inst *instances.Instance, action, resource string) string {
	// The kill switch and the host's scopes are checked where the grant is issued.
	layer, reason := s.permissionRefusal(permissionQuery{inst: inst, action: action, resource: resource,
		skipKillSwitch: true, skipScopes: true})
	if layer != "" {
		s.auditRefusal(layer, "GRANT_RULES", "grant "+inst.ID, reason)
	}
	return reason
}

// lineage returns the instance and every instance above it, or false if the chain cannot be resolved.
func (s *Server) lineage(inst *instances.Instance) ([]*instances.Instance, bool) {
	chain := []*instances.Instance{inst}
	for id := inst.Parent; id != ""; {
		ancestor, ok := s.instances.Get(id)
		if !ok || len(chain) > 64 {
			return nil, false
		}
		chain = append(chain, ancestor)
		id = ancestor.Parent
	}
	return chain, true
}

// lineageRefusal asks the policies about the instance and about every instance above it. An agent
// names the type of the subagents it starts, so a subagent's own type alone would let it pick up
// whatever any other type is allowed. Where no rule permits a level, an approved access held at that
// level or above may; used is the access relied on that ends first.
func (s *Server) lineageRefusal(d *policy.GrantDecider, inst *instances.Instance, action, resource string) (refusal string, used *access.Request) {
	if d == nil {
		return "grant rules unavailable", nil
	}
	if !d.Enforced() {
		if !s.rulesOffAllowed(time.Now()) {
			return "grant rules are off and the admin exception is missing, invalid or expired", nil
		}
		return "", nil
	}
	chain, ok := s.lineage(inst)
	if !ok {
		return "grant rules: the instance's parent chain cannot be resolved", nil
	}
	ids := make([]string, len(chain))
	for i, level := range chain {
		ids[i] = level.ID
	}
	for i, level := range chain {
		subject := grantSubject(level)
		reason := d.Refusal(subject, action, resource)
		if reason == "" {
			continue
		}
		if d.Unmatched(subject, action, resource) {
			if held, ok := s.access.Held(ids[i:], action, resource); ok {
				if used == nil || held.Until.Before(used.Until) {
					used = &held
				}
				continue
			}
		}
		if i > 0 {
			reason += " (checked for " + level.ID + ", which started this subagent)"
		}
		return reason, nil
	}
	return "", used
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
