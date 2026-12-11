package api

import (
	"fmt"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/instances"
)

// grantRuleRefusal returns why the grant rules refuse this instance the operation, or "" when they
// allow it. Every path that gives an agent instance authority must ask.
func (s *Server) grantRuleRefusal(inst *instances.Instance, action, resource string) string {
	if s.policyStore.GrantRules().Allows(inst.Definition, action, resource) {
		return ""
	}
	reason := fmt.Sprintf("grant rules: agent type %q is not allowed action %q on %q", inst.Definition, action, resource)
	if action == "" || resource == "" {
		reason = "grant rules: a grant must name its action and its resource"
	}
	if s.auditStore != nil {
		_, _ = s.auditStore.Ingest([]audit.Event{{
			Source: "controlplane-grants", Executable: "GRANT_RULES", FullCommand: "grant " + inst.ID,
			Decision: "DENY", Reason: reason, Timestamp: time.Now().UTC().Format(time.RFC3339),
		}})
	}
	return reason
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
	for _, inst := range s.instances.List("") {
		if !affected["*"] && !affected[inst.Definition] {
			continue
		}
		for _, g := range inst.Grants {
			revoked = append(revoked, s.minter.RevokeGrant(g, "Grant rules changed for agent type "+strings.TrimSpace(inst.Definition))...)
		}
	}
	return revoked
}
