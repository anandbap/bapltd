package api

import (
	"bap-controlplane/internal/authz"
	"bap-controlplane/pkg/types"
)

// A delegation is authorized by the parent grant alone, so everything the caller names beside it
// has to stay on the parent's workstation.

// delegationRootBlocked reports that the agent a grant descends from is no longer allowed to act.
func (s *Server) delegationRootBlocked(parent *authz.GrantClaims) bool {
	root := parent.RootAgentID
	if root == "" {
		root = parent.Sub
	}
	blocked := false
	for _, a := range s.registry.ListAll() {
		if a.AgentID != root && a.SPIFFEID != root {
			continue
		}
		switch a.Status {
		case types.StatusActive:
			return false
		case types.StatusRevoked, types.StatusDeregistered, types.StatusQuarantined:
			blocked = true
		}
	}
	return blocked
}

// delegationChild returns the agent a child grant will name. A registered agent must be active and
// on the parent's workstation. An unregistered one is placed there, and may not take a registered
// agent's identity as its name.
func (s *Server) delegationChild(parent *authz.GrantClaims, childAgentID, childAppID string) (*types.RegisteredAgent, bool) {
	if agent, err := s.registry.Get(childAgentID); err == nil && agent != nil {
		usable := agent.InstanceID == parent.InstanceID && agent.Status == types.StatusActive && !agent.RecoveryOnly
		return agent, usable
	}
	for _, a := range s.registry.ListAll() {
		if a.SPIFFEID == childAgentID {
			return nil, false
		}
	}
	if childAppID == "" {
		childAppID = "subagent"
	}
	return &types.RegisteredAgent{
		AgentID:    childAgentID,
		AgentName:  childAgentID,
		AppID:      childAppID,
		InstanceID: parent.InstanceID,
		Status:     types.StatusActive,
	}, true
}

// delegationSession reports whether a session already exists under this ID, and whether the child
// grant may be bound to it: only a live session of the parent's workstation.
func (s *Server) delegationSession(parent *authz.GrantClaims, sessionID string) (exists, usable bool) {
	if sessionID == "" || s.sessionStore == nil {
		return false, true
	}
	sess, err := s.sessionStore.GetSummary(sessionID)
	if err != nil {
		return false, true
	}
	return true, sess.InstanceID == parent.InstanceID && sess.Status != "revoked" && sess.Status != "closed"
}
