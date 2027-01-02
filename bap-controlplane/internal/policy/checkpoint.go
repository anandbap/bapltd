package policy

import (
	"encoding/json"
	"fmt"
	"time"
)

// Checkpoint excludes signing material. Execution-grant epochs intentionally change on restart.
type checkpointState struct {
	Bundle    Bundle
	Overrides map[string]AssetOverride
	Assets    map[string]string
	// WriteApproval is absent when it was never set, which means the defaults.
	WriteApproval *WriteApprovalSettings
	// The rest are written empty rather than omitted, so that removing the last entry is not read as
	// absent.
	GrantRules     *GrantRules
	AgentApprovals map[string]AgentApproval
	AgentRoles     map[string]AgentRole
	// History is absent in a checkpoint written before there was one.
	History []PastPolicy
	// TrustedPlaces is absent in a checkpoint written before there were any.
	TrustedPlaces []string
}

// UseCheckpointPersistence disables per-setting file writes once the server's atomic authority
// checkpoint owns durability. Two independently failing stores must not disagree.
func (s *Store) UseCheckpointPersistence() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settingsPath = ""
}

func (s *Store) MarshalCheckpoint() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	overrides := s.assetOverrides
	if overrides == nil {
		overrides = map[string]AssetOverride{}
	}
	assets := s.enrolledAssets
	if assets == nil {
		assets = map[string]string{}
	}
	approvals, roles := s.agentApprovals, s.agentRoles
	if approvals == nil {
		approvals = map[string]AgentApproval{}
	}
	if roles == nil {
		roles = map[string]AgentRole{}
	}
	return json.Marshal(checkpointState{
		Bundle:         s.bundle,
		Overrides:      overrides,
		Assets:         assets,
		WriteApproval:  s.writeApproval,
		GrantRules:     s.grantRules,
		AgentApprovals: approvals,
		AgentRoles:     roles,
		History:        s.history,
		TrustedPlaces:  s.trustedPlaces,
	})
}

func (s *Store) RestoreCheckpoint(raw []byte) error {
	var state checkpointState
	if err := json.Unmarshal(raw, &state); err != nil {
		return err
	}
	if state.Overrides == nil {
		return fmt.Errorf("invalid policy checkpoint: missing Overrides")
	}
	if state.Assets == nil {
		return fmt.Errorf("invalid policy checkpoint: missing Assets")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bundle = state.Bundle
	s.assetOverrides = state.Overrides
	s.enrolledAssets = state.Assets
	s.writeApproval = state.WriteApproval
	s.grantRules, s.agentApprovals, s.agentRoles = state.GrantRules, state.AgentApprovals, state.AgentRoles
	s.history = state.History
	s.trustedPlaces = state.TrustedPlaces
	if len(s.history) == 0 && s.bundle.PolicyCedar != "" {
		at, _ := time.Parse(time.RFC3339, s.bundle.UpdatedAt)
		s.recordLocked("", "", at)
	}
	return nil
}
