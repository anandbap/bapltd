package policy

import (
	"bap-controlplane/pkg/types"
	"encoding/json"
	"fmt"
)

// Checkpoint excludes signing material. Execution-grant epochs intentionally change on restart.
type checkpointState struct {
	Bundle          Bundle
	Tiers           map[types.RiskTier]Bundle
	Overrides       map[string]AssetOverride
	Assets          map[string]string
	Effects         map[string][]string
	Recommendations []Recommendation
	// WriteApproval is absent from older checkpoints, which means the defaults.
	WriteApproval *WriteApprovalSettings
	// The rest are absent from older checkpoints, which means: keep what the settings file held. They
	// are written empty rather than omitted, so that removing the last entry is not read as absent.
	GrantRules     *GrantRules
	Danger         map[string]map[string]DangerEntry
	AgentApprovals map[string]AgentApproval
	AgentRoles     map[string]AgentRole
	// ApprovalMode repeats Bundle.ApprovalMode so that an older checkpoint, which lacks it, keeps what
	// the settings file held instead of dropping back to typed codes.
	ApprovalMode *string
}

// UseCheckpointPersistence disables legacy per-setting file writes once the server's atomic
// authority checkpoint owns durability. Two independently failing stores must not disagree on
// whether a recommendation decision was committed.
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
	effects := s.approvedEffects
	if effects == nil {
		effects = map[string][]string{}
	}
	danger, approvals, roles := s.dangerOn, s.agentApprovals, s.agentRoles
	if danger == nil {
		danger = map[string]map[string]DangerEntry{}
	}
	if approvals == nil {
		approvals = map[string]AgentApproval{}
	}
	if roles == nil {
		roles = map[string]AgentRole{}
	}
	return json.Marshal(checkpointState{
		Bundle:          s.bundle,
		Tiers:           s.tierBundles,
		Overrides:       overrides,
		Assets:          assets,
		Effects:         effects,
		Recommendations: s.recommendations,
		WriteApproval:   s.writeApproval,
		GrantRules:      s.grantRules,
		Danger:          danger,
		AgentApprovals:  approvals,
		AgentRoles:      roles,
		ApprovalMode:    &s.bundle.ApprovalMode,
	})
}

func (s *Store) RestoreCheckpoint(raw []byte) error {
	var state checkpointState
	if err := json.Unmarshal(raw, &state); err != nil {
		return err
	}
	if state.Tiers == nil {
		return fmt.Errorf("invalid policy checkpoint: missing Tiers")
	}
	if state.Overrides == nil {
		return fmt.Errorf("invalid policy checkpoint: missing Overrides")
	}
	if state.Assets == nil {
		return fmt.Errorf("invalid policy checkpoint: missing Assets")
	}
	if state.Effects == nil {
		return fmt.Errorf("invalid policy checkpoint: missing Effects")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	mode := s.bundle.ApprovalMode
	if state.ApprovalMode != nil {
		mode = *state.ApprovalMode
	}
	s.bundle = state.Bundle
	s.bundle.ApprovalMode = mode
	s.tierBundles = state.Tiers
	s.assetOverrides = state.Overrides
	s.enrolledAssets = state.Assets
	s.approvedEffects = state.Effects
	s.recommendations = state.Recommendations
	s.writeApproval = state.WriteApproval
	// Older checkpoints have none of these: keep what the settings file held. Newer ones always write
	// Danger, so there a missing rule set really is "no rules".
	if state.Danger != nil {
		s.grantRules, s.dangerOn, s.agentApprovals, s.agentRoles = state.GrantRules, state.Danger, state.AgentApprovals, state.AgentRoles
	}
	return nil
}
