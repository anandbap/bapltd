package policy

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// Whatever an administrator can set must be in the checkpoint: it is all that survives a restart and
// all that other control-plane nodes see. The filled struct below is checked field by field, so a new
// setting fails here until it is added to both.
func TestCheckpointCarriesEveryPersistedSetting(t *testing.T) {
	cedar := "permit(principal, action, resource);"
	want := persistedSettings{
		Version: 7, FleetReadExempt: true, PromptCapture: "full",
		PermissionTiers: map[string]string{"read": "low"},
		AssetOverrides:  map[string]AssetOverride{"asset": {}},
		EnrolledAssets:  map[string]string{"instance": "asset"},
		ApprovedEffects: map[string][]string{"asset": {"read"}},
		Recommendations: []Recommendation{{}},
		WriteApproval:   &WriteApprovalSettings{Approver: "self", Enforce: true},
		GrantRules: &GrantRules{Enforce: true, Cedar: &cedar,
			Rules: []GrantRule{{AgentType: "a", Action: "b", Resource: "c", Until: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}}},
		Danger:         map[string]map[string]DangerEntry{"asset": {"option": {Until: time.Now().Add(time.Hour).Format(time.RFC3339), By: "admin"}}},
		AgentApprovals: map[string]AgentApproval{"id": {ID: "id", Name: "role", Status: "approved"}},
		AgentRoles:     map[string]AgentRole{"role": {Name: "role"}},

		ProgramExceptions: []ProgramException{{ID: "a"}},
		SensitivePaths:    []string{"a"},
		ApprovalMode:      ApprovalModePasskey,
	}
	for i, v := 0, reflect.ValueOf(want); i < v.NumField(); i++ {
		if v.Field(i).IsZero() {
			t.Fatalf("set %s here, and check that the checkpoint carries it", v.Type().Field(i).Name)
		}
	}
	from := NewStore("", "")
	from.bundle.Version, from.bundle.ZSPReadExempt, from.bundle.PromptCapture, from.bundle.PermissionTiers = want.Version, want.FleetReadExempt, want.PromptCapture, want.PermissionTiers
	from.bundle.ProgramExceptions, from.bundle.SensitivePaths = want.ProgramExceptions, want.SensitivePaths
	from.bundle.ApprovalMode = want.ApprovalMode
	from.assetOverrides, from.enrolledAssets, from.approvedEffects, from.recommendations = want.AssetOverrides, want.EnrolledAssets, want.ApprovedEffects, want.Recommendations
	from.writeApproval, from.grantRules, from.dangerOn, from.agentApprovals, from.agentRoles = want.WriteApproval, want.GrantRules, want.Danger, want.AgentApprovals, want.AgentRoles

	raw, err := from.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	to := NewStore("", "")
	if err := to.RestoreCheckpoint(raw); err != nil {
		t.Fatal(err)
	}
	to.settingsPath = filepath.Join(t.TempDir(), "settings.json")
	if err := to.saveSettingsLocked(); err != nil {
		t.Fatal(err)
	}
	got, err := readPersistedSettingsWithRetry(to.settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	wantJSON, _ := json.Marshal(want)
	gotJSON, _ := json.Marshal(got)
	if string(wantJSON) != string(gotJSON) {
		t.Fatalf("after a checkpoint round trip:\n got %s\nwant %s", gotJSON, wantJSON)
	}

	// Removing the last entry must reach the other nodes too, not read as "not recorded".
	from.grantRules, from.dangerOn, from.agentApprovals, from.agentRoles = nil, nil, nil, nil
	if raw, err = from.MarshalCheckpoint(); err != nil {
		t.Fatal(err)
	}
	if err := to.RestoreCheckpoint(raw); err != nil {
		t.Fatal(err)
	}
	if to.grantRules != nil || len(to.dangerOn)+len(to.agentApprovals)+len(to.agentRoles) != 0 {
		t.Fatalf("removed entries survived: %v %v %v %v", to.grantRules, to.dangerOn, to.agentApprovals, to.agentRoles)
	}
}

func TestOlderCheckpointKeepsTheSettingsTheFileHeld(t *testing.T) {
	s := NewStore("", "")
	s.grantRules = &GrantRules{Enforce: true}
	s.agentRoles = map[string]AgentRole{"role": {Name: "role"}}
	s.bundle.ApprovalMode = ApprovalModePasskey
	if err := s.RestoreCheckpoint([]byte(`{"Tiers":{},"Overrides":{},"Assets":{},"Effects":{}}`)); err != nil {
		t.Fatal(err)
	}
	if s.grantRules == nil || len(s.agentRoles) != 1 || s.bundle.ApprovalMode != ApprovalModePasskey {
		t.Fatalf("settings were dropped: %v %v %q", s.grantRules, s.agentRoles, s.bundle.ApprovalMode)
	}
}
