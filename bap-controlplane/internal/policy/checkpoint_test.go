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
		Version: 7, FleetReadExempt: true, PromptCapture: "off",
		PermissionTiers: map[string]string{"cmd.certutil": "deny"},
		AssetOverrides:  map[string]AssetOverride{"asset": {}},
		EnrolledAssets:  map[string]string{"instance": "asset"},
		WriteApproval:   &WriteApprovalSettings{Approver: "self", Enforce: true},
		GrantRules: &GrantRules{Enforce: true, Cedar: &cedar,
			Rules: []GrantRule{{AgentType: "a", Action: "b", Resource: "c", Until: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}}},
		AgentApprovals: map[string]AgentApproval{"id": {ID: "id", Name: "role", Status: "approved"}},
		AgentRoles:     map[string]AgentRole{"role": {Name: "role"}},
		SensitivePaths: []string{"a"},
		TrustedPlaces:  []string{"/opt/tools"},
	}
	for i, v := 0, reflect.ValueOf(want); i < v.NumField(); i++ {
		if v.Field(i).IsZero() {
			t.Fatalf("set %s here, and check that the checkpoint carries it", v.Type().Field(i).Name)
		}
	}
	from := NewStore("", "")
	from.bundle.Version, from.bundle.ZSPReadExempt, from.bundle.PromptCapture, from.bundle.PermissionTiers = want.Version, want.FleetReadExempt, want.PromptCapture, want.PermissionTiers
	from.bundle.SensitivePaths = want.SensitivePaths
	from.assetOverrides, from.enrolledAssets = want.AssetOverrides, want.EnrolledAssets
	from.writeApproval, from.grantRules, from.agentApprovals, from.agentRoles = want.WriteApproval, want.GrantRules, want.AgentApprovals, want.AgentRoles
	from.trustedPlaces = want.TrustedPlaces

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
	from.grantRules, from.agentApprovals, from.agentRoles, from.trustedPlaces = nil, nil, nil, nil
	if raw, err = from.MarshalCheckpoint(); err != nil {
		t.Fatal(err)
	}
	if err := to.RestoreCheckpoint(raw); err != nil {
		t.Fatal(err)
	}
	if to.grantRules != nil || len(to.agentApprovals)+len(to.agentRoles)+len(to.trustedPlaces) != 0 {
		t.Fatalf("removed entries survived: %v %v %v %v", to.grantRules, to.agentApprovals, to.agentRoles, to.trustedPlaces)
	}
}
