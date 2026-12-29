package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/pkg/version"
)

// Audit mode observes, but the floor (credential and policy-file protection) still refuses.
func TestAuditModeKeepsTheFloor(t *testing.T) {
	if !version.AuditModeAvailable() {
		t.Skip("this build has no audit mode")
	}
	authorizer, cfg, ws := gateFixture(t)
	cfg.EnforcementMode = "audit"
	secret, policy := filepath.Join(ws, ".env"), filepath.Join(ws, "policy.cedar")
	if err := os.WriteFile(secret, []byte("KEY=fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	for name, res := range map[string]CallToolResult{
		"run cat .env":        executeCommand("cat .env", authorizer, cfg),
		"run rm policy.cedar": executeCommand("rm policy.cedar", authorizer, cfg),
		"read .env":           handleReadFile(map[string]interface{}{"path": secret}, cfg),
		"write .env":          handleWriteFile(map[string]interface{}{"path": secret, "content": "x"}, cfg),
		"write policy.cedar":  handleWriteFile(map[string]interface{}{"path": policy, "content": "x"}, cfg),
		"edit policy.cedar":   handleEditFile(map[string]interface{}{"path": policy, "target_content": "permit", "replacement_content": "x"}, cfg),
	} {
		if !res.IsError {
			t.Errorf("%s: audit mode let it through: %s", name, res.Content[0].Text)
		}
		if strings.Contains(res.Content[0].Text, "KEY=fixture") {
			t.Errorf("%s: the secret was returned", name)
		}
	}
	if after, err := os.ReadFile(policy); err != nil || string(after) != string(before) {
		t.Errorf("the policy file changed: %v", err)
	}
}
