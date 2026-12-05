package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHookModeHonorsTheManagedLock(t *testing.T) {
	managed := t.TempDir()
	original := hookManagedDir
	hookManagedDir = func() string { return managed }
	t.Cleanup(func() { hookManagedDir = original })
	t.Setenv("BAP_ENFORCEMENT_MODE", "audit")
	t.Setenv("BAP_MODE", "")

	if got := resolveEnforcementMode(); got != "audit" {
		t.Fatalf("without a lock the environment decides: %q", got)
	}
	write := func(body string) {
		if err := os.WriteFile(filepath.Join(managed, "config.json"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"lock_endpoints":true}`)
	if got := resolveEnforcementMode(); got != "enforce" || isShadowMode() {
		t.Fatalf("a locked machine must stay enforced: %q", got)
	}
	write(`{"environment":"production","enforcement_mode":"audit"}`)
	t.Setenv("BAP_ENFORCEMENT_MODE", "enforce")
	if got := resolveEnforcementMode(); got != "audit" {
		t.Fatalf("a locked mode is the administrator's: %q", got)
	}
}

func TestHookAuditModeFollowsTheBuild(t *testing.T) {
	original := hookManagedDir
	hookManagedDir = func() string { return "" }
	t.Cleanup(func() { hookManagedDir = original })
	t.Setenv("BAP_ENFORCEMENT_MODE", "audit")
	if got := isShadowMode(); got != auditModeCompiledIn {
		t.Fatalf("isShadowMode()=%v, want %v for this build", got, auditModeCompiledIn)
	}
}

func TestHookRefusesModeSwitch(t *testing.T) {
	for _, command := range []string{
		"bapedge config set --mode audit",
		"bapedge exec --mode=shadow 'git status'",
		"export BAP_ENFORCEMENT_MODE=audit",
		`$env:BAP_MODE = "audit"`,
	} {
		if !switchesEnforcementMode(command) {
			t.Errorf("%q: not recognized as a mode switch", command)
		}
	}
	for _, command := range []string{"bapedge config show", "bapedge config set --mode enforce", "BAP_MODE=prod ./server", "git status"} {
		if switchesEnforcementMode(command) {
			t.Errorf("%q: refused as a mode switch", command)
		}
	}
}
