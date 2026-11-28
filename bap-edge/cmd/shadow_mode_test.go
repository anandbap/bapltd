package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/internal/authz"
)

// These run the real `bapedge exec` entry point through bapsh, against temporary BAP state.

func shadowBapsh(command string, extra ...string) []string {
	args := append([]string{"--mode", "shadow", "--shell", "bapsh", "--shell-hint", "bash"}, extra...)
	return append(args, command)
}

func TestShadowModeRunsWhatEnforcementRefuses(t *testing.T) {
	f := newRetryFixture(t)
	victim := filepath.Join(f.root, "victim.txt")
	if err := os.WriteFile(victim, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	resp := f.broker(t, "sess-shadow-run", shadowBapsh("rm victim.txt")...)
	if !resp.Allowed || resp.Decision != "shadow_deny" {
		t.Fatalf("want a recorded shadow permit, got allowed=%v decision=%q reason=%q output=%q", resp.Allowed, resp.Decision, resp.Reason, resp.Output)
	}
	if _, err := os.Stat(victim); !os.IsNotExist(err) {
		t.Fatalf("the command did not run: %v %q", err, resp.Output)
	}
	if list, err := authz.ListPendingApprovals(f.zsp); err != nil || len(list) != 0 {
		t.Fatalf("shadow mode must not ask for approval: %+v %v", list, err)
	}
}

func TestShadowModeKeepsItsFloor(t *testing.T) {
	for _, command := range []string{
		"cat .env",
		"rm policy.cedar",
		"X=policy.cedar; rm $X", // only visible once bapsh expands it
		"bapedge zsp approve req-1",
		"bapedge config set --mode audit",
	} {
		f := newRetryFixture(t)
		resp := f.broker(t, "sess-shadow-floor", shadowBapsh(command)...)
		if resp.Allowed || resp.Decision != "deny" {
			t.Errorf("%q: allowed=%v decision=%q reason=%q", command, resp.Allowed, resp.Decision, resp.Reason)
		}
		if _, err := os.Stat(filepath.Join(f.root, "policy.cedar")); err != nil {
			t.Fatalf("%q: the policy file is gone: %v", command, err)
		}
	}
}

func TestShadowModeNativeTools(t *testing.T) {
	f := newRetryFixture(t)
	outside := filepath.Join(t.TempDir(), "outside.txt")
	allowed := f.broker(t, "sess-shadow-native", "--mode", "shadow", "--tool", "Write", "--target", outside, "--consume")
	if !allowed.Allowed || allowed.Decision != "shadow_deny" {
		t.Fatalf("outside write: allowed=%v decision=%q reason=%q", allowed.Allowed, allowed.Decision, allowed.Reason)
	}
	refused := f.broker(t, "sess-shadow-native", "--mode", "shadow", "--tool", "Write", "--target", filepath.Join(f.root, "policy.cedar"), "--consume")
	if refused.Allowed || !strings.Contains(refused.Reason, "shadow mode still refuses") {
		t.Fatalf("policy write: allowed=%v reason=%q", refused.Allowed, refused.Reason)
	}
}
