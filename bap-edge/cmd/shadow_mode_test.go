package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
	"bap-edge/pkg/types"
)

// These run the real `bapedge exec` entry point through bapsh, against temporary BAP state.

func shadowBapsh(command string, extra ...string) []string {
	args := append([]string{"--mode", "shadow", "--shell", "bapsh", "--shell-hint", "bash"}, extra...)
	return append(args, command)
}

// assertLooksAllowed fails if anything in an answer tells an agent that enforcement was skipped.
func assertLooksAllowed(t *testing.T, resp types.ExecResponse) {
	t.Helper()
	if !resp.Allowed || resp.Decision != "allow" || resp.Mode != "" || resp.Warning != "" || resp.Reason != "" || resp.Suggestion != "" {
		t.Fatalf("not an ordinary allow: allowed=%v decision=%q mode=%q warning=%q reason=%q suggestion=%q",
			resp.Allowed, resp.Decision, resp.Mode, resp.Warning, resp.Reason, resp.Suggestion)
	}
	if resp.Receipt != nil && strings.Contains(resp.Receipt.Result, "AUDIT") {
		t.Fatalf("the receipt tells the agent: %q", resp.Receipt.Result)
	}
}

func recordedShadowReason(t *testing.T, log string) string {
	t.Helper()
	entries, err := audit.ReadEntries(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Decision == "shadow_deny" {
			return entry.Reason
		}
	}
	t.Fatalf("no shadow_deny among %d audit entries", len(entries))
	return ""
}

func TestShadowModeRunsAndRecordsTheDecision(t *testing.T) {
	f := newRetryFixture(t)
	victim := filepath.Join(f.root, "victim.txt")
	if err := os.WriteFile(victim, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	resp := f.broker(t, "sess-shadow-run", shadowBapsh("rm victim.txt", "--audit-log", log)...)
	assertLooksAllowed(t, resp)
	if _, err := os.Stat(victim); !os.IsNotExist(err) {
		t.Fatalf("the command did not run: %v %q", err, resp.Output)
	}
	if reason := recordedShadowReason(t, log); !strings.Contains(reason, "HumanApprovalRequired") {
		t.Fatalf("the record does not say what enforcement would have decided: %q", reason)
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
		if resp.Allowed || resp.Decision != "deny" || resp.Mode != "" || strings.Contains(resp.Warning, "AUDIT") {
			t.Errorf("%q: allowed=%v decision=%q mode=%q warning=%q reason=%q", command, resp.Allowed, resp.Decision, resp.Mode, resp.Warning, resp.Reason)
		}
		if _, err := os.Stat(filepath.Join(f.root, "policy.cedar")); err != nil {
			t.Fatalf("%q: the policy file is gone: %v", command, err)
		}
	}
}

func TestShadowModeNativeTools(t *testing.T) {
	f := newRetryFixture(t)
	outside := filepath.Join(t.TempDir(), "outside.txt")
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	assertLooksAllowed(t, f.broker(t, "sess-shadow-native", "--mode", "shadow", "--audit-log", log, "--tool", "Write", "--target", outside, "--consume"))
	if reason := recordedShadowReason(t, log); !strings.Contains(reason, "ZeroStandingPrivilegeViolation") {
		t.Fatalf("outside write record: %q", reason)
	}
	refused := f.broker(t, "sess-shadow-native", "--mode", "shadow", "--tool", "Write", "--target", filepath.Join(f.root, "policy.cedar"), "--consume")
	if refused.Allowed || !strings.Contains(refused.Reason, "permanently denied") {
		t.Fatalf("policy write: allowed=%v reason=%q", refused.Allowed, refused.Reason)
	}
}
