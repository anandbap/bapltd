package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
	"bap-edge/internal/policystore"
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
	grantDanger(t, policystore.DangerAuditMode)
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

// Audit mode only observes: what enforcement always refuses (credentials, BAP's own files, mode
// switches, the filesystem root) is recorded as shadow_deny and still runs.
func TestShadowModeNeverRefuses(t *testing.T) {
	grantDanger(t, policystore.DangerAuditMode)
	for _, tc := range []struct {
		command, recorded string
	}{
		{"cat .env", "credential"},
		{"rm policy.cedar", "policy"},
		{"X=policy.cedar; rm $X", "policy"}, // only visible once bapsh expands it
		{"BAP_ENFORCEMENT_MODE=audit true", "enforcement mode"},
		{"ls /", "filesystem root"},
	} {
		f := newRetryFixture(t)
		log := filepath.Join(t.TempDir(), "audit.jsonl")
		resp := f.broker(t, "sess-shadow-floor", shadowBapsh(tc.command, "--audit-log", log)...)
		if !resp.Allowed || resp.Decision == "deny" {
			t.Errorf("%q: audit mode refused it: allowed=%v decision=%q reason=%q", tc.command, resp.Allowed, resp.Decision, resp.Reason)
			continue
		}
		if reason := recordedShadowReason(t, log); !strings.Contains(strings.ToLower(reason), tc.recorded) {
			t.Errorf("%q: the record does not say what enforcement would have refused: %q", tc.command, reason)
		}
	}
}

func TestShadowModeRunsProtectedChange(t *testing.T) {
	grantDanger(t, policystore.DangerAuditMode)
	f := newRetryFixture(t)
	resp := f.broker(t, "sess-shadow-protected", shadowBapsh("rm policy.cedar")...)
	if !resp.Allowed {
		t.Fatalf("audit mode refused: %q", resp.Reason)
	}
	if _, err := os.Stat(filepath.Join(f.root, "policy.cedar")); !os.IsNotExist(err) {
		t.Fatalf("the command did not run: %v %q", err, resp.Output)
	}
}

func TestShadowModeNativeTools(t *testing.T) {
	grantDanger(t, policystore.DangerAuditMode)
	f := newRetryFixture(t)
	outside := filepath.Join(t.TempDir(), "outside.txt")
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	assertLooksAllowed(t, f.broker(t, "sess-shadow-native", "--mode", "shadow", "--audit-log", log, "--tool", "Write", "--target", outside, "--consume"))
	if reason := recordedShadowReason(t, log); !strings.Contains(reason, "ZeroStandingPrivilegeViolation") {
		t.Fatalf("outside write record: %q", reason)
	}
	policyLog := filepath.Join(t.TempDir(), "audit.jsonl")
	policyWrite := f.broker(t, "sess-shadow-native", "--mode", "shadow", "--audit-log", policyLog, "--tool", "Write", "--target", filepath.Join(f.root, "policy.cedar"), "--consume")
	if !policyWrite.Allowed {
		t.Fatalf("policy write: audit mode refused: %q", policyWrite.Reason)
	}
	if reason := recordedShadowReason(t, policyLog); !strings.Contains(reason, "permanently denied") {
		t.Fatalf("policy write record: %q", reason)
	}
	rootRead := f.broker(t, "sess-shadow-native", "--mode", "shadow", "--tool", "Read", "--target", "/")
	if !rootRead.Allowed {
		t.Fatalf("filesystem root read: audit mode refused: %q", rootRead.Reason)
	}
}

func TestEnforceModeStillRefusesTheFloor(t *testing.T) {
	f := newRetryFixture(t)
	resp := f.broker(t, "sess-enforce-floor", "--mode", "enforce", "--shell", "bapsh", "--shell-hint", "bash", "rm policy.cedar")
	if resp.Allowed {
		t.Fatal("enforcement let a policy deletion run")
	}
	if _, err := os.Stat(filepath.Join(f.root, "policy.cedar")); err != nil {
		t.Fatalf("the policy file is gone under enforcement: %v", err)
	}
}
