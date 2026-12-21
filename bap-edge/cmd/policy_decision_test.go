package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
	"bap-edge/internal/config"
	"bap-edge/pkg/types"
	"bap-edge/pkg/version"
)

// The enforcement mode decides what happens to a command. It must not change what policy thought
// of the command, so each case runs in both modes and has to record the same policy decision.
func TestPolicyDecisionIsTheSameInEnforceAndAudit(t *testing.T) {
	for _, tc := range []struct {
		command, policy, enforced, audited string
	}{
		{"echo hello", "allow", "allow", "allow"},
		{"rm victim.txt", "approval_required", "pending_approval", "shadow_deny"},
		{"cat .env", "deny", "deny", "shadow_deny"},
		// Refusals that no approval would lift must never be recorded as "approval_required".
		{"rm policy.cedar", "deny", "", "shadow_deny"},
		{"BAP_ENFORCEMENT_MODE=audit true", "deny", "", "shadow_deny"},
		{"ls /", "deny", "", "shadow_deny"},
	} {
		for _, mode := range []string{"enforce", "shadow"} {
			t.Run(mode+"/"+tc.command, func(t *testing.T) {
				if mode == "shadow" && !version.AuditModeAvailable() {
					t.Skip("this build has no audit mode")
				}
				if mode == "shadow" {
					grantDanger(t, config.DangerAuditMode) // this test is about what audit mode records
				}
				f := newRetryFixture(t)
				for _, name := range []string{"victim.txt", ".env"} {
					if err := os.WriteFile(filepath.Join(f.root, name), []byte("x"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				log := filepath.Join(t.TempDir(), "audit.jsonl")
				// The last --mode wins over the fixture's default.
				f.broker(t, "sess-policy-decision", "--mode", mode, "--shell", "bapsh", "--shell-hint", "bash", "--audit-log", log, tc.command)
				entries, err := audit.ReadEntries(log)
				if err != nil || len(entries) == 0 {
					t.Fatalf("no audit record: %v", err)
				}
				got := entries[len(entries)-1]
				want := tc.enforced
				if mode == "shadow" {
					want = tc.audited
				}
				if got.PolicyDecision != tc.policy || (want != "" && got.Decision != want) || (want == "" && got.Decision == "allow") {
					t.Fatalf("policy_decision=%q decision=%q, want %q and %q (reason: %s)",
						got.PolicyDecision, got.Decision, tc.policy, want, got.Reason)
				}
			})
		}
	}
}

// The broker's own --mode flag is one more local way to ask for audit mode. Without a grant it
// changes nothing: the command is held for approval exactly as in enforce mode.
func TestAuditFlagWithoutAGrantStillEnforces(t *testing.T) {
	if !version.AuditModeAvailable() {
		t.Skip("this build has no audit mode")
	}
	f := newRetryFixture(t)
	if err := os.WriteFile(filepath.Join(f.root, "victim.txt"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	resp := f.broker(t, "sess-audit-ungranted", "--mode", "shadow", "--shell", "bapsh", "--shell-hint", "bash", "--audit-log", log, "rm victim.txt")
	if resp.Allowed || resp.Decision != "pending_approval" {
		t.Fatalf("an ungranted --mode shadow must still ask for approval, got allowed=%v decision=%q", resp.Allowed, resp.Decision)
	}
	if _, err := os.Stat(filepath.Join(f.root, "victim.txt")); err != nil {
		t.Fatalf("the file was removed: %v", err)
	}
}

func TestApprovedRetryRecordsThatApprovalWasRequired(t *testing.T) {
	f := newRetryFixture(t)
	if err := os.WriteFile(filepath.Join(f.root, "victim.txt"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	args := []string{"--shell", "bapsh", "--shell-hint", "bash", "--audit-log", log, "rm victim.txt"}
	f.approveOnlyRequest(t, f.broker(t, "sess-policy-approved", args...))
	f.assertRetryAccepted(t, f.broker(t, "sess-policy-approved", args...))
	entries, err := audit.ReadEntries(log)
	if err != nil || len(entries) == 0 {
		t.Fatalf("no audit record: %v", err)
	}
	got := entries[len(entries)-1]
	if got.Decision != "allow" || got.PolicyDecision != "approval_required" || got.Approval != "human" || got.GrantID == "" {
		t.Fatalf("decision=%q policy_decision=%q approval=%q grant=%q", got.Decision, got.PolicyDecision, got.Approval, got.GrantID)
	}
}

func TestParseSessionFlags(t *testing.T) {
	for _, tc := range []struct {
		args    string
		ok      bool
		session bool
		hours   int
	}{
		{"req-1", true, true, 4},
		{"req-1 --once", true, false, 4},
		{"req-1 --hours 2", true, true, 2},
		{"req-1 --once --hours 2", false, false, 0},
		{"req-1 --once --session", false, false, 0},
		{"req-1 --session", true, true, 4},
		{"--session --hours 2 req-1", true, true, 2},
		{"req-1 --remember", true, false, 4},
		{"req-1 --session --hours 13", false, false, 0},
		{"req-1 --session --remember", false, false, 0},
	} {
		rest, session, ttl, err := parseSessionFlags(strings.Fields(tc.args))
		if (err == nil) != tc.ok {
			t.Errorf("%q: err %v", tc.args, err)
		} else if tc.ok && (session != tc.session || int(ttl.Hours()) != tc.hours || len(rest) == 0) {
			t.Errorf("%q: rest %v session %v ttl %v", tc.args, rest, session, ttl)
		}
	}
}

// Through the real broker: after one approval for the session, another command in the same scope is
// permitted without a new request and recorded as such. Decision-only so nothing is compiled.
func TestSessionApprovalThroughTheBroker(t *testing.T) {
	f := newRetryFixture(t)
	// The default policy now allows go test in the workspace (`go -C <dir>` is no longer misclassified as an
	// unknown action), so install a signed policy where it needs a human, as an organisation can choose.
	raw, err := os.ReadFile(filepath.Join("..", "internal", "authz", "default_permission_policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`("id":\s*"allow-build-and-test",\s*"tier":\s*)"allow"`)
	if !re.Match(raw) {
		t.Fatal("the default policy no longer has the allow-build-and-test rule this test tightens")
	}
	tight := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(tight, re.ReplaceAll(raw, []byte(`${1}"approve"`)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := authz.InstallSignedPermissionPolicy(f.zsp, tight); err != nil {
		t.Fatal(err)
	}
	const session = "sess-approve-for-session"
	if err := os.MkdirAll(filepath.Join(f.root, "sub", "pkg"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "sub", "go.mod"), []byte("module sub\n"), 0600); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	run := func(command string) types.ExecResponse {
		return f.broker(t, session, "--decision-only", "--consume", "--shell", "bapsh", "--shell-hint", "bash", "--audit-log", log, command)
	}
	first := run("go -C sub test ./...")
	list, err := authz.ListPendingApprovals(f.zsp)
	if err != nil || len(list) != 1 {
		t.Fatalf("expected one request: %+v %v (%s)", list, err, first.Reason)
	}
	approved, _, err := authz.DecidePendingApproval(f.zsp, list[0].ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authz.ApproveForSession(f.zsp, *approved, 0, "developer"); err != nil {
		t.Fatal(err)
	}
	f.assertRetryAccepted(t, run("go -C sub test ./..."))
	f.assertRetryAccepted(t, run("go -C sub test -count=1 ./pkg"))
	entries, err := audit.ReadEntries(log)
	if err != nil || len(entries) == 0 {
		t.Fatalf("no audit record: %v", err)
	}
	got := entries[len(entries)-1]
	if got.Decision != "allow" || got.PolicyDecision != "approval_required" || got.Approval != "session" {
		t.Fatalf("decision=%q policy_decision=%q approval=%q", got.Decision, got.PolicyDecision, got.Approval)
	}
	if resp := run("go -C sub run ."); resp.Allowed {
		t.Fatal("go run is outside the approved scope and must ask")
	}
}

// The file name is only known once bapsh expands $X, so enforcement can do no better than ask.
// Approving that question must still not delete the policy.
func TestApprovingAnUnexpandedDeleteDoesNotDeleteThePolicy(t *testing.T) {
	f := newRetryFixture(t)
	args := []string{"--shell", "bapsh", "--shell-hint", "bash", "X=policy.cedar; rm $X"}
	f.approveOnlyRequest(t, f.broker(t, "sess-policy-unexpanded", args...))
	f.broker(t, "sess-policy-unexpanded", args...)
	if _, err := os.Stat(filepath.Join(f.root, "policy.cedar")); err != nil {
		t.Fatalf("policy.cedar did not survive an approved `rm $X`: %v", err)
	}
}

func TestPolicyDecisionFor(t *testing.T) {
	for _, tc := range []struct {
		decision, reason, approvedBy string
		shadowed                     bool
		shadowReason                 string
		want                         string
	}{
		{"allow", "", "", false, "", "allow"},
		{"allow", "", "human", false, "", "approval_required"},
		{"stepup_allow", "", "", false, "", "approval_required"},
		{"pending_approval", "", "", false, "", "approval_required"},
		{"deny", "BAP POLICY DENIAL: credential access", "", false, "", "deny"},
		{"shadow_deny", "", "", true, "HumanApprovalRequired: fs:file:delete", "approval_required"},
		{"shadow_deny", "", "", true, "HumanApprovalRequired: fs:read; BAP POLICY DENIAL: credential access", "deny"},
		{"shadow_deny", "", "", true, "path escapes workspace", "deny"},
	} {
		if got := policyDecisionFor(tc.decision, tc.reason, tc.approvedBy, tc.shadowed, tc.shadowReason); got != tc.want {
			t.Errorf("%+v: got %q", tc, got)
		}
	}
}
