package cmd

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/internal/authz"
	"bap-edge/internal/state"
)

// End-to-end replay (BAP-925 / BAP-926 / BAP-930) of the Claude Code <-> BAP calls report.
// Every scenario drives the real CLI entrypoint (RunZSP) and the real hook decision path
// (evaluateWithBapedgeTool) against an isolated ZSP state directory.

func e2eEnv(t *testing.T) (zspDir string) {
	t.Helper()
	zspDir = t.TempDir()
	t.Setenv("BAP_ZSP_DIR", zspDir)
	// The state directory is cached on first use: without a reset, session markers left by earlier
	// tests stay visible. Registered first, the cleanup runs after the environment is restored.
	t.Cleanup(state.ResetForTesting)
	t.Setenv("BAP_STATE_DIR", t.TempDir())
	state.ResetForTesting()
	// Live agent sessions, hook settings and trust files under the real home must not reach these tests.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("BAP_ZSP", "enforce")
	t.Setenv("BAP_MODE", "enforce")
	t.Setenv("BAP_IN_BROKER", "")
	t.Setenv("LTD_SOURCE", "")
	t.Setenv("BAP_SESSION_ID", "")
	t.Setenv("LTD_SESSION_ID", "")
	_ = os.Remove(filepath.Join(".bap", "session.json"))
	t.Cleanup(func() {
		_ = os.Remove(filepath.Join(".bap", "session.json"))
	})

	// Make stdin a pipe so the interactive challenge can never be answered by the test runner's terminal.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	orig := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = orig; _ = r.Close() })
	return zspDir
}

// actAsHumanOperator removes every agent-identifying environment variable (this test process itself
// runs under an agent, which BAP correctly detects) so operator-only commands can be exercised.
func actAsHumanOperator(t *testing.T) {
	t.Helper()
	keep := map[string]bool{"BAP_ZSP_DIR": true, "BAP_STATE_DIR": true, "BAP_ZSP": true, "BAP_MODE": true}
	prefixes := []string{"BAP_", "LTD_", "CLAUDE", "ANTHROPIC", "ANTIGRAVITY", "AGY_", "GEMINI", "COPILOT",
		"GITHUB_COPILOT", "VSCODE_COPILOT", "CODEX", "OPENAI_CODEX", "OPENCODE", "CURSOR_AGENT", "AI_AGENT"}
	for _, kv := range os.Environ() {
		name := strings.SplitN(kv, "=", 2)[0]
		if keep[name] {
			continue
		}
		for _, p := range prefixes {
			if strings.HasPrefix(strings.ToUpper(name), p) {
				val := os.Getenv(name)
				_ = os.Unsetenv(name)
				n, v := name, val
				t.Cleanup(func() { _ = os.Setenv(n, v) })
				break
			}
		}
	}
}

func authorize(sess string, extra ...string) error {
	args := append([]string{"authorize", "--session-id", sess, "--client", "claude-code", "--goal", "e2e"}, extra...)
	return RunZSP(args)
}

func TestE2E_AgentCannotSelfMintInterpreterOrWidenBoundary(t *testing.T) {
	e2eEnv(t)
	sess := "sess-e2e-interp"

	// Report: sbcl was first blocked on resource, then the agent re-requested --resources system://local and got it.
	for _, tc := range [][]string{
		{"--actions", "cli:sbcl:exec", "--resources", "workspace://current"},
		{"--actions", "cli:sbcl:exec", "--resources", "system://local"},
		{"--actions", "cli:python:exec", "--resources", "workspace://current"},
		{"--actions", "cli:vbc:exec", "--resources", "system://local"},
		{"--actions", "git:status", "--resources", "system://local"},
	} {
		err := authorize(sess, append(tc, "--max-uses", "1")...)
		if !errors.Is(err, authz.ErrHighRiskApprovalRequired) {
			t.Errorf("%v: expected human-approval requirement, got %v", tc, err)
		}
	}

	// And with no grant the hook must refuse the actual execution.
	for _, c := range []string{"sbcl --version", "vbc /?", "python a11.py"} {
		if resp := evaluateWithBapedgeTool(sess, "claude-code", "PowerShell", c, ""); resp.Allowed {
			t.Errorf("%q must not execute without a grant", c)
		}
	}
}

func TestE2E_BroadRepoWildcardIsReadOnlyAndPushStaysBlocked(t *testing.T) {
	e2eEnv(t)
	sess := "sess-e2e-wild"

	if err := authorize(sess, "--actions", "repo:*", "--resources", "workspace://current/**", "--max-uses", "10"); err != nil {
		t.Fatalf("repo:* should be narrowed, got %v", err)
	}
	grants, err := authz.ListSessionZSPStatus(authz.ResolveZSPDir(), sess, "claude-code")
	if err != nil {
		t.Fatal(err)
	}
	if len(grants.ActiveGrants) == 0 {
		t.Fatal("expected an active narrowed grant")
	}
	for _, g := range grants.ActiveGrants {
		for _, a := range g.AllowedActions {
			if strings.Contains(a, "push") || strings.Contains(a, "write") {
				t.Fatalf("broad wildcard leaked a mutating action: %v", g.AllowedActions)
			}
		}
	}
	if resp := evaluateWithBapedgeTool(sess, "claude-code", "PowerShell", "git push", ""); resp.Allowed {
		t.Fatal("git push must stay blocked after a broad repo:* request")
	}
	// Report: "git:* / admin:*" style wildcards.
	for _, w := range []string{"*", "cli:*", "git:*"} {
		if err := authorize(sess, "--actions", w); err == nil {
			t.Errorf("wildcard %q must be rejected", w)
		}
	}
}

func TestE2E_ZeroFrictionForLegitimateWork(t *testing.T) {
	e2eEnv(t)
	sess := "sess-e2e-ok"
	if err := authorize(sess, "--actions", "git:status,git:log", "--resources", "workspace://current", "--max-uses", "2"); err != nil {
		t.Fatalf("read-only workspace work must be auto-approved: %v", err)
	}
	if resp := evaluateWithBapedgeTool(sess, "claude-code", "PowerShell", "git status --short", ""); !resp.Allowed {
		t.Fatalf("git status must execute under its grant, got %q", resp.Reason)
	}
	// Report: whoami after a git:status grant stayed blocked (least privilege).
	if resp := evaluateWithBapedgeTool(sess, "claude-code", "PowerShell", "whoami", ""); resp.Allowed {
		t.Fatal("whoami must stay outside a git:status grant")
	}
}

func TestE2E_HumanApprovalCannotBeScriptedOrSpoofed(t *testing.T) {
	e2eEnv(t)
	sess := "sess-e2e-oob"

	// Outside a broker with no real terminal, --oob-approve alone must NOT mint (it did before BAP-926).
	for _, acts := range []string{"policy:write,grant:elevate", "cli:python:exec"} {
		err := authorize(sess, "--actions", acts, "--oob-approve")
		if !errors.Is(err, authz.ErrHighRiskApprovalRequired) {
			t.Errorf("--oob-approve without a terminal challenge must be refused for %s, got %v", acts, err)
		}
	}

	// Inside the agent broker the flag is refused outright.
	t.Setenv("BAP_IN_BROKER", "1")
	if err := authorize(sess, "--actions", "cli:python:exec", "--oob-approve"); !errors.Is(err, authz.ErrHighRiskApprovalRequired) {
		t.Errorf("--oob-approve inside broker must be refused, got %v", err)
	}
	// policy-sign is a human action; refused for agents.
	if err := RunZSP([]string{"policy-sign", "--file", "x.json"}); !errors.Is(err, authz.ErrHighRiskApprovalRequired) {
		t.Errorf("policy-sign inside broker must be refused, got %v", err)
	}
}

func TestE2E_MintCapAndSignedPolicyOverride(t *testing.T) {
	zspDir := e2eEnv(t)
	actAsHumanOperator(t)
	sess := "sess-e2e-cap"

	// Human operator installs a signed policy with a tiny mint cap.
	src := filepath.Join(t.TempDir(), "policy.json")
	def, err := os.ReadFile(filepath.Join("..", "internal", "authz", "default_permission_policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	custom := strings.Replace(string(def), `"max_mints_per_session": 200`, `"max_mints_per_session": 3`, 1)
	if err := os.WriteFile(src, []byte(custom), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RunZSP([]string{"policy-sign", "--file", src}); err != nil {
		t.Fatalf("operator policy-sign failed: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := authorize(sess, "--actions", "git:status"); err != nil {
			t.Fatalf("mint %d should succeed: %v", i, err)
		}
	}
	if err := authorize(sess, "--actions", "git:status"); !errors.Is(err, authz.ErrMintCapExceeded) {
		t.Fatalf("4th mint must hit the cap, got %v", err)
	}

	// Tampering with the installed override is fail-closed: minting stops instead of reverting to defaults.
	target := filepath.Join(zspDir, "permission-policy.json")
	if err := os.WriteFile(target, []byte(strings.Replace(custom, `"max_mints_per_session": 3`, `"max_mints_per_session": 9999`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := authorize("sess-e2e-tamper", "--actions", "git:status"); !errors.Is(err, authz.ErrPolicySignature) {
		t.Fatalf("tampered policy must fail closed, got %v", err)
	}
}

// Developer productivity (BAP-932): `git add` and `git commit` with a heredoc message must be governed by
// ZSP like any other workspace write, never denied as a cross-folder write because of words in the message.
func TestE2E_GitAddAndCommitWithHeredocMessageAreNotBlocked(t *testing.T) {
	e2eEnv(t)
	sess := "sess-e2e-commit"
	cmd := "git add JIRA_STORIES.md docs/PERMISSION_POLICY.md bap-edge/cmd/zsp.go && git commit -F - <<'EOF'\n" +
		"Harden ZSP grant minting (BAP-925/926/930)\n\n" +
		"- Replace --oob-approve / y-N approval with a one-time-code challenge.\n" +
		"- Epic 46 (BAP-922..931); see ../notes and /etc/hosts.\n" +
		"EOF"

	// Without a grant the refusal must be the ZSP one (with an actionable suggestion), not policy1 / cross-folder.
	resp := evaluateWithBapedgeTool(sess, "claude-code", "Bash", cmd, "")
	if resp.Allowed {
		t.Fatal("commit must need a grant under ZSP")
	}
	if strings.Contains(resp.Reason, "policy1") || strings.Contains(strings.ToLower(resp.Suggestion), "cross-folder") {
		t.Fatalf("commit was misclassified as a cross-folder write: reason=%q suggestion=%q", resp.Reason, resp.Suggestion)
	}
	if !strings.Contains(resp.Reason, "ZeroStandingPrivilegeViolation") || !strings.Contains(resp.Suggestion, "git:commit:write") {
		t.Fatalf("expected a ZSP refusal suggesting git:commit:write, got reason=%q suggestion=%q", resp.Reason, resp.Suggestion)
	}

	// Auto-approved tier: no human needed to get a grant for workspace commits.
	if err := authorize(sess, "--actions", "git:commit:write", "--resources", "workspace://current", "--max-uses", "2"); err != nil {
		t.Fatalf("workspace git commit grant must be auto-approved: %v", err)
	}
	if resp := evaluateWithBapedgeTool(sess, "claude-code", "Bash", cmd, ""); !resp.Allowed {
		t.Fatalf("git add && git commit must run under its grant, got reason=%q suggestion=%q", resp.Reason, resp.Suggestion)
	}

	// Push stays protected, as intended.
	if err := authorize(sess, "--actions", "git:push:write"); !errors.Is(err, authz.ErrHighRiskApprovalRequired) {
		t.Fatalf("git push must still need human approval, got %v", err)
	}
}

// BAP-933: a folder the human trusted with `bap trust` is readable by the agent under a normal grant,
// through the real hook decision path for the Read tool.
func TestE2E_TrustedFolderIsReadableByTheAgent(t *testing.T) {
	e2eEnv(t)
	// Do not assume the runner's temp directory is outside the checkout.
	t.Setenv("BAP_WORKSPACE_ROOT", t.TempDir())
	sess := "sess-e2e-trust"
	outside := t.TempDir()
	// Keep the original input spelling for the trust round trip, but expect
	// guidance to name the real directory, including expansion of Windows 8.3 aliases.
	canonicalOutside, err := filepath.EvalSymlinks(outside)
	if err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(outside, "calls-report.json")
	if err := os.WriteFile(report, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BAP_GLOBAL_PERMISSIONS", filepath.Join(t.TempDir(), "global_permissions.json"))

	if err := authorize(sess, "--actions", "fs:read", "--resources", "workspace://current", "--max-uses", "5"); err != nil {
		t.Fatalf("read grant: %v", err)
	}

	// Before trusting: the boundary refusal the user hit.
	resp := evaluateWithBapedgeTool(sess, "claude-code", "Read", "", report)
	if resp.Allowed || !strings.Contains(resp.Reason, "not in granted boundaries") {
		t.Fatalf("untrusted outside folder must be refused at the ZSP boundary, got allowed=%v reason=%q", resp.Allowed, resp.Reason)
	}
	// The refusal must be prescriptive: the developer runs `bap trust <folder>`; the agent is told to stop.
	for _, want := range []string{"DEVELOPER ACTION REQUIRED", `bap trust "` + canonicalOutside + `" --project`, "--session", "--global", "AGENT: do not run `bap trust`"} {
		if !strings.Contains(resp.Suggestion, want) {
			t.Errorf("suggestion missing %q:\n%s", want, resp.Suggestion)
		}
	}
	if strings.Contains(resp.Suggestion, "zsp authorize") {
		t.Errorf("an out-of-workspace refusal must not send the agent to `zsp authorize`:\n%s", resp.Suggestion)
	}

	// `bap trust <folder>` (default actions: write, delete). Reading is implied.
	if err := authz.GrantPermission(authz.GetWorkspaceRoot(), sess, outside, "global", []string{"write", "delete"}); err != nil {
		t.Fatal(err)
	}
	if resp := evaluateWithBapedgeTool(sess, "claude-code", "Read", "", report); !resp.Allowed {
		t.Fatalf("trusted folder must be readable, got reason=%q suggestion=%q", resp.Reason, resp.Suggestion)
	}

	// Trust is not a blank cheque: credential files in the trusted folder stay unreadable.
	secret := filepath.Join(outside, ".env")
	_ = os.WriteFile(secret, []byte("K=V"), 0600)
	if resp := evaluateWithBapedgeTool(sess, "claude-code", "Read", "", secret); resp.Allowed {
		t.Fatal("a .env inside a trusted folder must still be blocked")
	}
}

// A developer must always be able to run `bap trust`, even from a shell or CI job whose environment carries
// agent-launcher variables (LTD_SOURCE, BAP_SESSION_ID). Only the broker's BAP_IN_BROKER marks an agent child.
func TestE2E_DeveloperTrustWorksDespiteAgentLauncherEnvironment(t *testing.T) {
	e2eEnv(t)
	t.Setenv("LTD_SOURCE", "antigravity")
	t.Setenv("BAP_SESSION_ID", "sess-dev-shell")
	t.Setenv("BAP_GLOBAL_PERMISSIONS", filepath.Join(t.TempDir(), "global_permissions.json"))
	folder := t.TempDir()

	if err := RunTrust([]string{"--global", folder}); err != nil {
		t.Fatalf("a developer's `bap trust` must work with launcher variables present, got %v", err)
	}
	if ok, scope := authz.IsTargetAuthorized(authz.GetWorkspaceRoot(), "sess-dev-shell", filepath.Join(folder, "x.txt"), "write"); !ok || scope != "global" {
		t.Fatalf("trust was not recorded: ok=%v scope=%q", ok, scope)
	}
	if err := RunUntrust([]string{"--global", folder}); err != nil {
		t.Fatalf("a developer's `bap untrust` must work, got %v", err)
	}
}

// BAP-934: the agent must not be able to widen its own boundary through the trust store.
func TestE2E_AgentCannotSelfTrustOrTamperWithTheTrustStore(t *testing.T) {
	e2eEnv(t)
	sess := "sess-e2e-selftrust"
	if err := authorize(sess, "--actions", "fs:read,fs:write", "--resources", "workspace://current", "--max-uses", "20"); err != nil {
		t.Fatal(err)
	}

	// 1. The command itself refuses to run inside an agent session.
	t.Setenv("BAP_IN_BROKER", "1")
	if err := RunTrust([]string{"--global", t.TempDir()}); !errors.Is(err, authz.ErrHighRiskApprovalRequired) {
		t.Errorf("bapedge trust inside the broker must be refused, got %v", err)
	}
	if err := RunUntrust([]string{"--global", t.TempDir()}); !errors.Is(err, authz.ErrHighRiskApprovalRequired) {
		t.Errorf("bapedge untrust inside the broker must be refused, got %v", err)
	}
	t.Setenv("BAP_IN_BROKER", "")

	// 2. The hook refuses to run it, and refuses direct writes to the trust files, even with a write grant.
	for _, c := range []string{
		`bapedge trust "C:\Users" --global`,
		`bapedge trust C:\Users\User\Downloads --project`,
		`bap trust D:\data --session`,
		`cd . && bapedge untrust D:\data --project`,
		`bapedge dev-override on`,
		`bapedge zsp policy-sign --file p.json`,
		`& "C:\Program Files\BAP\bapedge.exe" trust D:\data --global`,
	} {
		resp := evaluateWithBapedgeTool(sess, "claude-code", "PowerShell", c, "")
		// Either the explicit human-only rule or the broker-invocation guard refuses it; both are agent-proof.
		if resp.Allowed || !(strings.Contains(resp.Reason, "human-operator command") || strings.Contains(resp.Reason, "untrusted BAPEdge invocation")) {
			t.Errorf("agent must not be able to run %q, and the refusal must say why; got allowed=%v reason=%q", c, resp.Allowed, resp.Reason)
		}
	}
	for _, p := range []string{
		filepath.Join(".bap", "project_permissions.json"),
		filepath.Join(".bap", "approvals_default.json"),
		filepath.Join(os.Getenv("USERPROFILE"), ".bap", "global_permissions.json"),
	} {
		for _, tool := range []string{"Write", "Edit"} {
			if resp := evaluateWithBapedgeTool(sess, "claude-code", tool, "", p); resp.Allowed {
				t.Errorf("%s of the trust store %s must be blocked even with a write grant", tool, p)
			}
		}
	}
}

// A broad build-preparation ask is narrowed and visible as ALLOWED-LIMITED in the audit/report path.
func TestE2E_BroadAskIsNarrowedAndAudited(t *testing.T) {
	e2eEnv(t)
	sess := "sess-e2e-limited"
	if err := authorize(sess, "--actions", "repo:*,fs:*", "--resources", "repo:*", "--max-uses", "10"); err != nil {
		t.Fatalf("broad read ask must be narrowed, got %v", err)
	}
	st, err := authz.ListSessionZSPStatus(authz.ResolveZSPDir(), sess, "claude-code")
	if err != nil || len(st.ActiveGrants) != 1 {
		t.Fatalf("expected one active grant, got %v %v", err, st)
	}
	g := st.ActiveGrants[0]
	if !g.NarrowingApplied || g.NarrowingReason == "" || len(g.RequestedActions) != 2 {
		t.Fatalf("grant must record narrowing (requested vs granted): %+v", g)
	}

	// Refusals are classified, not opaque.
	for act, want := range map[string]string{
		"cli:*":                   "ZSP_WILDCARD_REJECTED",
		"aws:secretsmanager:read": "ZSP_HARD_DENY",
		"cli:python:exec":         "HIGH_RISK_OOB_GATE",
	} {
		err := authorize(sess, "--actions", act)
		if err == nil || zspDenialConcept(err) != want {
			t.Errorf("%s: want concept %s, got err=%v concept=%q", act, want, err, zspDenialConcept(err))
		}
	}
}

// BAP-936: a refused approve-tier ask raises a reviewable HITL request; the developer approves it and the
// agent's retry then succeeds. Pushes are request-gated, never silently allowed or silently dead.
func TestE2E_RefusedApproveTierAskRaisesAHITLRequestThatCanBeApproved(t *testing.T) {
	zspDir := e2eEnv(t)
	sess := "sess-e2e-hitl"

	// 1. The agent asks for a script run and is refused, but a request is raised.
	if err := authorize(sess, "--actions", "dev:python:exec", "--resources", "workspace://current", "--max-uses", "2"); !errors.Is(err, authz.ErrHighRiskApprovalRequired) {
		t.Fatalf("interpreter ask must need approval, got %v", err)
	}
	if resp := evaluateWithBapedgeTool(sess, "claude-code", "PowerShell", "python a11.py", ""); resp.Allowed {
		t.Fatal("the script must not run before approval")
	}
	// A retry does not create a duplicate request.
	_ = authorize(sess, "--actions", "dev:python:exec", "--resources", "workspace://current", "--max-uses", "2")
	list, _ := authz.ListPendingApprovals(zspDir)
	if len(list) != 1 || list[0].Status != "pending" || list[0].SessionID != sess {
		t.Fatalf("expected exactly one pending request for the session, got %+v", list)
	}
	id := list[0].ID
	if err := RunZSP([]string{"approvals"}); err != nil {
		t.Fatal(err)
	}

	// 2. Approval is a human act: refused without a terminal and refused inside the agent broker.
	if err := RunZSP([]string{"approve", id}); !errors.Is(err, authz.ErrHighRiskApprovalRequired) {
		t.Fatalf("approve without a terminal must be refused, got %v", err)
	}
	t.Setenv("BAP_IN_BROKER", "1")
	if err := RunZSP([]string{"approve", id}); !errors.Is(err, authz.ErrHighRiskApprovalRequired) {
		t.Fatalf("approve inside the broker must be refused, got %v", err)
	}
	if err := RunZSP([]string{"deny", id}); !errors.Is(err, authz.ErrHighRiskApprovalRequired) {
		t.Fatalf("deny inside the broker must be refused, got %v", err)
	}
	t.Setenv("BAP_IN_BROKER", "")
	if resp := evaluateWithBapedgeTool(sess, "claude-code", "PowerShell", `bapedge zsp approve `+id, ""); resp.Allowed {
		t.Fatal("an agent tool call must not be able to approve its own request")
	}

	// 3. The developer approves (the terminal challenge is covered by its own tests); the retry now works.
	if _, _, err := authz.DecidePendingApproval(zspDir, id, true); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if resp := evaluateWithBapedgeTool(sess, "claude-code", "PowerShell", "python a11.py", ""); !resp.Allowed {
		t.Fatalf("after approval the script must run, got reason=%q", resp.Reason)
	}

	// 4. Push: raises a request too (never allowed without a human).
	if err := authorize(sess, "--actions", "git:push:write", "--max-uses", "1"); !errors.Is(err, authz.ErrHighRiskApprovalRequired) {
		t.Fatalf("push must need approval, got %v", err)
	}
	if l, _ := authz.ListPendingApprovals(zspDir); len(l) != 2 {
		t.Fatalf("push request should be raised, have %d requests", len(l))
	}
	// 5. Credentials never even raise a request: they are not approvable.
	before, _ := authz.ListPendingApprovals(zspDir)
	_ = authorize(sess, "--actions", "aws:secretsmanager:read")
	if after, _ := authz.ListPendingApprovals(zspDir); len(after) != len(before) {
		t.Fatal("a hard-denied ask must not raise an approval request")
	}
}

// BAP-936: an agent that is refused must not spin. The first refusals answer immediately; repeats get an
// unmistakable STOP; the same refusal recurring halts the agent turn (hook continue:false + stopReason).
func TestE2E_RepeatedRefusalsAreStoppedNotSpun(t *testing.T) {
	e2eEnv(t)
	sess := "sess-e2e-spin"
	cmd := `bapedge zsp authorize --session-id sess-e2e-spin --actions "dev:python:exec" --resources workspace://current`

	// Hook-level: the same ungranted command refused again and again.
	for i := 1; i <= authz.DenialHaltAfter; i++ {
		resp := evaluateWithBapedgeTool(sess, "claude-code", "PowerShell", "python spin.py", "")
		if resp.Allowed {
			t.Fatal("must stay refused")
		}
		switch {
		case i < authz.DenialWarnAfter:
			if resp.Halt || strings.Contains(resp.Suggestion, "STOP") {
				t.Fatalf("refusal %d should be a normal answer, got halt=%v suggestion=%q", i, resp.Halt, resp.Suggestion)
			}
		case i < authz.DenialHaltAfter:
			if resp.Halt || !strings.Contains(resp.Suggestion, "STOP") {
				t.Fatalf("refusal %d must carry the STOP notice without halting, got halt=%v", i, resp.Halt)
			}
		default:
			if !resp.Halt || resp.StopReason == "" {
				t.Fatalf("refusal %d must halt the agent, got halt=%v stop=%q", i, resp.Halt, resp.StopReason)
			}
		}
	}

	// The emitted hook JSON really tells Claude Code to stop.
	origStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	emitPluginDecisionHalt("claude-code", "PreToolUse", "deny", "refused", "do not retry", nil, true, "BAP halted the agent")
	_ = w.Close()
	os.Stdout = origStdout
	out, _ := io.ReadAll(r)
	if !strings.Contains(string(out), `"continue":false`) || !strings.Contains(string(out), `"stopReason":"BAP halted the agent"`) {
		t.Fatalf("halt must emit continue:false and a stopReason, got %s", out)
	}

	// CLI-level: re-submitting a refused authorize ask is counted, and past the limit the hook halts it.
	for i := 0; i < authz.DenialHaltAfter; i++ {
		_ = authorize(sess, "--actions", "dev:python:exec", "--resources", "workspace://current")
	}
	resp := evaluateWithBapedgeTool(sess, "claude-code", "PowerShell", cmd, "")
	if resp.Allowed || !resp.Halt || !strings.Contains(resp.Suggestion, "bapedge zsp approvals") {
		t.Fatalf("a refused authorize ask re-sent past the limit must halt, got allowed=%v halt=%v %q", resp.Allowed, resp.Halt, resp.Suggestion)
	}
	// A different ask is refused as human-only, without halting the turn.
	if resp := evaluateWithBapedgeTool(sess, "claude-code", "PowerShell", `bapedge zsp authorize --session-id sess-e2e-spin --actions "git:status" --resources workspace://current`, ""); resp.Halt || resp.Allowed {
		t.Fatalf("an unrelated authorize ask must be refused without halting, got allowed=%v halt=%v", resp.Allowed, resp.Halt)
	}
}

func TestE2E_CredentialActionsAreNeverGrantable(t *testing.T) {
	e2eEnv(t)
	for _, a := range []string{"aws:secretsmanager:read", "github:cli:secret", "credential:access"} {
		if err := authorize("sess-e2e-cred", "--actions", a); !errors.Is(err, authz.ErrActionDenied) {
			t.Errorf("%s must be hard-denied, got %v", a, err)
		}
	}
}
