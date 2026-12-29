package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/capability"
	"bap-edge/internal/passkey"
)

// passkeyModeOn switches passkey mode on with no enrolled key, for what must hold without one.
func passkeyModeOn(t *testing.T) {
	t.Helper()
	previous := authz.ApprovalPolicy
	t.Cleanup(func() { authz.ApprovalPolicy = previous })
	authz.ApprovalPolicy = func() (string, []passkey.Key) { return "passkey", nil }
}

// typedMode pins typed-code mode, to lay down what a forger with this machine's secret could write.
func typedMode(t *testing.T) {
	t.Helper()
	previous := authz.ApprovalPolicy
	t.Cleanup(func() { authz.ApprovalPolicy = previous })
	authz.ApprovalPolicy = nil
}

func TestForgedRememberedRuleIsIgnored(t *testing.T) {
	typedMode(t)
	zspDir := e2eEnv(t)
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	if err := os.Mkdir(filepath.Join(ws, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(ws); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(previous) })
	if err := os.WriteFile(filepath.Join(ws, "check.py"), []byte("print('ok')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(session string) bool {
		return evaluateWithBapedgeTool(session, "claude-code", "PowerShell", "python check.py", "").Allowed
	}

	if run("forge-1") {
		t.Fatal("the script must not run before anyone approved it")
	}
	list, err := authz.ListPendingApprovals(zspDir)
	if err != nil || len(list) != 1 {
		t.Fatalf("one request expected: %v %+v", err, list)
	}
	approved, _, err := authz.DecidePendingApproval(zspDir, list[0].ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := rememberApproval(zspDir, *approved, authz.DefaultRememberTTL); err != nil {
		t.Fatal(err)
	}
	if !run("forge-2") {
		t.Fatal("the rule must hold in typed-code mode, or this test proves nothing")
	}

	matched := func() bool {
		return authz.MatchRememberedRule(zspDir, "python check.py", approved.Workspace, "powershell") != nil
	}
	if !matched() {
		t.Fatal("the rule must match in typed-code mode, or this test proves nothing")
	}

	passkeyModeOn(t)
	if matched() {
		t.Fatal("a rule without a passkey record must permit nothing")
	}
	// It stays listed, so that a person can see it and forget it.
	if rules, err := authz.ListRememberedRules(zspDir); err != nil || len(rules) != 1 {
		t.Fatalf("the rule must still be listed: %v %+v", err, rules)
	}
	if run("forge-3") {
		t.Fatal("ran on a rule no passkey approved")
	}
	if err := rememberApproval(zspDir, *approved, authz.DefaultRememberTTL); !errors.Is(err, authz.ErrPasskeyRequired) {
		t.Fatalf("a typed approval must not make a rule: %v", err)
	}
}

func TestForgedAutoApproveWindowIsOff(t *testing.T) {
	typedMode(t)
	dir := t.TempDir()
	if _, err := authz.SetAutoApprove(dir, true, time.Hour, "forger"); err != nil {
		t.Fatal(err)
	}
	passkeyModeOn(t)
	if on, _, _ := authz.AutoApproveStatus(dir); on {
		t.Fatal("a window without a passkey record is on")
	}
}

func TestAutoApproveRefusesTypedCodeInPasskeyMode(t *testing.T) {
	page, _ := usePasskeyApproval(t)
	if _, err := authz.SetAutoApprove(page.dir, true, time.Hour, "tester"); !errors.Is(err, authz.ErrPasskeyRequired) {
		t.Fatal(err)
	}
	end := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	page.answer = "pending"
	if _, err := confirmStatement("autoapprove:on", "workstation", authz.AutoApproveStatement(end)); err == nil {
		t.Fatal("opened with nobody at the page")
	}
	page.answer = "approved"
	rec, err := confirmStatement("autoapprove:on", "workstation", authz.AutoApproveStatement(end))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authz.SetAutoApproveApproved(page.dir, end.Add(time.Hour), "tester", *rec); err == nil {
		t.Fatal("a longer window than was signed")
	}
	if _, err := authz.SetAutoApproveApproved(page.dir, end, "tester", *rec); err != nil {
		t.Fatal(err)
	}
	if on, _, _ := authz.AutoApproveStatus(page.dir); !on {
		t.Fatal("the signed window is not on")
	}
}

func TestTrustRefusesTypedCodeInPasskeyMode(t *testing.T) {
	usePasskeyApproval(t)
	ws, outside := t.TempDir(), t.TempDir()
	t.Setenv("BAP_GLOBAL_PERMISSIONS", filepath.Join(t.TempDir(), "global.json"))
	trusted := func() bool {
		ok, _ := authz.IsTargetAuthorized(ws, "s", outside, "write")
		return ok
	}
	if err := authz.GrantPermission(ws, "s", outside, "project", []string{"write"}); !errors.Is(err, authz.ErrPasskeyRequired) {
		t.Fatal(err)
	}
	perm, err := authz.PlanPermission(ws, "s", outside, "project", []string{"write"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if perm.Approval, err = confirmStatement("trust:grant", perm.Path, authz.PermissionStatement(perm, "project", ws)); err != nil {
		t.Fatal(err)
	}
	longer := perm
	longer.Until = perm.Until.AddDate(0, 6, 0)
	if err := authz.SavePermission(ws, longer); err == nil {
		t.Fatal("saved for longer than was signed")
	}
	if err := authz.SavePermission(ws, perm); err != nil || !trusted() {
		t.Fatalf("the signed trust must hold: %v", err)
	}
	authz.ApprovalPolicy = func() (string, []passkey.Key) { return "passkey", nil }
	if trusted() {
		t.Fatal("trust held after its passkey was revoked")
	}
}

func TestEgressRefusesTypedCodeInPasskeyMode(t *testing.T) {
	page, _ := usePasskeyApproval(t)
	ws := t.TempDir()
	path := filepath.Join(t.TempDir(), "profile.json")
	next, err := capability.New(ws).AddEgressFor("example.com", 1)
	if err != nil {
		t.Fatal(err)
	}
	page.answer = "pending"
	if err := allowEgress(next, path, "example.com"); err == nil {
		t.Fatal("allowed with nobody at the page")
	}
	if got := approvedBoundary(next).EgressAllow; len(got) != 0 {
		t.Fatalf("an unsigned host is reachable: %v", got)
	}
	page.answer = "approved"
	if err := allowEgress(next, path, "example.com"); err != nil {
		t.Fatal(err)
	}
	saved, err := capability.Load(path, ws)
	if err != nil {
		t.Fatal(err)
	}
	if got := approvedBoundary(saved).EgressAllow; len(got) != 1 {
		t.Fatalf("the signed host was dropped: %v", got)
	}
}

func TestPolicyInstallRefusesTypedCodeInPasskeyMode(t *testing.T) {
	typedMode(t)
	dir := t.TempDir()
	source := filepath.Join("..", "internal", "authz", "default_permission_policy.json")
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, secret, err := authz.EnsureSessionPrincipal(dir, "s1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := authz.InstallSignedPermissionPolicy(dir, source); err != nil {
		t.Fatal(err)
	}

	usePasskeyApproval(t)
	if _, err := authz.LoadPermissionPolicy(dir, secret); err == nil {
		t.Fatal("a policy no passkey approved was loaded")
	}
	if err := authz.InstallSignedPermissionPolicy(dir, source); !errors.Is(err, authz.ErrPasskeyRequired) {
		t.Fatal(err)
	}
	rec, err := confirmStatement("policy:install", "workstation", authz.PolicyStatement(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := authz.InstallApprovedPermissionPolicy(dir, data, *rec); err != nil {
		t.Fatal(err)
	}
	if _, err := authz.LoadPermissionPolicy(dir, secret); err != nil {
		t.Fatal(err)
	}
}

func TestDevOverrideRefusesEnvironmentInPasskeyMode(t *testing.T) {
	passkeyModeOn(t)
	t.Chdir(t.TempDir())
	t.Setenv("BAP_STATE_DIR", t.TempDir())
	t.Setenv("BAP_DEV_OVERRIDE", "1")
	if err := os.WriteFile("bap-config.json", []byte(`{"dev_override":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if on, _ := configuredDevOverride(); on {
		t.Fatal("the override opened without a passkey")
	}
	if mcpDevOverrideActive() {
		t.Fatal("MCP enrollment was skipped without a passkey")
	}
}

func TestStepUpRefusesSessionTrustInPasskeyMode(t *testing.T) {
	passkeyModeOn(t)
	recordSessionTrust("paths-s1", "git push", "git", "session")
	if isSessionTrustGranted("paths-s1", "git push", "git") {
		t.Fatal("session trust held")
	}
}

func TestTurningOffNeedsNoPasskey(t *testing.T) {
	typedMode(t)
	dir, ws, outside := t.TempDir(), t.TempDir(), t.TempDir()
	t.Chdir(ws)
	t.Setenv("BAP_IN_BROKER", "")
	t.Setenv("BAP_GLOBAL_PERMISSIONS", filepath.Join(t.TempDir(), "global.json"))
	if _, err := authz.SetAutoApprove(dir, true, time.Hour, "tester"); err != nil {
		t.Fatal(err)
	}
	if err := authz.GrantPermission(ws, "s", outside, "global", []string{"write"}); err != nil {
		t.Fatal(err)
	}
	passkeyModeOn(t) // no key at all, so anything that asked for a passkey would fail
	if _, err := authz.SetAutoApprove(dir, false, 0, ""); err != nil {
		t.Fatal(err)
	}
	if err := RunUntrust([]string{"--global", outside}); err != nil {
		t.Fatal(err)
	}
}
