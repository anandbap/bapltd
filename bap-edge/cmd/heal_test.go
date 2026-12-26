package cmd

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bap-edge/internal/authz"
)

func healTestEnv(t *testing.T) healEnv {
	t.Helper()
	root := t.TempDir()
	env := healEnv{
		Home: filepath.Join(root, "home"), Workspace: filepath.Join(root, "ws"), StateDir: filepath.Join(root, "state"),
		ZSPDir: filepath.Join(root, "zsp"), UserBin: filepath.Join(root, "home", "bin"), Now: time.Now(),
		LookPath: func(string) (string, error) { return "", errors.New("no") },
		Dial:     func(string) error { return errors.New("refused") },
	}
	for _, d := range []string{env.Home, env.Workspace, env.StateDir, env.ZSPDir, env.UserBin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The tests run inside the broker; a human-only command must be allowed to run here.
	t.Setenv("BAP_IN_BROKER", "")
	old := agentLineageProbe
	agentLineageProbe = func() (string, bool) { return "", false }
	t.Cleanup(func() { agentLineageProbe = old })
	return env
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func stubChallenge(t *testing.T, ok bool) *int {
	t.Helper()
	calls := 0
	old := healHumanChallenge
	healHumanChallenge = func(string, []string, []string, string, *bufio.Reader) bool { calls++; return ok }
	t.Cleanup(func() { healHumanChallenge = old })
	return &calls
}

func TestHealFindsNothingOnACleanMachine(t *testing.T) {
	env := healTestEnv(t)
	if got := findHealIssues(env); len(got) != 0 {
		t.Fatalf("a clean machine reported problems: %+v", got)
	}
}

func TestHealDryRunChangesNothing(t *testing.T) {
	env := healTestEnv(t)
	cursor := filepath.Join(env.StateDir, "audit.jsonl.recovery-aa.jsonl.cursor")
	writeFile(t, cursor, "{}")
	var out bytes.Buffer
	if err := runHeal(nil, &out, env, bufio.NewReader(strings.NewReader("")), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cursor); err != nil {
		t.Fatal("a dry run moved a file")
	}
	if !strings.Contains(out.String(), "HEAL-003") || !strings.Contains(out.String(), "Nothing was changed") {
		t.Errorf("the plan must be shown and say nothing changed:\n%s", out.String())
	}
}

func TestHealApplyQuarantinesDebrisAndDeletesNothing(t *testing.T) {
	env := healTestEnv(t)
	cursor := filepath.Join(env.StateDir, "audit.jsonl.recovery-aa.jsonl.cursor")
	writeFile(t, cursor, `{"epoch":"x"}`)
	writeFile(t, filepath.Join(env.StateDir, "hook-evidence", "bad.json"), "not json")
	writeFile(t, filepath.Join(env.StateDir, "hook-evidence", "good.json"), `{"session_id":"s","event_id":"e","reporting_layer":"hook"}`)
	writeFile(t, filepath.Join(env.StateDir, "identity.addr"), "127.0.0.1:1")
	var recorded []string
	var out bytes.Buffer
	if err := runHeal([]string{"--apply"}, &out, env, bufio.NewReader(strings.NewReader("")), func(id, _ string) { recorded = append(recorded, id) }); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, p := range []string{cursor, filepath.Join(env.StateDir, "hook-evidence", "bad.json"), filepath.Join(env.StateDir, "identity.addr")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s was not set aside", p)
		}
	}
	if _, err := os.Stat(filepath.Join(env.StateDir, "hook-evidence", "good.json")); err != nil {
		t.Error("a valid hook event file was touched")
	}
	q, _ := filepath.Glob(filepath.Join(env.StateDir, "quarantine", "*", "*"))
	if len(q) < 4 { // three files plus the manifest
		t.Errorf("set-aside files and a manifest must exist in quarantine: %v", q)
	}
	if len(recorded) != 3 {
		t.Errorf("each fix must be recorded for the ledger: %v", recorded)
	}
}

func TestHealRefusesApplyInsideAnAgent(t *testing.T) {
	env := healTestEnv(t)
	agentLineageProbe = func() (string, bool) { return "agent-session-1", true }
	cursor := filepath.Join(env.StateDir, "audit.jsonl.recovery-aa.jsonl.cursor")
	writeFile(t, cursor, "{}")
	var out bytes.Buffer
	if err := runHeal([]string{"--apply"}, &out, env, bufio.NewReader(strings.NewReader("")), nil); err == nil {
		t.Fatal("an agent must not be able to apply a heal")
	}
	if _, err := os.Stat(cursor); err != nil {
		t.Error("the file moved although the agent was refused")
	}
	// Listing is read-only and stays available to an agent, so it can tell the user to run heal.
	if err := runHeal(nil, &out, env, bufio.NewReader(strings.NewReader("")), nil); err != nil {
		t.Errorf("listing must work for an agent: %v", err)
	}
}

func deadHookSettings(t *testing.T, env healEnv) string {
	t.Helper()
	settings := filepath.Join(env.Workspace, ".claude", "settings.json")
	dead := filepath.Join(env.UserBin, "interceptor.exe")
	writeFile(t, settings, `{"other":{"keep":true},"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":`+jsonString(dead)+`}]}],`+
		`"ConfigChange":[{"hooks":[{"type":"command","command":"keepme ${X}"}]}]}}`)
	return settings
}

func TestHealConfigFixNeedsTheHumanCodeAndKeepsTheOriginal(t *testing.T) {
	env := healTestEnv(t)
	settings := deadHookSettings(t, env)
	before, _ := os.ReadFile(settings)

	// Code refused: the file must not change.
	calls := stubChallenge(t, false)
	var out bytes.Buffer
	_ = runHeal([]string{"--apply"}, &out, env, bufio.NewReader(strings.NewReader("")), nil)
	after, _ := os.ReadFile(settings)
	if string(after) != string(before) || *calls != 1 {
		t.Fatalf("a refused code must leave the settings untouched (calls=%d)", *calls)
	}

	// Code accepted, no adapter available: the dead entry goes, everything else stays.
	stubChallenge(t, true)
	out.Reset()
	if err := runHeal([]string{"--apply"}, &out, env, bufio.NewReader(strings.NewReader("")), nil); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	got, _ := os.ReadFile(settings)
	if strings.Contains(string(got), "interceptor.exe") || !strings.Contains(string(got), `"keep": true`) || !strings.Contains(string(got), "keepme") {
		t.Errorf("only the dead hook may be removed:\n%s", got)
	}
	kept, _ := filepath.Glob(filepath.Join(env.StateDir, "quarantine", "*", "*.before"))
	if len(kept) != 1 {
		t.Errorf("the original settings must be kept: %v", kept)
	}
}

func TestHealRepointsADeadHookAtTheAdapterWhenItExists(t *testing.T) {
	env := healTestEnv(t)
	settings := deadHookSettings(t, env)
	adapter := filepath.Join(env.UserBin, "plugins", "claude", "scripts", "bap-hook-adapter")
	if filepath.Ext(adapter) == "" && os.PathSeparator == '\\' {
		adapter += ".exe"
	}
	writeFile(t, adapter, "x")
	stubChallenge(t, true)
	var out bytes.Buffer
	if err := runHeal([]string{"--apply"}, &out, env, bufio.NewReader(strings.NewReader("")), nil); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	got, _ := os.ReadFile(settings)
	if !strings.Contains(string(got), "bap-hook-adapter") || !strings.Contains(string(got), `"--event"`) || !strings.Contains(string(got), `"PreToolUse"`) {
		t.Errorf("the hook must point at the adapter with its event:\n%s", got)
	}
	if left := checkHookCommands([]string{settings}, env.LookPath); len(left) != 0 {
		t.Errorf("a healed settings file still has dead hooks: %+v", left)
	}
}

func TestHealRefreshesAnOutdatedHookCopy(t *testing.T) {
	env := healTestEnv(t)
	writeFile(t, filepath.Join(env.UserBin, "bapedge.exe"), "new")
	stale := filepath.Join(env.UserBin, "plugins", "claude", "scripts", "bap-hook-adapter.exe")
	current := filepath.Join(env.UserBin, "plugins", "codex", "scripts", "bap-hook-adapter.exe")
	writeFile(t, stale, "old")
	writeFile(t, current, "new")

	issues := findHealIssues(env)
	if len(issues) != 1 || issues[0].ID != "HEAL-006" || len(issues[0].Paths) != 1 || issues[0].Paths[0] != stale {
		t.Fatalf("only the outdated copy may be flagged: %+v", issues)
	}
	// It replaces what enforces the hooks, so it needs the human code.
	stubChallenge(t, false)
	var out bytes.Buffer
	_ = runHeal([]string{"--apply"}, &out, env, bufio.NewReader(strings.NewReader("")), nil)
	if got, _ := os.ReadFile(stale); string(got) != "old" {
		t.Fatalf("a refused code must leave the copy alone, got %q", got)
	}
	stubChallenge(t, true)
	if err := runHeal([]string{"--apply"}, &out, env, bufio.NewReader(strings.NewReader("")), nil); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if got, _ := os.ReadFile(stale); string(got) != "new" {
		t.Errorf("the copy was not refreshed, got %q", got)
	}
	if kept, _ := filepath.Glob(filepath.Join(env.StateDir, "quarantine", "*", "*.before")); len(kept) != 1 {
		t.Errorf("the old copy must be kept: %v", kept)
	}
}

func TestHealSetsAsideExpiredApprovalsOnly(t *testing.T) {
	env := healTestEnv(t)
	expired := &authz.PendingApproval{ID: "req-old", Status: "pending", CreatedAt: env.Now.Add(-48 * time.Hour), ExpiresAt: env.Now.Add(-24 * time.Hour)}
	live := &authz.PendingApproval{ID: "req-live", Status: "pending", CreatedAt: env.Now, ExpiresAt: env.Now.Add(time.Hour)}
	for _, p := range []*authz.PendingApproval{expired, live} {
		body := `{"id":"` + p.ID + `","status":"pending","created_at":"` + p.CreatedAt.Format(time.RFC3339) + `","expires_at":"` + p.ExpiresAt.Format(time.RFC3339) + `"}`
		writeFile(t, authz.ApprovalFilePath(env.ZSPDir, p.ID), body)
	}
	issues := findHealIssues(env)
	if len(issues) != 1 || issues[0].ID != "HEAL-004" || len(issues[0].Paths) != 1 || !strings.Contains(issues[0].Paths[0], "req-old") {
		t.Fatalf("only the expired request may be flagged: %+v", issues)
	}
}

func TestHealIdentityAddrKeptWhenServiceIsListening(t *testing.T) {
	env := healTestEnv(t)
	writeFile(t, filepath.Join(env.StateDir, "identity.addr"), "127.0.0.1:1")
	env.Dial = func(string) error { return nil }
	if got := findHealIssues(env); len(got) != 0 {
		t.Fatalf("a live identity service address was flagged: %+v", got)
	}
}
