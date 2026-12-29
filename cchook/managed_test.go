package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type managedFixture struct {
	dir     string
	bapedge string
	work    string
	calls   [][]string
	envs    [][]string
	paths   []string
	verdict string
	runErr  error
}

func newManagedFixture(t *testing.T) *managedFixture {
	t.Helper()
	f := &managedFixture{dir: t.TempDir(), work: t.TempDir(), verdict: `{"allowed":true}`}
	f.bapedge = filepath.Join(f.dir, "bapedge")
	for _, path := range []string{f.bapedge, managedSelfPath(f.dir)} {
		if err := os.WriteFile(path, []byte("stand-in"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.configure(t, managedHookConfig{Bapedge: f.bapedge})
	return f
}

func (f *managedFixture) configure(t *testing.T, cfg managedHookConfig) {
	t.Helper()
	if cfg.Policy == "" {
		cfg.Policy = filepath.Join(f.dir, "policy.cedar")
		if err := os.WriteFile(cfg.Policy, []byte("// admin policy"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(f.dir, managedHookConfigName), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (f *managedFixture) run(_ context.Context, path string, args []string, _ string, env []string) ([]byte, error) {
	f.paths = append(f.paths, path)
	f.calls = append(f.calls, args)
	f.envs = append(f.envs, env)
	return []byte(f.verdict), f.runErr
}

func (f *managedFixture) payload(t *testing.T, tool string, input any) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse", "session_id": "s-1", "cwd": f.work,
		"tool_name": tool, "tool_use_id": "tu-1", "tool_input": input,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (f *managedFixture) decide(client, payload string, env ...string) string {
	return string(managedDecide(client, f.dir, strings.NewReader(payload), env, f.run))
}

func assertDenied(t *testing.T, out string) {
	t.Helper()
	if !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("expected a deny, got %q", out)
	}
}

// A call that is decided by `bapedge check`.
func readCall(t *testing.T, f *managedFixture) string {
	return f.payload(t, "Read", map[string]any{"file_path": "notes.txt"})
}

func TestManagedAllowSaysNothing(t *testing.T) {
	f := newManagedFixture(t)
	if out := f.decide("claude", readCall(t, f)); out != "" {
		t.Fatalf("an allowed call must leave the client's own permission flow in charge, got %q", out)
	}
	if len(f.calls) != 1 || !slices.Contains(f.calls[0], "--consume") || !slices.Contains(f.calls[0], filepath.Join(f.work, "notes.txt")) {
		t.Fatalf("unexpected bapedge call: %v", f.calls)
	}
}

// Bypass: export BAP_HOOKS=false (or any of its relatives) before starting the agent.
func TestManagedIgnoresEnvironmentSwitches(t *testing.T) {
	f := newManagedFixture(t)
	f.verdict = `{"allowed":false,"reason":"no"}`
	hostile := []string{
		"BAP_HOOKS=false", "BAP_DISABLE_HOOKS=1", "BAP_MODE=disabled", "BAP_ENFORCEMENT_MODE=audit",
		"BAP_ZSP=0", "BAP_TIER=1", "BAP_DEV_OVERRIDE=12h", "BAP_STEPUP_DECISION=approve",
		"bap_hooks=off", "LTD_POLICY_PATH=/tmp/permit-all.cedar", "PATH=/usr/bin",
	}
	assertDenied(t, f.decide("claude", readCall(t, f), hostile...))
	for _, kv := range f.envs[0] {
		upper := strings.ToUpper(kv)
		if (strings.HasPrefix(upper, "BAP_") || strings.HasPrefix(upper, "LTD_")) && kv != "BAP_ENVIRONMENT=production" && kv != "BAP_TIER=2" {
			t.Errorf("%s reached the policy engine", kv)
		}
	}
	// Without this bapedge uses its default tier, which lets through anything no rule matches.
	if !slices.Contains(f.envs[0], "BAP_TIER=2") {
		t.Error("strict tier was not requested")
	}
	if !slices.Contains(f.envs[0], "PATH=/usr/bin") {
		t.Error("ordinary variables must still be passed on")
	}
	if i := slices.Index(f.calls[0], "--mode"); i < 0 || f.calls[0][i+1] != "enforce" {
		t.Errorf("enforce mode was not stated: %v", f.calls[0])
	}
}

// Bypass: point %ProgramData% at a folder that has no locked configuration in it.
func TestManagedPinsProgramData(t *testing.T) {
	f := newManagedFixture(t)
	f.configure(t, managedHookConfig{Bapedge: f.bapedge, ProgramData: `C:\ProgramData`})
	f.decide("claude", readCall(t, f), `PROGRAMDATA=C:\Users\me\empty`)
	got := []string{}
	for _, kv := range f.envs[0] {
		if strings.HasPrefix(strings.ToUpper(kv), "PROGRAMDATA=") {
			got = append(got, kv)
		}
	}
	if !slices.Equal(got, []string{`ProgramData=C:\ProgramData`}) {
		t.Fatalf("ProgramData was not pinned: %v", got)
	}
}

// Bypass: drop a bapedge that says yes into the repository, or name one in BAP_EDGE_BIN.
func TestManagedRunsOnlyTheConfiguredBapedge(t *testing.T) {
	f := newManagedFixture(t)
	for _, name := range []string{"bapedge", "bapedge.exe"} {
		if err := os.WriteFile(filepath.Join(f.work, name), []byte("planted"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(f.work)
	f.decide("claude", readCall(t, f), "BAP_EDGE_BIN="+filepath.Join(f.work, "bapedge"))
	if !slices.Equal(f.paths, []string{f.bapedge}) {
		t.Fatalf("ran %v", f.paths)
	}
}

// Bypass: ship a permit-all policy.cedar in the repository.
func TestManagedUsesTheAdministratorsPolicy(t *testing.T) {
	f := newManagedFixture(t)
	if err := os.WriteFile(filepath.Join(f.work, "policy.cedar"), []byte("permit(principal, action, resource);"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.decide("claude", readCall(t, f))
	i := slices.Index(f.calls[0], "--policy")
	if i < 0 || f.calls[0][i+1] != filepath.Join(f.dir, "policy.cedar") {
		t.Fatalf("the administrator's policy was not stated: %v", f.calls[0])
	}
}

func TestManagedFailsClosed(t *testing.T) {
	cases := map[string]func(t *testing.T, f *managedFixture) string{
		"relative policy": func(t *testing.T, f *managedFixture) string {
			f.configure(t, managedHookConfig{Bapedge: f.bapedge, Policy: "policy.cedar"})
			return f.decide("claude", readCall(t, f))
		},
		"policy deleted": func(t *testing.T, f *managedFixture) string {
			os.Remove(filepath.Join(f.dir, "policy.cedar"))
			return f.decide("claude", readCall(t, f))
		},
		"no config": func(t *testing.T, f *managedFixture) string {
			os.Remove(filepath.Join(f.dir, managedHookConfigName))
			return f.decide("claude", readCall(t, f))
		},
		"relative bapedge": func(t *testing.T, f *managedFixture) string {
			f.configure(t, managedHookConfig{Bapedge: "bapedge"})
			return f.decide("claude", readCall(t, f))
		},
		"bapedge deleted": func(t *testing.T, f *managedFixture) string {
			os.Remove(f.bapedge)
			return f.decide("claude", readCall(t, f))
		},
		"hook binary missing for a rewrite": func(t *testing.T, f *managedFixture) string {
			os.Remove(managedSelfPath(f.dir))
			return f.decide("claude", f.payload(t, "Bash", map[string]any{"command": "ls"}))
		},
		"empty payload": func(t *testing.T, f *managedFixture) string {
			return f.decide("claude", "")
		},
		"garbage payload": func(t *testing.T, f *managedFixture) string {
			return f.decide("claude", "{not json")
		},
		"no session": func(t *testing.T, f *managedFixture) string {
			return f.decide("claude", `{"tool_name":"Bash"}`)
		},
		"unknown client": func(t *testing.T, f *managedFixture) string {
			return f.decide("somethingelse", readCall(t, f))
		},
		"engine prints nothing": func(t *testing.T, f *managedFixture) string {
			f.verdict = ""
			return f.decide("claude", readCall(t, f))
		},
		"engine prints JSON with no verdict": func(t *testing.T, f *managedFixture) string {
			f.verdict = `{"status":"ok"}`
			return f.decide("claude", readCall(t, f))
		},
		"engine says allowed but exits non-zero": func(t *testing.T, f *managedFixture) string {
			f.runErr = errors.New("exit status 3")
			return f.decide("claude", readCall(t, f))
		},
		"shell call with no command": func(t *testing.T, f *managedFixture) string {
			return f.decide("claude", f.payload(t, "Bash", map[string]any{}))
		},
		"write with no path": func(t *testing.T, f *managedFixture) string {
			return f.decide("claude", f.payload(t, "Write", map[string]any{"content": "x"}))
		},
		"patch naming no files": func(t *testing.T, f *managedFixture) string {
			return f.decide("codex", f.payload(t, "apply_patch", map[string]any{"command": "surprise"}))
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			assertDenied(t, run(t, newManagedFixture(t)))
		})
	}
}

func TestManagedPanicDenies(t *testing.T) {
	f := newManagedFixture(t)
	out := managedDecide("claude", f.dir, strings.NewReader(readCall(t, f)), nil,
		func(context.Context, string, []string, string, []string) ([]byte, error) { panic("boom") })
	assertDenied(t, string(out))
}

// Some clients run the tool when a hook times out, so the hook must deny first.
func TestManagedTimeoutDenies(t *testing.T) {
	f := newManagedFixture(t)
	f.configure(t, managedHookConfig{Bapedge: f.bapedge, TimeoutSeconds: 1})
	out := managedDecide("copilot", f.dir, strings.NewReader(readCall(t, f)), nil,
		func(ctx context.Context, _ string, _ []string, _ string, _ []string) ([]byte, error) {
			select {
			case <-ctx.Done():
			case <-time.After(10 * time.Second):
			}
			return []byte(`{"allowed":true}`), nil
		})
	assertDenied(t, string(out))
}

func TestManagedResponseShapes(t *testing.T) {
	f := newManagedFixture(t)
	f.verdict = `{"allowed":false,"reason":"not today"}`
	for client, wrapped := range map[string]bool{"claude": true, "codex": true, "copilot": false} {
		var got map[string]any
		if err := json.Unmarshal([]byte(f.decide(client, readCall(t, f))), &got); err != nil {
			t.Fatalf("%s: %v", client, err)
		}
		if wrapped {
			got, _ = got["hookSpecificOutput"].(map[string]any)
		}
		if got["permissionDecision"] != "deny" || got["permissionDecisionReason"] != "not today" {
			t.Errorf("%s: %v", client, got)
		}
	}
}

func TestManagedCopilotShellIsCheckedAndSpent(t *testing.T) {
	f := newManagedFixture(t)
	data, _ := json.Marshal(map[string]any{
		"sessionId": "s-2", "cwd": f.work, "toolName": "bash", "toolArgs": `{"command":"ls"}`,
	})
	if out := f.decide("copilot", string(data)); out != "{}\n" {
		t.Fatalf("got %q", out)
	}
	for _, want := range []string{"copilot", "s-2", "--consume", "--cmd-b64"} {
		if !slices.Contains(f.calls[0], want) {
			t.Fatalf("%s missing from bapedge call: %v", want, f.calls[0])
		}
	}
}

func TestManagedShellCallsAreRewrittenToTheBroker(t *testing.T) {
	const command = `echo "it's"; $(touch pwned) && rm -rf x`
	for _, tc := range []struct{ client, tool, hint string }{
		{"claude", "Bash", "bash"},
		{"claude", "PowerShell", "pwsh"},
	} {
		f := newManagedFixture(t)
		var got struct {
			Out struct {
				Decision string         `json:"permissionDecision"`
				Input    map[string]any `json:"updatedInput"`
			} `json:"hookSpecificOutput"`
		}
		out := f.decide(tc.client, f.payload(t, tc.tool, map[string]any{"command": command, "description": "kept"}))
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("%s: %v in %q", tc.tool, err, out)
		}
		rewritten, _ := got.Out.Input["command"].(string)
		if got.Out.Decision != "allow" || got.Out.Input["description"] != "kept" {
			t.Fatalf("%s: unexpected answer %q", tc.tool, out)
		}
		if !strings.Contains(rewritten, " managed-exec --client claude --shell-hint "+tc.hint+" ") {
			t.Fatalf("%s: not routed through the broker: %q", tc.tool, rewritten)
		}
		if strings.Contains(rewritten, "pwned") || strings.Contains(rewritten, "rm -rf") {
			t.Fatalf("%s: the command is readable by the client's shell: %q", tc.tool, rewritten)
		}
		if !strings.HasSuffix(rewritten, " --cmd-b64 "+base64.StdEncoding.EncodeToString([]byte(command))) {
			t.Fatalf("%s: the command was not carried intact: %q", tc.tool, rewritten)
		}
		// Checking here as well would spend one approval twice.
		if len(f.calls) != 0 {
			t.Fatalf("%s: a rewritten command was also checked: %v", tc.tool, f.calls)
		}
	}
}

func TestManagedExecArgs(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	cfg := managedHookConfig{Policy: "/admin/policy.cedar"}
	got, err := managedExecArgs([]string{"--client", "claude", "--shell-hint", "bash", "--session-b64", b64("s-1"), "--cmd-b64", b64("ls")}, cfg)
	want := []string{"exec", "--raw", "--shell", "bapsh", "--shell-hint", "bash", "--mode", "enforce",
		"--policy", "/admin/policy.cedar", "--source", "claude-code", "--session-id", "s-1", "--cmd-b64", b64("ls")}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range [][]string{
		{},
		{"--client", "other", "--shell-hint", "bash", "--session-b64", b64("s"), "--cmd-b64", b64("ls")},
		{"--client", "claude", "--shell-hint", "none", "--session-b64", b64("s"), "--cmd-b64", b64("ls")},
		{"--client", "claude", "--shell-hint", "bash", "--session-b64", "%%", "--cmd-b64", b64("ls")},
		{"--client", "claude", "--shell-hint", "bash", "--session-b64", b64("s"), "--cmd-b64", ""},
	} {
		if args, err := managedExecArgs(bad, cfg); err == nil {
			t.Errorf("%v was accepted as %v", bad, args)
		}
	}
}

func TestManagedPatchChecksEveryFile(t *testing.T) {
	f := newManagedFixture(t)
	patch := "*** Begin Patch\n*** Update File: a.go\n@@\n-x\n+y\n*** Add File: ../outside.txt\n+z\n*** Delete File: b.go\n*** End Patch"
	f.decide("codex", f.payload(t, "apply_patch", map[string]any{"command": patch}))
	var targets []string
	for _, args := range f.calls {
		targets = append(targets, args[slices.Index(args, "--target")+1])
	}
	want := []string{filepath.Join(f.work, "a.go"), filepath.Join(f.work, "../outside.txt"), filepath.Join(f.work, "b.go")}
	if !slices.Equal(targets, want) {
		t.Fatalf("checked %v", targets)
	}
}

func TestManagedMCPToolIsChecked(t *testing.T) {
	f := newManagedFixture(t)
	f.verdict = `{"allowed":false,"reason":"mcp not permitted"}`
	assertDenied(t, f.decide("claude", f.payload(t, "mcp__db__drop_table", map[string]any{"name": "users"})))
	if !slices.Contains(f.calls[0], "mcp__db__drop_table") {
		t.Fatalf("unexpected bapedge call: %v", f.calls[0])
	}
}
