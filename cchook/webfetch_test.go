package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Web fetch reaches the network, so the hook must ask the broker rather than permit it outright.
func TestPreToolUseWebFetchNeedsApproval(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows hook/broker integration")
	}
	repoRoot, _, interceptor := setupZSPHookTestEnv(t)
	session := "sess-cchook-webfetch"
	// Keep both real binaries from spawning a detached watcher.
	liveness := watcherLivenessPath(session)
	if err := os.MkdirAll(filepath.Dir(liveness), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveness, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}

	ownTestSession(t, session)

	for name, input := range map[string]map[string]any{
		"with a url":    {"url": "https://example.com/page", "prompt": "summarize"},
		"without a url": {"prompt": "summarize"},
	} {
		t.Run(name, func(t *testing.T) {
			payload, _ := json.Marshal(map[string]any{
				"hook_event_name": "PreToolUse", "tool_name": "WebFetch", "app_id": "claude-code",
				"session_id": session, "tool_use_id": "toolu_" + strings.ReplaceAll(name, " ", "_"),
				"cwd": repoRoot, "tool_input": input,
			})
			cmd := exec.Command(interceptor)
			cmd.Dir, cmd.Stdin = repoRoot, bytes.NewReader(payload)
			out, _ := cmd.Output() // a denial may exit nonzero
			var response HookResponse
			if err := json.Unmarshal(out, &response); err != nil {
				t.Fatalf("invalid hook response: %v %s", err, out)
			}
			if response.HookSpecificOutput.PermissionDecision != "deny" {
				t.Fatalf("web fetch was not refused: %s", out)
			}
			asksForApproval := strings.Contains(string(out), "bapedge zsp approve req-")
			if want := input["url"] != nil; asksForApproval != want {
				t.Fatalf("approval request = %v, want %v: %s", asksForApproval, want, out)
			}
		})
	}
}
