package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// standaloneDecision runs the real hook as its own process, because a refusal ends it with os.Exit.
// This test binary is both the hook and the stand-in bapedge (see actAsHookOrBapedge).
func standaloneDecision(t *testing.T, payload, verdict string) (decision, brokerArgs string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	log := filepath.Join(root, "args.log")
	hook := exec.Command(self)
	hook.Dir = root
	hook.Stdin = strings.NewReader(payload)
	hook.Env = append(os.Environ(), "BAP_TEST_RUN_HOOK=1", "BAP_EDGE_BIN="+self, "BAP_STATE_DIR="+root,
		"BAP_ZSP=enforce", "BAP_FAKE_BAPEDGE_LOG="+log, "BAP_FAKE_BAPEDGE_VERDICT="+verdict)
	var stdout strings.Builder
	hook.Stdout = &stdout
	_ = hook.Run() // a refusal may exit non-zero; the decision on stdout is what counts
	args, _ := os.ReadFile(log)
	return stdout.String(), string(args)
}

// actAsHookOrBapedge turns a re-run of the test binary into the hook or into bapedge. TestMain calls it first.
func actAsHookOrBapedge() {
	log := os.Getenv("BAP_FAKE_BAPEDGE_LOG")
	if log == "" {
		return
	}
	if len(os.Args) > 1 {
		if strings.HasPrefix(os.Args[1], "-test.") {
			return
		}
		if os.Args[1] == "sensitive-path" {
			_, _ = os.Stdout.WriteString(os.Getenv("BAP_FAKE_BAPEDGE_SENSITIVE"))
		}
		if os.Args[1] == "check" {
			_ = os.WriteFile(log, []byte(strings.Join(os.Args[1:], " ")), 0o600)
			_, _ = os.Stdout.WriteString(os.Getenv("BAP_FAKE_BAPEDGE_VERDICT"))
		}
		os.Exit(0)
	}
	if os.Getenv("BAP_TEST_RUN_HOOK") == "1" {
		main()
		os.Exit(0)
	}
}

func preToolUse(tool, input string) string {
	return `{"hook_event_name":"PreToolUse","session_id":"s-hook","tool_use_id":"t-1","tool_name":"` + tool + `","tool_input":` + input + `}`
}

func TestStandaloneHookSendsConnectorToolsToPolicy(t *testing.T) {
	decision, args := standaloneDecision(t, preToolUse("mcp__x__send", `{"command":"git status"}`), `{"allowed":false,"reason":"needs approval"}`)
	if !strings.Contains(args, "--tool mcp__x__send") || !strings.Contains(args, "--argument-command git status") {
		t.Fatalf("bapedge args = %q (decision %q)", args, decision)
	}
	if !strings.Contains(decision, "deny") || !strings.Contains(decision, "needs approval") {
		t.Fatalf("bapedge's refusal was not passed on: %q", decision)
	}
}

func TestStandaloneHookSendsUnknownToolsWithTheirPath(t *testing.T) {
	decision, args := standaloneDecision(t, preToolUse("some_new_tool", `{"file_path":"notes.txt"}`), `{"allowed":true}`)
	if !strings.Contains(args, "--tool some_new_tool") || !strings.Contains(args, "--target notes.txt") {
		t.Fatalf("bapedge args = %q (decision %q)", args, decision)
	}
}
