package cmd

import (
	"io"
	"os"
	"strings"
	"testing"

	"bap-edge/internal/authz"
)

func TestHookHandsRiskyCommandsOver(t *testing.T) {
	zspDir := e2eEnv(t)
	previous := authz.HandoffEnabled
	authz.HandoffEnabled = func() bool { return true }
	t.Cleanup(func() { authz.HandoffEnabled = previous })
	for _, command := range []string{"git stash", "git reset --hard", "git push --force", `python -c "print(1)"`, "python run_tests.py"} {
		resp := evaluateWithBapedgeTool("sess-handoff-hook", "claude-code", "PowerShell", command, "")
		if resp.Allowed || !strings.HasPrefix(resp.Suggestion, "BAP HANDOFF") {
			t.Fatalf("%q: want a handover, got %+v", command, resp)
		}
	}
	// A denial stays a denial, even beside a command that would be handed over. The layers before
	// the authorizer decide this, so it is tested through the hook.
	resp := evaluateWithBapedgeTool("sess-handoff-hook", "claude-code", "PowerShell", "cat .env && git commit -m x", "")
	if resp.Allowed || strings.HasPrefix(resp.Suggestion, "BAP HANDOFF") {
		t.Fatalf("a credential read was handed to a person instead of denied: %+v", resp)
	}
	if list, err := authz.ListPendingApprovals(zspDir); err != nil || len(list) != 0 {
		t.Fatalf("a handed-over command left a pending request: %+v %v", list, err)
	}
}

func TestSessionStartSaysWhatAPersonRuns(t *testing.T) {
	previous := authz.HandoffEnabled
	t.Cleanup(func() { authz.HandoffEnabled = previous })
	for _, on := range []bool{true, false} {
		authz.HandoffEnabled = func() bool { return on }
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdout
		os.Stdout = w
		emitPluginZSPContext("SessionStart", "s")
		w.Close()
		os.Stdout = old
		out, err := io.ReadAll(r)
		r.Close()
		if err != nil || strings.Contains(string(out), "A person runs: git stash") != on {
			t.Fatalf("handoff=%v: %s %v", on, out, err)
		}
	}
}

// A protected file is refused, never handed over, even beside a command that would be.
func TestProtectedFileChangeIsNotHandedOver(t *testing.T) {
	for _, command := range []string{"rm CLAUDE.md && git commit -m x", "git commit -m x; rm AGENTS.md"} {
		if tamper, _ := isTamperingAttempt(command); !tamper {
			t.Errorf("%q was not refused", command)
		}
	}
	for _, command := range []string{"git commit -m x", "cat CLAUDE.md", "rm notes.txt"} {
		if tamper, why := isTamperingAttempt(command); tamper {
			t.Errorf("%q wrongly refused: %s", command, why)
		}
	}
}
