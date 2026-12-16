package cmd

import "testing"

func TestClaudeCodeSessionID(t *testing.T) {
	const id = "3ec01e64-f451-48b2-9fe9-68d813b23040"
	for _, tc := range []struct {
		name     string
		env      string
		source   string
		observed agentProcess
		want     string
	}{
		{"broken parent chain, no source yet", id, "cli", agentProcess{}, id},
		{"broken parent chain, claude source", id, "claude-code", agentProcess{}, id},
		{"an agent process was found", id, "claude-code", agentProcess{PID: 42, Name: "claude.exe", Birth: "1"}, ""},
		{"a different agent is calling", id, "codex", agentProcess{}, ""},
		{"not run by Claude Code", "", "cli", agentProcess{}, ""},
		{"not a conversation ID", "../../other-session", "cli", agentProcess{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CLAUDE_CODE_SESSION_ID", tc.env)
			if got := claudeCodeSessionID(tc.source, tc.observed); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// The ID must not depend on the process asking for it: an approval is given to one invocation of
// bapedge and used by the next.
func TestClaudeCodeSessionIDIsTheSameOnRetry(t *testing.T) {
	t.Setenv("CLAUDE_CODE_SESSION_ID", "3ec01e64-f451-48b2-9fe9-68d813b23040")
	first := claudeCodeSessionID("cli", agentProcess{})
	if second := claudeCodeSessionID("claude-code", agentProcess{}); first == "" || first != second {
		t.Fatalf("first call got %q, retry got %q", first, second)
	}
}
