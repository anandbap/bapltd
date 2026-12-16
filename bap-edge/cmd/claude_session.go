package cmd

import (
	"os"
	"regexp"
	"strings"
)

var claudeSessionIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// claudeCodeSessionID returns the conversation ID Claude Code exports to the commands it runs, or "".
//
// It is used only when no agent process was found among the callers. That is the normal case under Git
// Bash on Windows: commands are started through a shell that exits, so the parent chain never reaches
// claude.exe. Without it the session would be named after this process, a new session on every command,
// and an approval given to one command could never be used by its retry.
//
// The value is the same session_id Claude Code's hooks report. It proves nothing about the caller, and
// is trusted no more than BAP_SESSION_ID, which takes precedence over it.
func claudeCodeSessionID(source string, observed agentProcess) string {
	if observed.PID > 0 {
		return ""
	}
	if s := strings.TrimSpace(source); s != "" && s != "cli" && !isClaudeSource(s) {
		return ""
	}
	id := strings.TrimSpace(os.Getenv("CLAUDE_CODE_SESSION_ID"))
	if !claudeSessionIDRe.MatchString(id) {
		return ""
	}
	return id
}
