package cmd

import (
	"fmt"
	"strings"
)

// GovernedAgentName reports the agent `bap run` launches under governance for arg, if it names one.
func GovernedAgentName(arg string) (string, bool) {
	switch strings.ToLower(arg) {
	case "claude", "claude-code":
		return "claude", true
	case "codex", "openai-codex":
		return "codex", true
	case "copilot", "github-copilot":
		return "copilot", true
	case "opencode", "open-code":
		return "opencode", true
	case "antigravity", "agy":
		return "antigravity", true
	}
	return "", false
}

// runAgentLaunch refuses an agent whose hooks are not verified; it is never started ungoverned.
func runAgentLaunch(agent string, args []string) error {
	if agent == "claude" {
		return RunClaude(args)
	}
	return fmt.Errorf("bap run %s is not supported yet: its hooks are not verified", agent)
}
