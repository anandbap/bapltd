package cmd

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestGovernedAgentName(t *testing.T) {
	for arg, want := range map[string]string{
		"claude": "claude", "Claude": "claude", "claude-code": "claude", "agy": "antigravity",
		"--": "", "--provider": "", "ls": "",
	} {
		if got, ok := GovernedAgentName(arg); got != want || ok != (want != "") {
			t.Errorf("%q = %q, %v; want %q", arg, got, ok, want)
		}
	}
}

func TestAnAgentNamedByItsFileIsNotRunAsAPlainProgram(t *testing.T) {
	for _, program := range []string{"claude.exe", filepath.Join("some", "Claude.EXE"), "codex.cmd"} {
		if err := RunRun([]string{program}); err == nil || !strings.Contains(err.Error(), "is started with `bap run ") {
			t.Errorf("%s: %v", program, err)
		}
	}
}

func TestUnverifiedAgentIsRefused(t *testing.T) {
	for _, agent := range []string{"codex", "copilot", "opencode", "antigravity"} {
		if err := RunRun([]string{agent}); err == nil || !strings.Contains(err.Error(), "not supported yet") {
			t.Errorf("%s: %v", agent, err)
		}
	}
}
