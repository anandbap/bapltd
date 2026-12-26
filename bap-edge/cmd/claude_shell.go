package cmd

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// gitBash finds the bash that ships with Git for Windows, starting from where git is. Never the bash on
// PATH, which may be WSL's.
func gitBash(git string) string {
	dir := filepath.Dir(git)
	// git is in cmd, bin or <arch>\bin below the installation.
	for range 3 {
		bash := filepath.Join(dir, "bin", "bash.exe")
		if st, err := os.Stat(bash); err == nil && !st.IsDir() {
			return bash
		}
		dir = filepath.Dir(dir)
	}
	return ""
}

// claudeShellEnv names Git Bash for Claude. When Claude does not find it, it runs hooks in PowerShell,
// where BAP's hook command does not parse and so no hook runs.
func claudeShellEnv() ([]string, error) {
	if runtime.GOOS != "windows" {
		return nil, nil
	}
	if st, err := os.Stat(os.Getenv("CLAUDE_CODE_GIT_BASH_PATH")); err == nil && !st.IsDir() {
		return nil, nil
	}
	if git, err := exec.LookPath("git"); err == nil {
		if bash := gitBash(git); bash != "" {
			return []string{"CLAUDE_CODE_GIT_BASH_PATH=" + bash}, nil
		}
	}
	return nil, errors.New("Claude was not started: Git Bash was not found, so BAP's hooks could not run; install Git for Windows or set CLAUDE_CODE_GIT_BASH_PATH")
}
