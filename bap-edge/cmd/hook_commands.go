package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"bap-edge/internal/history"
)

// A hook whose command does not exist fails without blocking: the agent's tool runs and nothing is
// recorded. That is the quietest way for Layer 1 to be off, so status and the review check that every
// hook command in the settings the agent will read actually resolves to a file.

// hookProblem is one registered hook whose command cannot be found.
type hookProblem struct {
	Settings string `json:"settings"`
	Event    string `json:"event"`
	Command  string `json:"command"`
	Why      string `json:"why"`
}

// hookSettingsFiles lists the Claude Code settings files that can register hooks for this workspace.
func hookSettingsFiles(workspace, home string) []string {
	var files []string
	if workspace != "" {
		files = append(files, filepath.Join(workspace, ".claude", "settings.json"), filepath.Join(workspace, ".claude", "settings.local.json"))
	}
	if home != "" {
		files = append(files, filepath.Join(home, ".claude", "settings.json"))
	}
	return files
}

// checkHookCommands reads each settings file and reports hooks whose command does not resolve. A command
// that uses a variable (${CLAUDE_PLUGIN_ROOT}, %VAR%) cannot be resolved here and is not reported: the
// check says only what it can prove. lookPath is exec.LookPath in production.
func checkHookCommands(files []string, lookPath func(string) (string, error)) []hookProblem {
	var out []hookProblem
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var doc struct {
			Hooks map[string][]struct {
				Hooks []struct {
					Type    string          `json:"type"`
					Command string          `json:"command"`
					Args    json.RawMessage `json:"args"`
				} `json:"hooks"`
			} `json:"hooks"`
		}
		if json.Unmarshal(data, &doc) != nil {
			continue
		}
		events := make([]string, 0, len(doc.Hooks))
		for e := range doc.Hooks {
			events = append(events, e)
		}
		sort.Strings(events)
		for _, event := range events {
			for _, group := range doc.Hooks[event] {
				for _, h := range group.Hooks {
					cmd := strings.TrimSpace(h.Command)
					if (h.Type != "" && h.Type != "command") || cmd == "" || strings.ContainsAny(cmd, "$%") {
						continue
					}
					why := resolveHookCommand(cmd, lookPath)
					// Without args, Claude Code hands the command to Git Bash, so a file that exists still never runs.
					if why == "" && runtime.GOOS == "windows" && h.Args == nil && strings.Contains(cmd, `\`) && !strings.HasPrefix(cmd, `"`) {
						why = "Git Bash removes the backslashes, so it cannot run"
					}
					if why != "" {
						out = append(out, hookProblem{Settings: f, Event: event, Command: cmd, Why: why})
					}
				}
			}
		}
	}
	return out
}

// resolveHookCommand returns "" when the command resolves, otherwise the reason it does not.
func resolveHookCommand(cmd string, lookPath func(string) (string, error)) string {
	if strings.ContainsAny(cmd, `/\`) || filepath.IsAbs(cmd) {
		if info, err := os.Stat(cmd); err == nil && !info.IsDir() {
			return ""
		}
		return "the file does not exist"
	}
	// A bare name is found on PATH, as the agent would find it. A command line with arguments is not a
	// file name, so take its first word.
	name := strings.Fields(cmd)[0]
	if _, err := lookPath(name); err != nil {
		return "not found on PATH"
	}
	return ""
}

// hookCommandLines renders the status section. It always prints a line, so a clean result is visible.
func hookCommandLines(problems []hookProblem, checked int) []string {
	if checked == 0 {
		return []string{"    No Claude Code settings file registers hooks for this workspace"}
	}
	if len(problems) == 0 {
		return []string{fmt.Sprintf("    OK - every hook command in %d settings file(s) resolves to a file", checked)}
	}
	lines := []string{fmt.Sprintf("    MISSING - %d hook command(s) cannot run, so those hooks fail silently and nothing is recorded:", len(problems))}
	for _, p := range problems {
		lines = append(lines, fmt.Sprintf("      - %s: %s (%s) in %s", p.Event, p.Command, p.Why, p.Settings))
	}
	lines = append(lines, "      Fix: reinstall the integration (`bapedge setup`) or point the hook at an adapter that exists.")
	return lines
}

// hookCommandFindings turns each missing hook command into a review finding. A missing PreToolUse hook is
// the serious one: the tool call it was meant to see runs unchecked.
func hookCommandFindings(problems []hookProblem) []history.Finding {
	var out []history.Finding
	for _, p := range problems {
		out = append(out, history.Finding{
			Severity: history.SeverityWarn,
			Kind:     "hook_command_missing",
			Detail:   fmt.Sprintf("the %s hook runs %s, which cannot run (%s); that hook fails silently and its events are never recorded (%s)", p.Event, p.Command, p.Why, p.Settings),
			Suggest:  "reinstall the integration (`bapedge setup`) or point the hook at an adapter that exists",
		})
	}
	return out
}

// currentHookCommandCheck runs the check against this machine's settings.
func currentHookCommandCheck(workspace string) ([]hookProblem, int) {
	home, _ := os.UserHomeDir()
	var existing []string
	for _, f := range hookSettingsFiles(workspace, home) {
		if data, err := os.ReadFile(f); err == nil && strings.Contains(string(data), `"hooks"`) {
			existing = append(existing, f)
		}
	}
	return checkHookCommands(existing, exec.LookPath), len(existing)
}
