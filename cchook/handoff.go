package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// handOverGuidance matches bap-edge's authz.HandOverGuidance.
const handOverGuidance = "For shell commands, handoff is on. git status, add and commit, and scripts in the project, run. git push raises an approval request: give the developer the command it shows, wait, then retry. A person runs: git stash, reset, clean, force push and commit --amend; deletions; inline code and unknown programs; writes to Git hooks or config; installs; network calls. Do not try these. When your reads and edits are done, give one numbered list of exact commands in the person's shell, what each affects and what result to expect. Then check the result with reads or the output they paste."

// hookHandoff reads the workstation's approval setting the way bap-edge does: a locked managed file
// decides alone; otherwise the first workstation file that names one. Anything but "ask" is handoff.
func hookHandoff() bool {
	read := func(path string) (approval string, locked bool) {
		var cfg struct {
			Approval      string `json:"approval"`
			LockEndpoints bool   `json:"lock_endpoints"`
			Environment   string `json:"environment"`
		}
		data, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(data, &cfg) != nil {
			return "", false
		}
		locked = cfg.LockEndpoints || strings.EqualFold(strings.TrimSpace(cfg.Environment), "production")
		return strings.ToLower(strings.TrimSpace(cfg.Approval)), locked
	}
	if dir := hookManagedDir(); dir != "" {
		for _, name := range []string{"config.json", "bap-config.json"} {
			if approval, locked := read(filepath.Join(dir, name)); locked {
				return approval != "ask"
			}
		}
	}
	paths := []string{filepath.Join(hookStateDir(), "config.json")}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		paths = append(paths, filepath.Join(dir, "bap-config.json"), filepath.Join(dir, "..", "bap-config.json"))
	}
	if home, err := userSettingsHome(); err == nil {
		paths = append(paths, filepath.Join(home, "bin", "bap-config.json"),
			filepath.Join(home, ".bap", "config.json"), filepath.Join(home, ".bap", "bap-config.json"),
			filepath.Join(home, ".ltd", "config.json"))
	}
	if dir := hookManagedDir(); dir != "" {
		paths = append(paths, filepath.Join(dir, "config.json"), filepath.Join(dir, "bap-config.json"))
	}
	for _, path := range paths {
		if approval, _ := read(path); approval != "" {
			return approval != "ask"
		}
	}
	return true
}
