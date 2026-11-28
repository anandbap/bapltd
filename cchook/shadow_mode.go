package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Shadow (audit) mode evaluates and records every operation and lets it proceed. bapedge decides
// what it still refuses (authz.ShadowFloor); the hook follows that answer.

func isShadowMode() bool {
	mode := resolveEnforcementMode()
	return mode == "audit" || mode == "shadow"
}

// modeSwitchRes match a command that asks for shadow mode. They mirror authz.SwitchesEnforcementMode.
var modeSwitchRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bBAP_(ENFORCEMENT_)?MODE\b\s*=\s*["']?\s*(audit|shadow)\b`),
	regexp.MustCompile(`(?i)\b(bapedge|ltd-agent|bap)(\.exe)?["']?\s+config\s+set\b[^;&|\n]*\b(audit|shadow)\b`),
	regexp.MustCompile(`(?i)\b(bapedge|ltd-agent)(\.exe)?["']?\s[^;&|\n]*--mode(=|\s+)["']?(audit|shadow)\b`),
}

func switchesEnforcementMode(command string) bool {
	for _, re := range modeSwitchRes {
		if re.MatchString(command) {
			return true
		}
	}
	return false
}

// managedHookMode returns the enforcement mode of a locked managed config, which nothing local
// may change.
func managedHookMode() (string, bool) {
	dir := hookManagedDir()
	if dir == "" {
		return "", false
	}
	for _, name := range []string{"config.json", "bap-config.json"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		var cfg struct {
			LockEndpoints   bool   `json:"lock_endpoints"`
			Environment     string `json:"environment"`
			EnforcementMode string `json:"enforcement_mode"`
		}
		if json.Unmarshal(data, &cfg) != nil {
			continue
		}
		if !cfg.LockEndpoints && !strings.EqualFold(strings.TrimSpace(cfg.Environment), "production") {
			return "", false
		}
		return cfg.EnforcementMode, true
	}
	return "", false
}

// shadowSessionContext tells an agent how a shadow-mode session behaves.
const shadowSessionContext = "BAP is in shadow mode for session %q: operations are evaluated and recorded, not stopped, and no approval is needed. Work normally. BAP still refuses credential access, changes to its own policy, configuration, hooks or binaries, human-only bap commands including switching the mode, and revoked or quarantined sessions. Do not work around those refusals."
