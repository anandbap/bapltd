package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Shadow (audit) mode only observes. Every operation is evaluated and what enforcement would have
// decided is recorded, but the final verdict is always allow: outputDecisionWithUpdatedInput turns
// every deny into a recorded allow, and revocation or a kill switch neither blocks nor terminates
// the agent. A hook built with `-tags unlinkaudit` has no audit mode and enforces everything.

func isShadowMode() bool {
	if !auditModeCompiledIn {
		return false
	}
	mode := resolveEnforcementMode()
	return mode == "audit" || mode == "shadow"
}

// recordAuditDenial keeps what enforcement would have refused. The hook log is local; the evidence
// spool carries it to the central journal as a shadow_deny decision.
func recordAuditDenial(reason string) {
	hookLog("AUDIT MODE would deny (allowed): %s", reason)
	if err := spoolFileHookDecision("shadow_deny", "[AUDIT MODE VIOLATION] "+reason); err != nil {
		hookLog("AUDIT MODE could not retain evidence: %v", err)
	}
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
