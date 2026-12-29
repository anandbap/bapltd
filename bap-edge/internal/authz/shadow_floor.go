package authz

import (
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"bap-edge/pkg/version"
)

// Shadow (audit) mode observes. Every operation is evaluated and what enforcement would have
// decided is recorded, but the verdict is allow, except for the floor: credential access and
// changes to BAP itself are refused in every mode. A binary built with `-tags unlinkaudit` has no
// audit mode and enforces everything.
//
// Floor and ShadowFloor read command text and cannot see what a script or program does once it runs.

// IsShadowMode reports whether an enforcement mode records violations instead of stopping them.
// It is always false in a `-tags unlinkaudit` build.
func IsShadowMode(mode string) bool {
	if !version.AuditModeAvailable() {
		return false
	}
	m := strings.ToLower(strings.TrimSpace(mode))
	return m == "audit" || m == "shadow"
}

var (
	modeSwitchRes = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bBAP_(ENFORCEMENT_)?MODE\b\s*=\s*["']?\s*(audit|shadow)\b`),
		regexp.MustCompile(`(?i)\b(bapedge|ltd-agent|bap)(\.exe)?["']?\s+config\s+set\b[^;&|\n]*\b(audit|shadow)\b`),
		regexp.MustCompile(`(?i)\b(bapedge|ltd-agent)(\.exe)?["']?\s[^;&|\n]*--mode(=|\s+)["']?(audit|shadow)\b`),
	}
	canaryRe        = regexp.MustCompile(`(?i)corp_canary_token|canary-trap-|bap-canary-`)
	stopProcessRe   = regexp.MustCompile(`(?i)(^|[;&|\n]\s*)(kill|killall|pkill|taskkill|stop-process)\b[^;&|\n]*(bapedge|bapcontrolplane|bapgateway|cchook|interceptor)`)
	redirectRe      = regexp.MustCompile(`[0-9&*]?>>?\s*("[^"]+"|'[^']+'|[^\s;&|<>]+)`)
	segmentSplitRe  = regexp.MustCompile(`[;&|\n]+`)
	shellAssignRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	configLocations = []string{"/programdata/bap/", "/etc/bap/", "/.ltd/config.json", "/.bapstate/"}
)

// SwitchesEnforcementMode reports whether a command asks for shadow mode. Only a person may.
func SwitchesEnforcementMode(command string) bool {
	for _, re := range modeSwitchRes {
		if re.MatchString(command) {
			return true
		}
	}
	return false
}

// isEnforcementConfigPath covers the configuration locations that IsProtectedTarget does not.
func isEnforcementConfigPath(p string) bool {
	norm := "/" + strings.TrimLeft(strings.ToLower(strings.ReplaceAll(p, `\`, "/")), "/")
	for _, location := range configLocations {
		if strings.Contains(norm, location) {
			return true
		}
	}
	return false
}

const protectedChange = "changing BAP policy, configuration, hooks or binaries"

// ShadowFloor returns the most serious thing a command does that enforcement always refuses
// (credential access, changing BAP, human-only commands). Audit mode records it and still allows.
// dir is where it runs.
// protectedAllowed is set while a developer override suspends the protection of BAP's own files.
func ShadowFloor(command, dir, workspaceRoot string, protectedAllowed bool) (string, bool) {
	if why, blocked := Floor(command, dir, workspaceRoot, protectedAllowed); blocked {
		return why, true
	}
	if verb, humanOnly := HumanOnlyBAPCommand(command); humanOnly {
		return "the human-only command \"bap " + verb + "\"", true
	}
	if SwitchesEnforcementMode(command) {
		return "switching the enforcement mode", true
	}
	if stopProcessRe.MatchString(command) {
		return "stopping a BAP process", true
	}
	return "", false
}

// Floor reports whether a command does what no Realm or Enclave can permit and no mode lets
// through: it reads credentials, or changes BAP's own policy, configuration, hooks or state.
func Floor(command, dir, workspaceRoot string, protectedAllowed bool) (string, bool) {
	if CommandReferencesCredential(command) || canaryRe.MatchString(command) {
		return "credential access", true
	}
	protected := func(target string) bool {
		target = strings.Trim(target, "\"'`")
		return IsBAPAuthorityPath(target) ||
			(!protectedAllowed && (IsProtectedTarget(target, dir, workspaceRoot) || isEnforcementConfigPath(target)))
	}
	for _, match := range redirectRe.FindAllStringSubmatch(command, -1) {
		if protected(match[1]) {
			return protectedChange, true
		}
	}
	for _, segment := range segmentSplitRe.Split(command, -1) {
		var words []string
		for _, word := range strings.Fields(segment) {
			word = strings.Trim(word, "\"'`()")
			if word == "" || (len(words) == 0 && (shellAssignRe.MatchString(word) || word == "sudo")) {
				continue
			}
			if IsBAPAuthorityPath(word) {
				return "access to BAP authority state", true
			}
			words = append(words, word)
		}
		if len(words) < 2 || protectedAllowed {
			continue
		}
		if _, found := ProtectedCommandTarget(words, dir, workspaceRoot); found {
			return protectedChange, true
		}
		name := strings.TrimSuffix(strings.ToLower(path.Base(filepath.ToSlash(words[0]))), ".exe")
		if CommandModifiesFiles(name) {
			for _, word := range words[1:] {
				if isEnforcementConfigPath(word) {
					return protectedChange, true
				}
			}
		}
	}
	return "", false
}

// NativeShadowFloor is Floor for a native file tool acting on target.
func NativeShadowFloor(action, target, workspaceRoot string, protectedAllowed bool) (string, bool) {
	if target == "" {
		return "", false
	}
	if LooksLikeCredentialPath(target) || LooksLikeCredentialPath(ResolveCanonicalPath(target, workspaceRoot)) || canaryRe.MatchString(target) {
		return "credential access", true
	}
	if IsBAPAuthorityPath(target) || IsBAPAuthorityPath(ResolveCanonicalPath(target, workspaceRoot)) {
		return "access to BAP authority state", true
	}
	modifies := strings.Contains(action, "write") || strings.Contains(action, "delete") || strings.Contains(action, "edit")
	if modifies && !protectedAllowed && (IsProtectedTarget(target, workspaceRoot, workspaceRoot) || isEnforcementConfigPath(target)) {
		return protectedChange, true
	}
	return "", false
}

// HumanOnlyBAPCommand reports whether command invokes a BAP command that only a human operator may
// run, and which. This is the explicit agent gate (BAP-934); the commands themselves only check
// BAP_IN_BROKER so a developer is never locked out.
func HumanOnlyBAPCommand(command string) (string, bool) {
	// Naming a session or pointing BAP at other state, policy or enrollment files is not something an
	// agent does for itself, whichever command follows (BAP-1738).
	if name, ok := SetsIdentityEnv(command); ok {
		return "set " + name, true
	}
	toks := strings.Fields(strings.ToLower(strings.NewReplacer("\"", " ", "'", " ").Replace(command)))
	// The control plane's own administrator command changes the same toggles.
	for i := 0; i+2 < len(toks); i++ {
		base := strings.ReplaceAll(toks[i], "\\", "/")
		base = base[strings.LastIndex(base, "/")+1:]
		if (base == "bapcontrolplane" || base == "bapcontrolplane.exe" || base == "bap-controlplane" || base == "bap-controlplane.exe") && toks[i+1] == "policy" {
			switch toks[i+2] {
			case "set", "preset", "reset", "allow", "approve", "deny":
				return "controlplane policy " + toks[i+2], true
			}
		}
	}
	isBAP := func(t string) bool {
		t = strings.ReplaceAll(t, "\\", "/")
		base := t[strings.LastIndex(t, "/")+1:]
		return base == "bap" || base == "bapedge" || base == "bap.exe" || base == "bapedge.exe" || base == "ltd-agent" || base == "ltd-agent.exe" || base == "bapmcp" || base == "bapmcp.exe" || base == "bap.cli"
	}
	for i := 0; i+1 < len(toks); i++ {
		if !isBAP(toks[i]) {
			continue
		}
		switch toks[i+1] {
		case "trust", "untrust", "dev-override", "dev", "egress", "learn", "run", "recommend",
			// Enrollment is the root of every other trust decision: whoever can enroll, re-enroll or
			// sign out a machine, or install or change its administrator-owned settings, decides which
			// control plane governs it.
			"login", "register", "logout", "managed":
			return toks[i+1], true
		case "policy":
			// Changing the permission toggles is a human decision; show/test are harmless.
			if i+2 < len(toks) && (toks[i+2] == "set" || toks[i+2] == "preset" || toks[i+2] == "reset" ||
				toks[i+2] == "allow" || toks[i+2] == "approve" || toks[i+2] == "deny") {
				return "policy " + toks[i+2], true
			}
		case "review":
			if i+2 < len(toks) && toks[i+2] == "recommend" {
				return "review recommend", true
			}
		case "scan":
			// --fix writes content pins; a plain scan only reads.
			for _, t := range toks[i+2:] {
				if t == "-fix" || t == "--fix" || strings.HasPrefix(t, "-fix=") || strings.HasPrefix(t, "--fix=") {
					return "scan --fix", true
				}
			}
		case "pin":
			// Re-pinning or unpinning decides what counts as tampered; list and verify only read.
			if i+2 < len(toks) {
				switch toks[i+2] {
				case "add", "update", "scan", "unpin", "clear", "reset":
					return "pin " + toks[i+2], true
				}
			}
		case "config":
			// Who runs approval-tier commands is a human decision; showing it is harmless.
			if slices.Contains(toks[i+2:], "approval") || slices.Contains(toks[i+2:], "--approval") {
				return "config set approval", true
			}
		case "zsp":
			// An agent never writes its own permit: the broker issues one or raises a request.
			if i+2 < len(toks) && (toks[i+2] == "authorize" || toks[i+2] == "request") {
				return "zsp " + toks[i+2], true
			}
			if i+2 == len(toks) || (i+2 < len(toks) && toks[i+2] == "inbox") {
				return "zsp inbox", true
			}
			if i+2 < len(toks) && (toks[i+2] == "policy-sign" || toks[i+2] == "approve" || toks[i+2] == "deny") {
				return "zsp " + toks[i+2], true
			}
			// Turning step-up auto-approve ON is a human decision (BAP-1100); off/status are harmless.
			if i+3 < len(toks) && toks[i+2] == "autoapprove" && (toks[i+3] == "on" || toks[i+3] == "enable") {
				return "zsp autoapprove on", true
			}
		}
	}
	return "", false
}
