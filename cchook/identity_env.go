package main

import (
	"regexp"
	"strings"
)

// A second copy of bap-edge/internal/authz.SetsIdentityEnv: this module cannot import that one.
// Keep the two lists and rules identical; identity_env_test.go here mirrors the edge test.
var (
	hookIdentityEnv = map[string]struct{}{
		"BAP_SESSION_ID": {}, "LTD_SESSION_ID": {},
		"BAP_STATE_DIR": {}, "BAP_POLICY_DIR": {}, "BAP_ZSP_DIR": {}, "BAP_CONFIG": {}, "BAP_CREDENTIALS": {},
		"BAP_IN_BROKER": {}, "BAP_HOOKS": {}, "BAP_DISABLE_HOOKS": {},
		"BAP_ALLOW_REPIN": {}, "BAP_TEST_DANGER_GRANTS": {}, "BAP_INSECURE_SKIP_VERIFY": {},
	}
	hookSegmentSplitRe = regexp.MustCompile(`[;&|\n]+`)
	hookShellAssignRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
)

func hookIsIdentityEnv(name string) bool {
	_, ok := hookIdentityEnv[strings.ToUpper(strings.TrimSpace(name))]
	return ok
}

// setsIdentityEnv reports the first protected environment variable a command assigns in command
// position (`NAME=x cmd`, `export`, `env`, `set`, `$env:NAME=`). A mention elsewhere is not matched.
func setsIdentityEnv(command string) (string, bool) {
	for _, segment := range hookSegmentSplitRe.Split(command, -1) {
		fields := strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(segment))
		for len(fields) > 0 {
			f := fields[0]
			lower := strings.ToLower(f)
			switch {
			case lower == "env" || lower == "export" || lower == "set" || lower == "setx" || lower == "declare" || lower == "typeset":
				fields = fields[1:]
				continue
			case strings.HasPrefix(lower, "$env:"):
				name := strings.SplitN(f[len("$env:"):], "=", 2)[0]
				if hookIsIdentityEnv(name) && (strings.Contains(f, "=") || (len(fields) > 1 && strings.HasPrefix(fields[1], "="))) {
					return strings.ToUpper(name), true
				}
				fields = fields[1:]
				continue
			}
			if eq := strings.Index(f, "="); eq > 0 && hookShellAssignRe.MatchString(f) {
				if hookIsIdentityEnv(f[:eq]) {
					return strings.ToUpper(f[:eq]), true
				}
				fields = fields[1:]
				continue
			}
			break
		}
	}
	return "", false
}
