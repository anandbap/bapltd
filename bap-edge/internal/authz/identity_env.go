package authz

import "strings"

// Environment variables that name a session, or redirect where BAP reads its state, policy, enrollment
// or credentials from, or that disable hooks. A person sets these in their own shell; an agent that
// puts one in front of a command is trying to be somebody else or to point BAP at files of its own.
var identityEnv = map[string]struct{}{
	"BAP_SESSION_ID": {}, "LTD_SESSION_ID": {},
	"BAP_STATE_DIR": {}, "BAP_POLICY_DIR": {}, "BAP_ZSP_DIR": {}, "BAP_CONFIG": {}, "BAP_CREDENTIALS": {},
	"BAP_IN_BROKER": {}, "BAP_HOOKS": {}, "BAP_DISABLE_HOOKS": {},
	"BAP_ALLOW_REPIN": {}, "BAP_TEST_DANGER_GRANTS": {}, "BAP_INSECURE_SKIP_VERIFY": {},
}

// SetsIdentityEnv reports the first protected environment variable a command assigns, in command
// position: `BAP_SESSION_ID=x cmd`, `export BAP_STATE_DIR=...`, `env BAP_POLICY_DIR=... cmd`,
// `set BAP_...=...` and `$env:BAP_...=...`. A mention elsewhere in the command (a grep, an echo) is not
// an assignment and is not matched. It reads command text and cannot see what a script does.
func SetsIdentityEnv(command string) (string, bool) {
	for _, segment := range segmentSplitRe.Split(command, -1) {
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
				if isIdentityEnv(name) && (strings.Contains(f, "=") || (len(fields) > 1 && strings.HasPrefix(fields[1], "="))) {
					return strings.ToUpper(name), true
				}
				fields = fields[1:]
				continue
			}
			if eq := strings.Index(f, "="); eq > 0 && shellAssignRe.MatchString(f) {
				if isIdentityEnv(f[:eq]) {
					return strings.ToUpper(f[:eq]), true
				}
				fields = fields[1:] // another assignment may follow: FOO=1 BAP_SESSION_ID=x cmd
				continue
			}
			break
		}
	}
	return "", false
}

func isIdentityEnv(name string) bool {
	_, ok := identityEnv[strings.ToUpper(strings.TrimSpace(name))]
	return ok
}
