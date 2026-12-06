package policy

import (
	"regexp"
	"strings"
)

// The command deny list: programs an administrator forbids on every enrolled workstation. It
// travels in the signed permission toggles as "cmd.<program>": "deny", so the bundle format and
// its signature are unchanged and a workstation that predates the list ignores the entries.
const deniedCommandPrefix = "cmd."

// No ':' or ',': both separate entries in the signed form.
var deniedCommandName = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,63}$`)

func validDeniedCommandID(id string) bool {
	name, ok := strings.CutPrefix(id, deniedCommandPrefix)
	return ok && deniedCommandName.MatchString(name)
}

// withDeniedCommands copies the deny-list entries of from into a new set of toggles, so that
// applying a preset or resetting the toggles never silently lifts a ban.
func withDeniedCommands(toggles, from map[string]string) map[string]string {
	out := copyTiers(toggles)
	for id, tier := range from {
		if validDeniedCommandID(id) {
			if out == nil {
				out = map[string]string{}
			}
			out[id] = tier
		}
	}
	return out
}
