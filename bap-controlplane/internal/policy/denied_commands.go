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
