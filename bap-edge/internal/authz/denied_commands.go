package authz

import (
	"fmt"
	"sort"
	"strings"
)

// The command deny list: programs the administrator forbids for every agent. It arrives with the
// signed permission toggles as "cmd.<program>": "deny" and applies whether or not Zero Standing
// Privileges is on. It stops a program by name; it does not stop another program from doing the
// same thing, so it is not a network or data boundary.
const deniedCommandPrefix = "cmd."

// PowerShell's built-in aliases for the same cmdlet are denied together with it.
var deniedCommandAliases = map[string]string{
	"iwr": "invoke-webrequest",
	"irm": "invoke-restmethod",
}

func programName(executable string) string {
	name := strings.ToLower(strings.Trim(strings.TrimSpace(executable), "\"'`"))
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	for _, ext := range []string{".exe", ".cmd", ".bat", ".com", ".ps1"} {
		name = strings.TrimSuffix(name, ext)
	}
	if canonical, ok := deniedCommandAliases[name]; ok {
		return canonical
	}
	return name
}

// DeniedCommands returns the programs on the administrator's deny list, sorted.
func DeniedCommands() []string {
	if PermissionTierOverrides == nil {
		return nil
	}
	var out []string
	for id, tier := range PermissionTierOverrides() {
		if name, ok := strings.CutPrefix(id, deniedCommandPrefix); ok && tier == string(TierDeny) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// deniedArgsReason checks a parsed command and whatever a launcher (cmd /c, bash -c,
// powershell -Command, env) hands on to run.
func deniedArgsReason(args []string, depth int) string {
	if len(args) == 0 || depth > 4 {
		return ""
	}
	if reason := deniedCommandReason(args[0]); reason != "" {
		return reason
	}
	script, ok := unwrapLauncher(args)
	if !ok {
		return ""
	}
	inner, err := ParseAST(script)
	if err != nil || inner == nil {
		return ""
	}
	for _, node := range inner.Nodes {
		if reason := deniedArgsReason(node.Args, depth+1); reason != "" {
			return reason
		}
	}
	return ""
}

// deniedCommandReason returns why one of these program names is refused, or "".
func deniedCommandReason(executables ...string) string {
	denied := DeniedCommands()
	if len(denied) == 0 {
		return ""
	}
	for _, executable := range executables {
		name := programName(executable)
		for _, d := range denied {
			if name != "" && name == programName(d) {
				return fmt.Sprintf("%q is on your organization's command deny list (administrator policy); no approval can run it", d)
			}
		}
	}
	return ""
}
