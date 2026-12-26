package identityd

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"

	"bap-edge/internal/egress"
)

// A program run by one of these is identified by its script: approving the interpreter would
// approve every script.
var interpreters = map[string]bool{"python": true, "pythonw": true, "node": true, "ruby": true, "perl": true,
	"java": true, "javaw": true, "powershell": true, "pwsh": true, "cmd": true, "bash": true, "sh": true,
	"zsh": true, "dash": true, "ash": true, "ksh": true, "fish": true, "busybox": true, "deno": true, "bun": true}

// IsInterpreter reports whether the program at path runs whatever script it is given.
func IsInterpreter(path string) bool {
	return interpreters[strings.TrimRight(strings.TrimSuffix(strings.ToLower(filepath.Base(path)), ".exe"), "0123456789.")]
}

// fingerprint identifies the code a process is running, as the service sees it, not as the caller
// says. It returns an empty fingerprint when the code cannot be named.
// shortcut: an interpreter renamed to something else counts as an ordinary program, and a script's
// imports are not covered; hash a packaged artifact when that matters.
func fingerprint(pid int) (string, string) {
	exe, _, err := attestProcessOS(pid)
	if err != nil {
		return "", ""
	}
	args, _ := commandLine(pid)
	switch {
	// On Windows the sandbox relay is what is registered: bapedge __shim ... -- PROGRAM ARGS...
	case len(args) >= 3 && args[1] == "__shim" && isBAPClient(pid):
		_, rest := egress.ParseShimArgs(args[2:])
		if len(rest) == 0 || !filepath.IsAbs(rest[0]) {
			return "", exe
		}
		exe, args = rest[0], rest
	// On Linux and macOS a held agent is still this program, waiting to exec: bapedge PATH ARGV...
	case len(args) >= 3 && isBAPClient(pid):
		exe, args = args[1], args[2:]
	}
	inner, innerArgs, ok := unwrap(exe, args)
	if !ok {
		return "", exe
	}
	exe, args = inner, innerArgs
	// Another bapedge build holding the agent is not the agent: approving it would approve anything.
	if strings.HasPrefix(strings.ToLower(filepath.Base(exe)), "bapedge") {
		return "", exe
	}
	return fingerprintOf(exe, args)
}

func fingerprintOf(exe string, args []string) (string, string) {
	hash, err := hashBinaryFile(exe)
	if err != nil {
		return "", exe
	}
	if !IsInterpreter(exe) {
		return hash, exe
	}
	// An option first (-c, -m) would run code that no file names.
	if len(args) < 2 || !filepath.IsAbs(args[1]) {
		return "", exe
	}
	script, err := hashBinaryFile(args[1])
	if err != nil {
		return "", args[1]
	}
	sum := sha256.Sum256([]byte(hash + ":" + script))
	return hex.EncodeToString(sum[:]), args[1]
}
