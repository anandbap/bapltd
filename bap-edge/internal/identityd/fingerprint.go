package identityd

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"bap-edge/internal/egress"
)

// A program run by one of these is identified by its script: approving the interpreter would
// approve every script.
var interpreters = map[string]bool{"python": true, "pythonw": true, "node": true, "ruby": true, "perl": true,
	"java": true, "javaw": true, "deno": true, "bun": true}

// A shell takes commands from its arguments or its input, so approving one approves whatever it is
// told afterwards. Only PowerShell can be held to a script, with -File; the others are never agents.
var shells = map[string]bool{"powershell": true, "pwsh": true, "pwsh-preview": true, "powershell_ise": true, "cmd": true,
	"bash": true, "rbash": true, "sh": true, "zsh": true, "dash": true, "ash": true, "ksh": true, "csh": true,
	"tcsh": true, "fish": true, "busybox": true, "wsl": true}

func programName(path string) string {
	// A link to a shell under another name is still that shell.
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	}
	return strings.TrimRight(strings.TrimSuffix(strings.ToLower(filepath.Base(path)), ".exe"), "0123456789.")
}

// IsInterpreter reports whether the program at path runs whatever it is given: a script or commands.
func IsInterpreter(path string) bool {
	name := programName(path)
	return interpreters[name] || shells[name]
}

// IsPowerShell reports whether the program at path is Windows PowerShell or PowerShell.
func IsPowerShell(path string) bool {
	name := programName(path)
	return name == "powershell" || name == "pwsh"
}

// powerShellScript returns the script of `powershell [options] -File SCRIPT.ps1 [script arguments]`.
// After -File every word goes to the script. Without it, or after an option such as -NoExit or
// -Command, PowerShell runs words the script's hash does not cover.
func powerShellScript(args []string) (string, bool) {
	for i := 1; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "-noprofile", "-noninteractive", "-nologo":
		case "-executionpolicy":
			i++
		case "-file":
			if i+1 < len(args) && strings.HasSuffix(strings.ToLower(args[i+1]), ".ps1") {
				return args[i+1], true
			}
			return "", false
		default:
			return "", false
		}
	}
	return "", false
}

// isCopyOfKnown reports whether the file is a shell or interpreter on PATH under another name, by a
// hard link or a copy.
// shortcut: one that is not on PATH, or another build of it, is not recognised.
func isCopyOfKnown(path, hash string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	for _, names := range []map[string]bool{shells, interpreters} {
		for name := range names {
			known, err := exec.LookPath(name)
			if err != nil {
				continue
			}
			if other, err := os.Stat(known); err != nil || other.Size() != info.Size() {
				continue
			}
			if h, err := hashBinaryFile(known); err == nil && h == hash {
				return true
			}
		}
	}
	return false
}

// fingerprint identifies the code a process is running, as the service sees it, not as the caller
// says. It returns an empty fingerprint when the code cannot be named.
// shortcut: a script's imports are not covered; hash a packaged artifact when that matters.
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
		if isCopyOfKnown(exe, hash) {
			return "", exe
		}
		return hash, exe
	}
	script := ""
	switch {
	case IsPowerShell(exe):
		script, _ = powerShellScript(args)
	case shells[programName(exe)]:
		return "", exe
	case len(args) >= 2: // an option first (-c, -m) would run code that no file names
		script = args[1]
	}
	if !filepath.IsAbs(script) {
		return "", exe
	}
	scriptHash, err := hashBinaryFile(script)
	if err != nil {
		return "", script
	}
	sum := sha256.Sum256([]byte(hash + ":" + scriptHash))
	return hex.EncodeToString(sum[:]), script
}
