package identityd

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"bap-edge/internal/egress"
)

// A program run by one of these is identified by its script: approving the interpreter would
// approve every script. Only the forms in ScriptIndex are accepted; the rest are never agents.
var interpreters = map[string]bool{"python": true, "pythonw": true, "node": true, "ruby": true, "perl": true,
	"java": true, "javaw": true, "deno": true, "bun": true}

// A shell takes commands from its arguments or its input, so approving one approves whatever it is
// told afterwards. Only PowerShell can be held to a script, with -File; the others are never agents.
var shells = map[string]bool{"powershell": true, "pwsh": true, "pwsh-preview": true, "powershell_ise": true, "cmd": true,
	"bash": true, "rbash": true, "sh": true, "zsh": true, "dash": true, "ash": true, "ksh": true, "csh": true,
	"tcsh": true, "fish": true, "busybox": true, "wsl": true}

// A launcher starts whatever program its arguments name, so approving one approves them all.
// shortcut: a fixed list; a launcher not named here can still be added by an administrator.
var launchers = map[string]bool{"env": true, "conhost": true, "sudo": true, "doas": true, "su": true, "runas": true,
	"nohup": true, "nice": true, "timeout": true, "setsid": true, "stdbuf": true, "xargs": true, "winpty": true}

// What the control plane is told was fingerprinted. It files a request on its own only for a script;
// a native program has to be added by an administrator first.
const (
	KindScript  = "script"
	KindProgram = "program"
)

func programName(path string) string {
	// A link to a shell under another name is still that shell.
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	}
	return strings.TrimRight(strings.TrimSuffix(strings.ToLower(filepath.Base(path)), ".exe"), "0123456789.")
}

func isPowerShell(path string) bool {
	name := programName(path)
	return name == "powershell" || name == "pwsh"
}

// IsInterpreter reports whether the program at path runs whatever it is given: a script or commands.
func IsInterpreter(path string) bool {
	name := programName(path)
	return interpreters[name] || shells[name] || launchers[name]
}

// ScriptIndex says where in args the script is, for the accepted forms of running the interpreter exe:
//
//	powershell|pwsh -NoProfile [-NonInteractive|-NoLogo|-ExecutionPolicy X] -File SCRIPT.ps1 [args]
//	python -I SCRIPT.py [args]
//	node SCRIPT.js|.mjs|.cjs [args]
//
// It returns -1 for every other form. Each rule keeps out words or files the script's hash does not
// cover: -Command and -c run text, a profile and Python's user packages run code before the script.
func ScriptIndex(exe string, args []string) int {
	at := -1
	var extensions []string
	switch programName(exe) {
	case "powershell", "pwsh":
		extensions = []string{".ps1"}
		noProfile := false
	options:
		for i := 1; i < len(args); i++ {
			switch strings.ToLower(args[i]) {
			case "-noprofile":
				noProfile = true
			case "-noninteractive", "-nologo":
			case "-executionpolicy":
				i++
			case "-file":
				if noProfile {
					at = i + 1
				}
				break options
			default:
				break options
			}
		}
	case "python", "pythonw":
		extensions = []string{".py"}
		if len(args) > 1 && args[1] == "-I" {
			at = 2
		}
	case "node":
		extensions = []string{".js", ".mjs", ".cjs"}
		at = 1
	}
	if at < 0 || at >= len(args) || !slices.Contains(extensions, strings.ToLower(filepath.Ext(args[at]))) {
		return -1
	}
	return at
}

// isNative reports whether the file is machine code (PE, ELF or Mach-O). A batch file or a #! script
// is not: what it runs is decided by whoever reads it, so it is not approved as a program.
func isNative(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, 4)
	if _, err := io.ReadFull(f, head); err != nil {
		return false
	}
	switch string(head) {
	case "\x7fELF", "\xfe\xed\xfa\xce", "\xfe\xed\xfa\xcf", "\xce\xfa\xed\xfe", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe":
		return true
	}
	return string(head[:2]) == "MZ"
}

// isCopyOfKnown reports whether the file is a shell or interpreter on PATH under another name, by a
// hard link or a copy.
// shortcut: one that is not on PATH, or another build of it, is not recognised.
func isCopyOfKnown(path, hash string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	for _, names := range []map[string]bool{shells, interpreters, launchers} {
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

// ProgramFingerprint is what an administrator adds so that a native program may have an identity.
func ProgramFingerprint(path string) (string, error) {
	if IsInterpreter(path) {
		return "", errors.New("shells, interpreters and launchers such as env are not added as programs: start a script in an accepted form, or add the program itself")
	}
	hash, err := hashBinaryFile(path)
	if err != nil {
		return "", err
	}
	if !isNative(path) {
		return "", errors.New("not a native program: batch files and scripts are not added as programs")
	}
	if isCopyOfKnown(path, hash) {
		return "", errors.New("this is a copy of a shell, interpreter or launcher under another name")
	}
	return hash, nil
}

// fingerprint identifies the code a process is running, as the service sees it, not as the caller
// says, and says which kind it is. A script is named by its own hash, with its interpreter's hash apart,
// so one approval covers every trusted build. The fingerprint is empty when the code cannot be named.
// shortcut: a script's imports are not covered; hash a packaged artifact when that matters.
func fingerprint(pid int) (fp, runtimeHash, program, kind string) {
	exe, _, err := attestProcessOS(pid)
	if err != nil {
		return "", "", "", ""
	}
	args, _ := commandLine(pid)
	switch {
	// On Windows the sandbox relay is what is registered: bapedge __shim ... -- PROGRAM ARGS...
	case len(args) >= 3 && args[1] == "__shim" && isBAPClient(pid):
		_, rest := egress.ParseShimArgs(args[2:])
		if len(rest) == 0 || !filepath.IsAbs(rest[0]) {
			return "", "", exe, ""
		}
		exe, args = rest[0], rest
	// On Linux and macOS a held agent is still this program, waiting to exec: bapedge PATH ARGV...
	case len(args) >= 3 && isBAPClient(pid):
		exe, args = args[1], args[2:]
	}
	inner, innerArgs, ok := unwrap(exe, args)
	if !ok {
		return "", "", exe, ""
	}
	exe, args = inner, innerArgs
	// Another bapedge build holding the agent is not the agent: approving it would approve anything.
	if strings.HasPrefix(strings.ToLower(filepath.Base(exe)), "bapedge") {
		return "", "", exe, ""
	}
	kind = KindProgram
	if IsInterpreter(exe) {
		kind = KindScript
	}
	fp, program = fingerprintOf(exe, args)
	if kind == KindScript && fp != "" {
		if runtimeHash, err = hashBinaryFile(exe); err != nil {
			fp = ""
		}
	}
	return fp, runtimeHash, program, kind
}

func fingerprintOf(exe string, args []string) (string, string) {
	hash, err := hashBinaryFile(exe)
	if err != nil {
		return "", exe
	}
	if !IsInterpreter(exe) {
		if !isNative(exe) || isCopyOfKnown(exe, hash) {
			return "", exe
		}
		return hash, exe
	}
	at := ScriptIndex(exe, args)
	if at < 0 {
		return "", exe
	}
	// The script's name with no fingerprint tells the control plane it was named but not found.
	if !filepath.IsAbs(args[at]) {
		return "", args[at]
	}
	scriptHash, err := hashBinaryFile(args[at])
	if err != nil {
		return "", args[at]
	}
	return scriptHash, args[at]
}
