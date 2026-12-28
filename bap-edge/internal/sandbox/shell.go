package sandbox

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// ToolShell preserves the tool's language through the decision and execution hops.
// Generic terminal tools retain auto detection; explicit languages never fall back
// to a different shell when the requested interpreter is unavailable.
func ToolShell(tool string) string {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "bash", "sh", "zsh", "powershell", "pwsh", "cmd", "bapsh":
		return strings.ToLower(strings.TrimSpace(tool))
	case "cmd.exe":
		return "cmd"
	}
	return "auto"
}

// PowerShellScript returns the text PowerShell would be given if command ran under shell, including
// when "auto" detection routes it to PowerShell.
func PowerShellScript(command, shell string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "powershell", "pwsh":
		return command, true
	case "", "auto":
		args := BuildExecCmdWithShell(command, shell).Args
		if len(args) == 0 {
			return "", false
		}
		base := strings.ToLower(args[0][strings.LastIndexAny(args[0], `\/`)+1:])
		if base = strings.TrimSuffix(base, ".exe"); base != "powershell" && base != "pwsh" {
			return "", false
		}
		for i := 1; i < len(args)-1; i++ {
			if strings.EqualFold(args[i], "-Command") {
				return strings.Join(args[i+1:], " "), true
			}
		}
	}
	return "", false
}

func explicitShellCommand(command, shell string) *exec.Cmd {
	shell = strings.ToLower(strings.TrimSpace(shell))
	var names, args []string
	switch shell {
	case "bash", "zsh", "sh":
		names = []string{shell}
		args = []string{"-c", command}
		if runtime.GOOS == "windows" {
			// Prefer Git's native POSIX shell over the Windows WSL launcher.
			if git, err := exec.LookPath("git.exe"); err == nil {
				for _, rel := range []string{"../bin", "../usr/bin", "."} {
					names = append([]string{filepath.Clean(filepath.Join(filepath.Dir(git), rel, shell+".exe"))}, names...)
				}
			}
		}
	case "powershell":
		if runtime.GOOS == "windows" {
			names = []string{"powershell.exe", "pwsh.exe"}
		} else {
			names = []string{"pwsh", "powershell"}
		}
		args = []string{"-NoProfile", "-NonInteractive", "-Command", command}
	case "pwsh":
		names = []string{"pwsh"}
		args = []string{"-NoProfile", "-NonInteractive", "-Command", command}
	case "cmd":
		if runtime.GOOS == "windows" {
			names = []string{"cmd.exe"}
		}
		args = []string{"/d", "/s", "/c", command}
	}
	for _, name := range names {
		if path, err := exec.LookPath(name); err == nil {
			// A syntax-free native invocation needs no PowerShell interpreter.
			// Resolve the requested shell first so an unavailable explicit engine
			// still fails. Authorization and the selected OS sandbox are unchanged.
			if runtime.GOOS == "windows" && (shell == "pwsh" || shell == "powershell") {
				if native, argv, ok := plainNativeCommand(command); ok {
					return exec.Command(native, argv...)
				}
			}
			return exec.Command(path, args...)
		}
	}
	cmd := exec.Command(shell)
	cmd.Err = fmt.Errorf("requested shell %q is unavailable or unsupported on %s; no alternate shell was used", shell, runtime.GOOS)
	if shell == "pwsh" && runtime.GOOS == "windows" {
		cmd.Err = fmt.Errorf("%w. pwsh is PowerShell 7, which was not found; for Windows PowerShell use --shell powershell", cmd.Err)
	}
	return cmd
}

// Only known native command names and literal ASCII arguments qualify. Quotes,
// expansion, pipelines, redirection, arrays, expressions, newlines, scripts,
// aliases and PowerShell cmdlets always retain the original interpreter path.
func plainNativeCommand(command string) (string, []string, bool) {
	for _, r := range command {
		if r == ' ' || r == '\t' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || strings.ContainsRune(`_./\:-=`, r) {
			continue
		}
		return "", nil, false
	}
	argv := strings.Fields(command)
	if len(argv) == 0 {
		return "", nil, false
	}
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(argv[0])), ".exe")
	switch name {
	case "git", "go", "rg", "python", "python3", "node", "cargo", "rustc", "dotnet":
	default:
		return "", nil, false
	}
	path, err := exec.LookPath(argv[0])
	if err != nil || !strings.EqualFold(filepath.Ext(path), ".exe") {
		return "", nil, false
	}
	return path, argv[1:], true
}
