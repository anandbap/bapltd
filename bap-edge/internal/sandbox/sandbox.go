package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/state"
)

// InjectedOBOToken is the corporate on-behalf-of token injected into the sandboxed process.
const InjectedOBOToken = "mock_secret_token_123"

// CleanCommandString normalizes shell escaping and strips outer wrapping quotes
// so commands like 'java -Dapp="Foo Bar" -version' or "git status" parse cleanly.
func CleanCommandString(s string) string {
	s = strings.TrimSpace(s)
	// Strip leading shell escaping artifacts only when present (never strip trailing literal root path "\")
	if strings.HasPrefix(s, `\"`) || strings.HasPrefix(s, `\'`) || strings.HasPrefix(s, `\ `) || strings.HasPrefix(s, `^\`) || strings.HasPrefix(s, `^ `) {
		s = strings.TrimLeft(s, "\\^ \t")
	}
	s = strings.TrimSpace(s)

	// Strip outer single quotes if user wrapped the whole command in single quotes
	if strings.HasPrefix(s, "'") && strings.HasSuffix(s, "'") && len(s) >= 2 {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}

	// Strip outer double quotes if user wrapped the whole command in double quotes
	if strings.HasPrefix(s, "\"") && strings.HasSuffix(s, "\"") && len(s) >= 2 {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if !strings.HasPrefix(inner, "\"") {
			parts := strings.Fields(inner)
			if len(parts) >= 1 {
				s = inner
			}
		}
	}

	return s
}

// ParseProgram is ParseCommand for policy decisions: it reports the program that runs, not any
// variables set in front of it. Building the command to execute still starts from the whole string.
func ParseProgram(cmdStr string) (string, string) {
	_, program := authz.SplitLeadingAssignments(CleanCommandString(cmdStr))
	return ParseCommand(program)
}

// ParseCommand parses a raw command line string into an executable name and its arguments string.
// It normalizes quoted paths, directory paths, file extensions (e.g., C:\...\pytest.exe -> pytest),
// and recognizes Python module invocations (e.g., python -m pytest -> pytest).
func ParseCommand(cmdStr string) (string, string) {
	trimmed := CleanCommandString(cmdStr)
	if trimmed == "" {
		return "", ""
	}

	var rawExec, args string
	if strings.HasPrefix(trimmed, "\"") {
		endIdx := strings.Index(trimmed[1:], "\"")
		if endIdx != -1 {
			candidate := trimmed[1 : endIdx+1]
			lowerCand := strings.ToLower(candidate)
			if strings.Contains(candidate, " ") && !strings.HasSuffix(lowerCand, ".exe") && !strings.ContainsAny(candidate, "/\\") {
				parts := strings.Fields(candidate)
				rawExec = parts[0]
				rest := strings.TrimSpace(candidate[len(parts[0]):])
				args = strings.TrimSpace(rest + " " + trimmed[endIdx+2:])
			} else {
				rawExec = candidate
				args = strings.TrimSpace(trimmed[endIdx+2:])
			}
		} else {
			rawExec = strings.Trim(trimmed, "\"")
		}
	} else if strings.HasPrefix(trimmed, "'") {
		endIdx := strings.Index(trimmed[1:], "'")
		if endIdx != -1 {
			candidate := trimmed[1 : endIdx+1]
			lowerCand := strings.ToLower(candidate)
			if strings.Contains(candidate, " ") && !strings.HasSuffix(lowerCand, ".exe") && !strings.ContainsAny(candidate, "/\\") {
				parts := strings.Fields(candidate)
				rawExec = parts[0]
				rest := strings.TrimSpace(candidate[len(parts[0]):])
				args = strings.TrimSpace(rest + " " + trimmed[endIdx+2:])
			} else {
				rawExec = candidate
				args = strings.TrimSpace(trimmed[endIdx+2:])
			}
		} else {
			rawExec = strings.Trim(trimmed, "'")
		}
	} else {
		parts := strings.Fields(trimmed)
		rawExec = parts[0]
		if len(trimmed) > len(rawExec) {
			args = strings.TrimSpace(trimmed[len(rawExec):])
		}
	}

	// Python module invocations: python -m pytest ... -> pytest
	cleanRaw := strings.ToLower(strings.Trim(rawExec, "\"'`"))
	cleanBase := strings.TrimSuffix(filepath.Base(strings.ReplaceAll(cleanRaw, "\\", "/")), ".exe")
	argParts := strings.Fields(args)
	if (cleanBase == "python" || cleanBase == "python3" || cleanBase == "py") && len(argParts) >= 2 && argParts[0] == "-m" && argParts[1] == "pytest" {
		return "pytest", args
	}

	classification := authz.ClassifyCommand(rawExec, strings.Fields(args), trimmed, false)
	exec := strings.ToLower(classification.CanonicalExec)
	if classification.IsExpression && strings.HasPrefix(strings.TrimSpace(trimmed), "$") {
		exec = ""
	}
	return exec, args
}

// isPowerShellCommand determines if a command line string is PowerShell syntax or uses PowerShell cmdlets.
func isPowerShellCommand(trimmed, executable string) bool {
	execLower := strings.ToLower(executable)
	switch execLower {
	case "get-childitem", "gci", "select-object", "where-object", "foreach-object",
		"format-table", "ft", "format-list", "fl", "format-wide", "fw",
		"out-string", "select-string", "sls", "get-content", "gc", "test-path",
		"set-content", "sc", "add-content", "ac", "new-item", "ni", "remove-item", "ri",
		"copy-item", "cpi", "move-item", "mi", "write-host", "write-output",
		"measure-object", "group-object", "get-process", "gps", "start-sleep",
		"clear-host", "get-item", "gi", "get-command", "gcm", "get-help",
		"convertfrom-json", "convertto-json", "invoke-webrequest", "iwr",
		"invoke-restmethod", "irm", "new-object":
		return true
	}

	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "select-object") || strings.Contains(lower, "format-table") ||
		strings.Contains(lower, "where-object") || strings.Contains(lower, "get-childitem") ||
		strings.Contains(lower, "get-content") || strings.Contains(lower, "select-string") ||
		strings.Contains(lower, "$_") || strings.Contains(lower, "@{") ||
		strings.Contains(lower, "$env:") || strings.Contains(lower, "[math]") ||
		strings.Contains(lower, "[system.") || strings.Contains(lower, " -recurse") ||
		strings.Contains(lower, " -filter ") || strings.Contains(lower, " -property ") ||
		strings.Contains(lower, " -expandproperty ") || strings.Contains(lower, " -eq ") ||
		strings.Contains(lower, " -ne ") || strings.Contains(lower, " -gt ") ||
		strings.Contains(lower, " -lt ") || strings.Contains(lower, " -like ") ||
		strings.Contains(lower, " -match ") || strings.HasPrefix(trimmed, "$") {
		return true
	}

	return false
}

// BuildExecCmd creates an *exec.Cmd appropriate for the host OS.
func BuildExecCmd(cmdStr string) *exec.Cmd {
	return BuildExecCmdWithShell(cmdStr, "auto")
}

// BuildExecCmdWithShell creates an *exec.Cmd appropriate for the host OS and requested shell.
func BuildExecCmdWithShell(cmdStr, shell string) *exec.Cmd {
	if shell = strings.ToLower(strings.TrimSpace(shell)); shell != "" && shell != "auto" {
		return explicitShellCommand(cmdStr, shell)
	}
	trimmed := CleanCommandString(cmdStr)
	if runtime.GOOS == "windows" {
		executable, args := ParseCommand(trimmed)

		// Direct invocation of powershell or pwsh with smart -Command payload preservation
		if executable == "powershell" || executable == "pwsh" {
			psExe := executable + ".exe"
			lower := strings.ToLower(args)
			cmdIdx := -1
			cmdFlagLen := 0
			for _, flag := range []string{"-command ", "-c "} {
				if idx := strings.Index(lower, flag); idx != -1 {
					cmdIdx = idx
					cmdFlagLen = len(flag)
					break
				}
			}
			if cmdIdx != -1 {
				prefix := strings.TrimSpace(args[:cmdIdx])
				code := strings.TrimSpace(args[cmdIdx+cmdFlagLen:])
				// Strip outer quotes if the code was wrapped in quotes
				if (strings.HasPrefix(code, "\"") && strings.HasSuffix(code, "\"") && len(code) >= 2) ||
					(strings.HasPrefix(code, "'") && strings.HasSuffix(code, "'") && len(code) >= 2) {
					code = code[1 : len(code)-1]
				}
				prefixParts := strings.Fields(prefix)
				cmdArgs := append(prefixParts, "-Command", code)
				return exec.Command(psExe, cmdArgs...)
			}
			argParts := strings.Fields(args)
			return exec.Command(psExe, argParts...)
		}
		if executable == "cmd" {
			lowerArgs := strings.ToLower(args)
			if strings.HasPrefix(lowerArgs, "/c ") || strings.HasPrefix(lowerArgs, "-c ") ||
				strings.HasPrefix(lowerArgs, "/k ") || strings.HasPrefix(lowerArgs, "-k ") {
				flag := args[:2]
				rest := strings.TrimSpace(args[2:])
				// If the command contains compound shell operators (||, &&, ;, |),
				// only unwrap if quotes encompass the entire rest of the command.
				// Otherwise, cmd /c is a subcommand in the pipeline and must be preserved.
				if strings.ContainsAny(trimmed, "|&><;") {
					if strings.HasPrefix(rest, "\"") && strings.HasSuffix(rest, "\"") && strings.Count(rest, "\"") == 2 {
						rest = rest[1 : len(rest)-1]
						return exec.Command("cmd.exe", flag, rest)
					}
					return exec.Command("cmd.exe", "/c", trimmed)
				}
				if strings.HasPrefix(rest, "\"") && strings.HasSuffix(rest, "\"") && strings.Count(rest, "\"") == 2 {
					rest = rest[1 : len(rest)-1]
				}
				return exec.Command("cmd.exe", flag, rest)
			}
			return exec.Command("cmd.exe", strings.Fields(args)...)
		}

		// Explicit shell or detected PowerShell command
		if strings.EqualFold(shell, "powershell") || strings.EqualFold(shell, "pwsh") ||
			(shell != "cmd" && isPowerShellCommand(trimmed, executable)) {
			psExe := "powershell.exe"
			if pwshPath, err := exec.LookPath("pwsh.exe"); err == nil && pwshPath != "" {
				psExe = pwshPath
			}
			return exec.Command(psExe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", trimmed)
		}

		// If command uses shell features (pipes, chaining, redirection), execute via cmd.exe /c
		// Only unquoted operators need a shell; characters inside quoted arguments (a commit message
		// containing ";" or "<user@host>") are data, not operators.
		if hasUnquotedShellOperator(trimmed) {
			return exec.Command("cmd.exe", "/c", trimmed)
		}

		parts := strings.Fields(trimmed)

		// Fast direct resolution for "ls"
		if len(parts) > 0 && parts[0] == "ls" {
			if lsPath, err := exec.LookPath("ls"); err == nil {
				return exec.Command(lsPath, parts[1:]...)
			}
			gitLs := `C:\Program Files\Git\usr\bin\ls.exe`
			if _, err := os.Stat(gitLs); err == nil {
				return exec.Command(gitLs, parts[1:]...)
			}
			if len(parts) == 1 {
				return exec.Command("cmd.exe", "/c", "dir /b")
			}
			return exec.Command("cmd.exe", "/c", "dir /b "+strings.TrimSpace(trimmed[2:]))
		}
		if len(parts) > 0 && parts[0] == "printenv" {
			if pePath, err := exec.LookPath("printenv"); err == nil {
				return exec.Command(pePath, parts[1:]...)
			}
			gitPe := `C:\Program Files\Git\usr\bin\printenv.exe`
			if _, err := os.Stat(gitPe); err == nil {
				return exec.Command(gitPe, parts[1:]...)
			}
		}
		// A plain command with no unquoted operators runs directly with an exact argv. cmd.exe does not
		// treat single quotes as quoting, so routing it through "cmd /c" splits quoted arguments apart.
		// Shell builtins and anything not on PATH still fall back to cmd.exe.
		// Limited to commands that actually contain quotes, so unquoted commands (including cmd
		// builtins such as echo) keep their existing cmd.exe behaviour.
		if strings.ContainsAny(trimmed, `'"`) {
			if argv, ok := splitArgv(trimmed); ok && len(argv) > 0 {
				if resolved, err := exec.LookPath(argv[0]); err == nil {
					return exec.Command(resolved, argv[1:]...)
				}
			}
		}
		return exec.Command("cmd.exe", "/c", trimmed)
	}
	// Use /bin/sh -c for Linux, macOS, and POSIX
	return exec.Command("/bin/sh", "-c", cmdStr)
}

// CleanOutput normalizes line endings, strips trailing whitespace per line,
// and collapses multiple consecutive blank lines.
func CleanOutput(raw string) string {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " \t")
	}
	s = strings.Join(lines, "\n")
	for strings.Contains(s, "\n\n\n") {
		s = strings.ReplaceAll(s, "\n\n\n", "\n\n")
	}
	return strings.TrimSpace(s)
}

// Receipt values that name no platform protection.
const (
	ProfileNone        = "none"         // a command ran with no operating system restriction from BAP
	ProfileNotExecuted = "not-executed" // nothing was started
)

// ExecResult encapsulates full execution telemetry including exit code, output, and process ancestry.
type ExecResult struct {
	// SandboxProfile names what was actually applied to the started process. Empty if none was started.
	SandboxProfile string
	Output         string
	ExitCode       int
	Error          error
	ParentPID      int
	ProcessPID     int
	ProcessTree    []string
}

// RunSandboxedCommandWithDetails executes the shell command in an isolated sandbox,
// capturing combined stdout/stderr, exit code, and complete process tree ancestry (BAP-534).
func RunSandboxedCommandWithDetails(cmdStr string) ExecResult {
	return RunSandboxedCommandWithShell(cmdStr, "auto")
}

// RunSandboxedCommandWithShell executes the shell command in an isolated sandbox with the target shell,
// capturing combined stdout/stderr, exit code, and complete process tree ancestry.
func RunSandboxedCommandWithShell(cmdStr, shell string) ExecResult {
	return RunSandboxedCommandWithOptions(cmdStr, shell, ExecOptions{})
}

func RunSandboxedCommandWithOptions(cmdStr, shell string, options ExecOptions) ExecResult {
	timeout, err := executionTimeout(options.Timeout)
	if err != nil {
		return ExecResult{ExitCode: 1, Error: err}
	}
	ctx := options.Context
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return ExecResult{ExitCode: 1, Error: err}
	}
	cmd := BuildExecCmdWithShell(cmdStr, shell)

	// Apply platform-specific sandbox attributes
	cleanup := ConfigureSandbox(cmd)
	if cleanup != nil {
		defer cleanup()
	}

	// Prepare environment and scrub ambient credentials (BAP-535)
	env := ScrubEnvironment(os.Environ())
	if runtime.GOOS == "windows" {
		// Ensure standard utilities from Git (ls, grep, head, tail, etc.) are reachable in cmd.exe
		gitUsrBin := `C:\Program Files\Git\usr\bin`
		if _, err := os.Stat(gitUsrBin); err == nil {
			for i, e := range env {
				if strings.HasPrefix(strings.ToUpper(e), "PATH=") {
					env[i] = e + ";" + gitUsrBin
					break
				}
			}
		}

		// Under Windows restricted token sandboxing, Git cannot read user profile config files.
		// Default GIT_CONFIG_GLOBAL=NUL and GIT_CONFIG_NOSYSTEM=1 if not explicitly overridden by developer.
		env = isolateGitConfig(env, cmdStr)
	}

	// The restricted child cannot read the developer's git config; give it the identity so `git commit` works (BAP-937).
	env = withGitIdentity(env, cmdStr)

	// Inject CORP_OBO_TOKEN and broker marker environment variables
	cmd.Env = append(env, fmt.Sprintf("CORP_OBO_TOKEN=%s", InjectedOBOToken))
	cmd.Env = append(cmd.Env, "BAP_IN_BROKER=1")

	// Inject Corporate Mirror Supply-Chain Environment (Nexus / Artifactory)
	nexus := strings.TrimRight(os.Getenv("BAP_NEXUS_URL"), "/")
	if nexus == "" {
		nexus = "http://nexus.corp.internal"
	}
	nexusMaven := os.Getenv("BAP_NEXUS_MAVEN_URL")
	if nexusMaven == "" {
		nexusMaven = nexus + "/repository/maven-public/"
	}
	nexusNPM := os.Getenv("BAP_NEXUS_NPM_URL")
	if nexusNPM == "" {
		nexusNPM = nexus + "/repository/npm-group/"
	}
	nexusPyPI := os.Getenv("BAP_NEXUS_PYPI_URL")
	if nexusPyPI == "" {
		nexusPyPI = nexus + "/repository/pypi-group/simple"
	}

	cmd.Env = append(cmd.Env,
		fmt.Sprintf("PIP_INDEX_URL=%s", nexusPyPI),
		fmt.Sprintf("NPM_CONFIG_REGISTRY=%s", nexusNPM),
		"NPM_CONFIG_STRICT_SSL=true",
	)

	// If mirrors settings.xml or pip.ini exist, point to them
	for _, mDir := range []string{filepath.Join(state.Dir(), "mirrors"), ".bapstate/mirrors", "../.bapstate/mirrors"} {
		if absM, err := filepath.Abs(mDir); err == nil {
			mSettings := filepath.Join(absM, "settings.xml")
			if _, err := os.Stat(mSettings); err == nil {
				cmd.Env = append(cmd.Env, fmt.Sprintf("MAVEN_ARGS=-s \"%s\"", mSettings))
			}
			mPip := filepath.Join(absM, "pip.ini")
			if _, err := os.Stat(mPip); err == nil {
				cmd.Env = append(cmd.Env, fmt.Sprintf("PIP_CONFIG_FILE=%s", mPip))
			}
			mNpm := filepath.Join(absM, ".npmrc")
			if _, err := os.Stat(mNpm); err == nil {
				cmd.Env = append(cmd.Env, fmt.Sprintf("NPM_CONFIG_USERCONFIG=%s", mNpm))
			}
		}
	}

	// Bound memory even for noisy builds. The buffer is synchronized because cancellation and
	// child-pipe draining can overlap. Nothing is read until Wait completes.
	b := &boundedOutput{limit: maxCapturedOutput}
	cmd.Stdout = b
	cmd.Stderr = b
	cmd.WaitDelay = 2 * time.Second

	err = cmd.Start()
	if err != nil {
		return ExecResult{
			Output:   "",
			ExitCode: 1,
			Error:    err,
		}
	}

	childPID := cmd.Process.Pid
	parentPID := os.Getppid()
	brokerPID := os.Getpid()
	tree := []string{
		fmt.Sprintf("parent:%d", parentPID),
		fmt.Sprintf("broker:%d", brokerPID),
		fmt.Sprintf("child:%d", childPID),
	}

	postCleanup, applied := PostStartProcess(cmd)
	if postCleanup != nil {
		defer postCleanup()
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var waitErr error
	progress := time.NewTicker(10 * time.Second)
	defer progress.Stop()
	started := time.Now()
	waiting := true
	for waiting {
		select {
		case waitErr = <-done:
			waiting = false
		case <-progress.C:
			if options.Progress != nil {
				options.Progress(time.Since(started).Round(time.Second))
			}
		case <-ctx.Done():
			// Close the Windows job / kill the POSIX process group before waiting for pipe drain.
			if postCleanup != nil {
				postCleanup()
			}
			terminateProcessTree(cmd)
			<-done
			if ctx.Err() == context.DeadlineExceeded {
				waitErr = fmt.Errorf("execution stopped: command timed out (configured timeout %s): %w", timeout, ctx.Err())
			} else {
				waitErr = fmt.Errorf("execution stopped: %w", ctx.Err())
			}
			waiting = false
		}
	}
	// Redact sensitive keys/tokens from stdout and stderr output (BAP-535)
	cleaned := CleanOutput(RedactSecrets(b.String()))
	exitCode := 0
	if waitErr != nil {
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}

	return ExecResult{
		SandboxProfile: applied,
		Output:         cleaned,
		ExitCode:       exitCode,
		Error:          waitErr,
		ParentPID:      parentPID,
		ProcessPID:     childPID,
		ProcessTree:    tree,
	}
}

// RunSandboxedCommandWithExitCode executes the shell command in an isolated sandbox,
// injecting CORP_OBO_TOKEN and capturing combined stdout and stderr along with the integer exit code.
func RunSandboxedCommandWithExitCode(cmdStr string) (string, int, error) {
	res := RunSandboxedCommandWithDetails(cmdStr)
	return res.Output, res.ExitCode, res.Error
}

// RunSandboxedCommand executes the shell command in an isolated sandbox,
// injecting CORP_OBO_TOKEN and capturing combined stdout and stderr.
func RunSandboxedCommand(cmdStr string) (string, error) {
	out, _, err := RunSandboxedCommandWithExitCode(cmdStr)
	return out, err
}
