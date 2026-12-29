// Package bapsh provides a BAP-aware restricted shell that routes command
// execution through the ZSP authz layer before delegating to the appropriate
// platform shell engine.
//
// # Shell Engine Selection
//
// bapsh supports three execution modes (ShellMode), selected automatically or
// explicitly via Options.Mode:
//
//   - ShellModePOSIX    – mvdan.cc/sh/v3 POSIX interpreter; handles bash, sh,
//     and zsh scripts that use POSIX-compatible syntax.
//   - ShellModePowerShell – delegates the whole script to pwsh (PowerShell 7+)
//     or powershell.exe (Windows PS 5.1 fallback).
//   - ShellModeAuto     – (default) detects the best engine from the runtime
//     environment ($SHELL, $PSVersionTable, OS) and from
//     the script content (Verb-Noun patterns, shebang).
//
// # BAP Policy Enforcement (all modes)
//
//  1. Credential / authority-path / protected-asset guard – checked against the
//     expanded command arguments (and, in POSIX mode, redirection targets);
//     never bypassed by platform shims. PowerShell is not expanded: a file change
//     that uses variables or pipeline input is not run, and the developer is asked
//     to run it and review the results (ManualRunError).
//  2. IsLocalReadOnlyCommand – grants read-only commands automatically.
//  3. ZSP grant checks  – mutating commands require a task grant or HITL
//     approval (bapedge zsp approve <req-id>).
//
// PowerShell commands are classified using the existing authz.ClassifyCommand
// and authz.Decompose infrastructure (classifier.go already knows Copy-Item,
// Get-Content, etc.) before being handed to pwsh for execution.
package bapsh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"bap-edge/internal/authz"
	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// ---------------------------------------------------------------------------
// ShellMode
// ---------------------------------------------------------------------------

// ShellMode selects which shell engine bapsh uses to execute a script.
type ShellMode int

const (
	// ShellModeAuto detects the best engine from the runtime environment and
	// script content.  This is the default when Options.Mode is zero.
	ShellModeAuto ShellMode = iota

	// ShellModePOSIX uses the embedded mvdan.cc/sh/v3 POSIX interpreter.
	// Compatible with bash, sh, and most zsh scripts.  Commands that are not
	// found as POSIX binaries on the host OS are shimmed transparently:
	//   - Windows: POSIX aliases (ls→dir, cat→type, cp→copy, …) via cmd.exe.
	//   - Any OS:  missing PowerShell cmdlets produce a clear error rather
	//              than the opaque exit-127.
	ShellModePOSIX

	// ShellModePowerShell delegates the entire script to pwsh (PowerShell 7+)
	// or, on Windows only, falls back to powershell.exe (PS 5.1).
	// BAP policy is still evaluated per-statement before execution.
	ShellModePowerShell
)

// ParseShellHint converts a human-readable shell name from the --shell or
// --shell-hint CLI flag into a ShellMode.  Agents should always pass one of
// these values explicitly rather than relying on auto-detection.
//
// Accepted values (case-insensitive):
//
//	"auto"              → ShellModeAuto  (default; heuristic detection)
//	"bash" "sh" "zsh"  → ShellModePOSIX
//	"cmd"              → ShellModePOSIX  (Windows POSIX-alias shim handles cmd.exe built-ins)
//	"bapsh"            → ShellModePOSIX  (explicit bapsh = POSIX engine)
//	"pwsh" "powershell"→ ShellModePowerShell
func ParseShellHint(hint string) ShellMode {
	switch strings.ToLower(strings.TrimSpace(hint)) {
	case "pwsh", "powershell":
		return ShellModePowerShell
	case "bash", "sh", "zsh", "cmd", "bapsh":
		return ShellModePOSIX
	default:
		return ShellModeAuto
	}
}

// ---------------------------------------------------------------------------
// Platform alias tables
// ---------------------------------------------------------------------------

// windowsAliases maps POSIX command names to their Windows cmd.exe shims.
// Used only on Windows when the POSIX binary is absent from PATH.
var windowsAliases = map[string][]string{
	"ls":    {"cmd.exe", "/d", "/s", "/c", "dir"},
	"dir":   {"cmd.exe", "/d", "/s", "/c", "dir"},
	"cat":   {"cmd.exe", "/d", "/s", "/c", "type"},
	"cp":    {"cmd.exe", "/d", "/s", "/c", "copy"},
	"mv":    {"cmd.exe", "/d", "/s", "/c", "move"},
	"rm":    {"cmd.exe", "/d", "/s", "/c", "del"},
	"mkdir": {"cmd.exe", "/d", "/s", "/c", "mkdir"},
	"rmdir": {"cmd.exe", "/d", "/s", "/c", "rmdir"},
	"clear": {"cmd.exe", "/d", "/s", "/c", "cls"},
	"grep":  nil, // findstr differs too much; keep as-is
	"pwd":   nil, // handled by mvdan.cc builtin
}

// powershellCmdlets is the canonical set of PowerShell-native command names
// (all lowercase) that mvdan.cc/sh/v3 cannot parse or execute.
// authz/classifier.go already knows all of these for policy classification;
// this map drives the execution-path decision in bapsh's exec handler.
var powershellCmdlets = map[string]bool{
	// ── File & content ────────────────────────────────────────────────────
	"copy-item": true, "cpi": true,
	"move-item": true, "mi": true,
	"remove-item": true, "ri": true,
	"new-item": true, "ni": true,
	"get-content": true, "gc": true,
	"set-content": true, "sc": true,
	"add-content": true, "ac": true,
	"get-childitem": true, "gci": true,
	"out-file": true,
	// ── Path helpers ──────────────────────────────────────────────────────
	"test-path": true, "resolve-path": true, "join-path": true,
	"split-path": true, "get-location": true, "set-location": true,
	"push-location": true, "pop-location": true,
	// ── Output / formatting ───────────────────────────────────────────────
	"write-output": true, "write-host": true, "write-error": true,
	"write-warning": true, "write-verbose": true, "write-debug": true,
	"format-table": true, "ft": true,
	"format-list": true, "fl": true,
	"format-wide": true, "fw": true,
	"out-string": true, "out-null": true, "out-host": true,
	"out-default": true,
	"tee-object":  true, "tee": true,
	// ── Object pipeline ───────────────────────────────────────────────────
	"where-object": true, "where": true,
	"foreach-object": true,
	"select-object":  true, "select": true,
	"sort-object": true, "sort": true,
	"group-object": true, "group": true,
	"measure-object": true, "measure": true,
	"compare-object": true,
	"select-string":  true, "sls": true,
	// ── Conversion / serialisation ────────────────────────────────────────
	"convertto-json": true, "convertfrom-json": true,
	"convertto-csv": true, "convertfrom-csv": true,
	"convertto-xml": true, "convertfrom-xml": true,
	"convertto-html": true,
	// ── Environment / system ──────────────────────────────────────────────
	"get-command": true, "get-member": true, "get-help": true,
	"get-alias": true, "set-alias": true, "new-alias": true,
	"get-variable": true, "set-variable": true, "new-variable": true,
	"get-process": true, "stop-process": true, "start-process": true,
	"get-service": true, "start-service": true, "stop-service": true,
	"get-date": true, "start-sleep": true, "sleep": true,
	"measure-command":   true,
	"invoke-expression": true, "iex": true,
	"invoke-command": true, "icm": true,
	"invoke-webrequest": true, "iwr": true,
	"invoke-restmethod": true, "irm": true,
	"get-module": true, "import-module": true, "remove-module": true,
	"get-psdrive": true, "new-psdrive": true,
	"get-acl": true, "set-acl": true,
	"register-objectevent": true, "unregister-event": true,
	"clear-host": true, "clear": true,
}

// ---------------------------------------------------------------------------
// Shell-environment detection
// ---------------------------------------------------------------------------

// isPowerShellEnv reports whether the current process is running inside an
// active PowerShell session (either pwsh or powershell.exe as parent).
func isPowerShellEnv() bool {
	// PowerShell sets $PSVersionTable; its child processes inherit PSVERSIONTABLE_VERSION
	// (not standard, but we check the caller binary name as well).
	if os.Getenv("PSVersionTable") != "" || os.Getenv("PSVERSIONTABLE_VERSION") != "" {
		return true
	}
	// On Windows the parent shell is often detectable via the caller binary recorded
	// in the BAP receipt.  Here we check if the current process's parent is pwsh.
	// We approximate by checking COMSPEC + PSModulePath (PS always sets PSModulePath).
	if os.Getenv("PSModulePath") != "" {
		return true
	}
	return false
}

// shellFromEnv returns the shell binary name from $SHELL (Linux/macOS) or a
// best-guess for Windows ("powershell" or "cmd").
func shellFromEnv() string {
	if sh := os.Getenv("SHELL"); sh != "" {
		return strings.ToLower(filepath.Base(sh))
	}
	if runtime.GOOS == "windows" {
		if isPowerShellEnv() {
			return "powershell"
		}
		return "cmd"
	}
	return "sh"
}

// looksLikePowerShellScript reports whether the script string is likely a
// PowerShell script based on heuristics:
//
//   - starts with a #! that names pwsh or powershell
//   - contains a Verb-Noun pattern (e.g. Get-Item, Copy-Item, Write-Host)
//   - contains $PSVersionTable
//   - uses param(), begin { }, process { }, end { } blocks
//   - uses [CmdletBinding()] attribute
func looksLikePowerShellScript(script string) bool {
	lower := strings.ToLower(script)

	// Explicit shebang
	if strings.HasPrefix(lower, "#!/") {
		line := strings.SplitN(lower, "\n", 2)[0]
		if strings.Contains(line, "pwsh") || strings.Contains(line, "powershell") {
			return true
		}
		// Explicit bash/sh/zsh shebang → definitely NOT PowerShell
		if strings.Contains(line, "bash") || strings.Contains(line, "zsh") || strings.Contains(line, " sh") {
			return false
		}
	}

	// Strong PowerShell indicators
	if strings.Contains(lower, "$psversiontable") ||
		strings.Contains(lower, "[cmdletbinding") ||
		strings.Contains(lower, "param(") {
		return true
	}

	// Scan tokens for Verb-Noun cmdlet pattern  (e.g. Get-Item, Copy-Item)
	// We look for known cmdlet names from powershellCmdlets map.
	for _, token := range strings.Fields(script) {
		clean := strings.ToLower(strings.Trim(token, "();|&\t\r\n\"'`"))
		if powershellCmdlets[clean] {
			return true
		}
	}
	return false
}

// detectMode picks the ShellMode when Options.Mode == ShellModeAuto.
func detectMode(script string, envList []string) ShellMode {
	// ── 1. Explicit shebang wins over everything ──────────────────────────
	// A script that declares its own interpreter is authoritative.
	lower := strings.ToLower(strings.TrimSpace(script))
	if strings.HasPrefix(lower, "#!") {
		line := strings.SplitN(lower, "\n", 2)[0]
		if strings.Contains(line, "pwsh") || strings.Contains(line, "powershell") {
			return ShellModePowerShell
		}
		if strings.Contains(line, "bash") || strings.Contains(line, "zsh") || strings.Contains(line, " sh") {
			return ShellModePOSIX
		}
	}

	// ── 2. PowerShell in provided env list (e.g. from Options.Env) ───────
	for _, e := range envList {
		if strings.HasPrefix(e, "PSModulePath=") || strings.HasPrefix(e, "PSVersionTable=") {
			return ShellModePowerShell
		}
	}

	// ── 3. Script content heuristics (before OS environment check) ────────
	// Script content is a stronger signal than the ambient shell environment
	// because an agent may be running inside PowerShell but issuing POSIX scripts.
	if looksLikePowerShellScript(script) {
		return ShellModePowerShell
	}

	// ── 4. Shell environment (ambient detection) ──────────────────────────
	// Only used as a tiebreaker when the script has no strong content signal.
	sh := shellFromEnv()
	if sh == "powershell" || sh == "pwsh" {
		// Even inside a PS session, prefer POSIX for plain POSIX-looking scripts
		// (the content check above didn't match anything PS-specific).
		// Fall through to ShellModePOSIX so that `echo hello` from Claude doesn't
		// get routed to pwsh unnecessarily.
		_ = sh
	}

	return ShellModePOSIX
}

// ---------------------------------------------------------------------------
// PowerShell binary resolution
// ---------------------------------------------------------------------------

// resolvePowerShellExe returns the path to the best available PowerShell
// binary: pwsh (PowerShell 7+) is preferred over powershell.exe (PS 5.1).
// Returns "" when no PowerShell is available on the host.
func resolvePowerShellExe() string {
	// 1. PATH lookup (works on Linux, macOS, and Windows)
	// The .exe names come first: a launcher puts a powershell.cmd shim at the front of PATH.
	for _, name := range []string{"pwsh.exe", "pwsh", "powershell.exe", "powershell"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	// 2. Well-known Windows install locations (not in PATH sometimes)
	if runtime.GOOS == "windows" {
		candidates := []string{
			`C:\Program Files\PowerShell\7\pwsh.exe`,
			`C:\Program Files\PowerShell\7-preview\pwsh.exe`,
			`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		}
		for _, c := range candidates {
			if _, err := os.Stat(c); err == nil {
				return c
			}
		}
	}
	// 3. macOS Homebrew / package-manager locations
	if runtime.GOOS == "darwin" {
		candidates := []string{
			"/usr/local/bin/pwsh",
			"/opt/homebrew/bin/pwsh",
			"/opt/local/bin/pwsh",
		}
		for _, c := range candidates {
			if _, err := os.Stat(c); err == nil {
				return c
			}
		}
	}
	// 4. Linux snap / package-manager locations
	if runtime.GOOS == "linux" {
		candidates := []string{
			"/snap/bin/pwsh",
			"/usr/bin/pwsh",
			"/usr/local/bin/pwsh",
		}
		for _, c := range candidates {
			if _, err := os.Stat(c); err == nil {
				return c
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// POSIX exec-handler shims
// ---------------------------------------------------------------------------

// lookPathFunc abstracts exec.LookPath so tests can isolate PATH evaluations deterministically.
var lookPathFunc = exec.LookPath

// resolveWindowsArgs rewrites a POSIX command to its Windows cmd.exe
// equivalent when the binary is absent from PATH on Windows.
// Returns (rewrittenArgs, true) on rewrite, (original, false) otherwise.
func resolveWindowsArgs(args []string) ([]string, bool) {
	if runtime.GOOS != "windows" || len(args) == 0 {
		return args, false
	}
	cmd := strings.ToLower(filepath.Base(args[0]))
	cmd = strings.TrimSuffix(cmd, ".exe")

	// Binary already findable → no rewrite needed
	if _, err := lookPathFunc(args[0]); err == nil {
		return args, false
	}

	replacement, known := windowsAliases[cmd]
	if !known || replacement == nil {
		return args, false
	}

	rewritten := make([]string, len(replacement))
	copy(rewritten, replacement)
	rewritten = append(rewritten, args[1:]...)
	return rewritten, true
}

// reinterpretedByCmd returns the first argument that cmd.exe would read as syntax, running
// something other than the command that was checked. An argument is quoted on the way to cmd.exe
// only when it has a space or tab, and %VAR% expands even inside quotes.
func reinterpretedByCmd(args []string) (string, bool) {
	for _, arg := range args {
		if strings.ContainsAny(arg, "\"%") ||
			(strings.ContainsAny(arg, "&|<>^\r\n") && !strings.ContainsAny(arg, " \t")) {
			return arg, true
		}
	}
	return "", false
}

// resolvePowerShellCmdletArgs detects a PowerShell cmdlet token in args[0] and
// rewrites the invocation to run via pwsh.  Called only in POSIX mode when the
// host's exec.LookPath cannot find the cmdlet as a binary.
//
// Returns (rewrittenArgs, true, nil)        on successful rewrite.
// Returns (original, false, nil)            when args[0] is not a PS cmdlet.
// Returns (original, false, descriptiveErr) when PS is unavailable.
func resolvePowerShellCmdletArgs(args []string) ([]string, bool, error) {
	if len(args) == 0 {
		return args, false, nil
	}
	cmdLower := strings.ToLower(filepath.Base(args[0]))
	cmdLower = strings.TrimSuffix(cmdLower, ".exe")

	if !powershellCmdlets[cmdLower] {
		return args, false, nil
	}

	psExe := resolvePowerShellExe()
	if psExe == "" {
		return args, false, fmt.Errorf(
			"BAP BAPSH: PowerShell cmdlet %q requires pwsh to be installed "+
				"(not found in PATH or well-known locations).\n"+
				"  Linux/macOS: https://learn.microsoft.com/powershell/scripting/install/installing-powershell\n"+
				"  Windows:     winget install Microsoft.PowerShell",
			args[0],
		)
	}

	cmdStr := strings.Join(args, " ")
	rewritten := []string{psExe, "-NoProfile", "-NonInteractive", "-Command", cmdStr}
	return rewritten, true, nil
}

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

// Options configure the BAP-aware restricted shell execution.
type Options struct {
	// Mode selects the shell engine.  Zero value (ShellModeAuto) is recommended.
	Mode          ShellMode
	SessionID     string
	ClientType    string
	WorkspaceRoot string
	Stdin         io.Reader
	Stdout        io.Writer
	Stderr        io.Writer
	Env           []string
	Timeout       time.Duration
	// Authorization holds the operations the calling broker already spent a grant use on for this
	// script. Nil means bapsh authorizes every command itself.
	Authorization *authz.ExecutionAuthorization
	// Shadow, when set, runs the script in shadow (audit) mode: what enforcement would refuse is
	// recorded and run. Nothing is refused.
	Shadow *ShadowMode
	// Dir is the directory a POSIX script starts in. Empty means WorkspaceRoot.
	Dir string
	// Params are shell options and positional parameters for a POSIX script, such as "-e", "--", "a".
	Params []string
	// Guard and GuardOpen, when set, replace the in-process checks for each command a POSIX script
	// runs and each file the shell opens itself. A sandboxed bapsh uses them to have the decision
	// made outside the sandbox. A non-nil error means the operation does not happen.
	Guard     func(args []string, dir string) error
	GuardOpen func(path string, write bool, dir string) error
	// Exec, when set, is offered each command of a POSIX script first. If it reports true it has decided
	// about the command and, where allowed, run it elsewhere; code is the exit status, and a non-nil
	// error is a refusal. If it reports false, the command takes the usual path.
	Exec func(ctx context.Context, args []string, dir string, stdin io.Reader, stdout, stderr io.Writer) (handled bool, code int, err error)
}

// AuthorizeCommand makes the decision bapsh makes before running one command, for a caller that
// executes the command elsewhere. nil means it may run.
func AuthorizeCommand(args []string, dir, ws, sess, client string) error {
	if len(args) == 0 || args[0] == "" {
		return errors.New("no command")
	}
	if err := guardProtectedCommand(args, dir, ws); err != nil {
		return err
	}
	if err := guardSensitive(authz.HiddenSensitive(args, dir, ws), ws, sess, nil); err != nil {
		return err
	}
	return bapGuard(args, ws, sess, client, 0, nil, nil)
}

// AuthorizeOpen makes the decision bapsh makes before the shell opens a file itself.
func AuthorizeOpen(path string, write bool, dir, ws string) error {
	flags := os.O_RDONLY
	if write {
		flags = os.O_CREATE
	}
	if err := guardRedirection(path, flags, dir, ws); err != nil {
		return err
	}
	return guardSensitive(sensitiveRedirect(path, flags, dir, ws), ws, "", nil)
}

// floorError is a refusal no mode lets through: credential access or a change to BAP itself.
type floorError struct{ error }

// block returns err under enforcement. Shadow mode records it and returns nil, so the operation
// runs, unless it is a floor refusal.
func (o Options) block(err error) error {
	var floor floorError
	if err == nil || o.Shadow == nil || errors.As(err, &floor) {
		return err
	}
	if o.Shadow.Record != nil {
		o.Shadow.Record(err.Error())
	}
	return nil
}

// ShadowMode receives what shadow mode let through.
type ShadowMode struct {
	Record func(reason string)
	// ProtectedAllowed is set while a developer override suspends the protection of BAP's files.
	ProtectedAllowed bool
}

// review applies reviewPowerShell. Shadow mode records whatever enforcement would refuse or leave
// to the developer, and runs the script.
func (o Options) review(script, dir, ws string) error {
	err := reviewPowerShell(script, dir, ws)
	var manual *ManualRunError
	if o.Shadow != nil && errors.As(err, &manual) {
		return o.block(fmt.Errorf("BAP MANUAL RUN REQUIRED: %s", manual.Reason))
	}
	return o.block(err)
}

// ---------------------------------------------------------------------------
// Parse / ExtractCallCommands (POSIX AST helpers)
// ---------------------------------------------------------------------------

// Parse parses a shell script string into a syntax.File AST.
func Parse(script string) (*syntax.File, error) {
	p := syntax.NewParser()
	f, err := p.Parse(strings.NewReader(script), "")
	if err != nil {
		return nil, fmt.Errorf("bapsh parse error: %w", err)
	}
	return f, nil
}

// ExtractCallCommands walks the AST and returns all top-level command invocations.
func ExtractCallCommands(f *syntax.File) [][]string {
	var calls [][]string
	syntax.Walk(f, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			var cmdArgs []string
			for _, word := range call.Args {
				var sb strings.Builder
				for _, part := range word.Parts {
					if lit, ok := part.(*syntax.Lit); ok {
						sb.WriteString(lit.Value)
					} else if sval, ok := part.(*syntax.SglQuoted); ok {
						sb.WriteString(sval.Value)
					} else if dval, ok := part.(*syntax.DblQuoted); ok {
						for _, p := range dval.Parts {
							if dlit, ok := p.(*syntax.Lit); ok {
								sb.WriteString(dlit.Value)
							}
						}
					}
				}
				cmdArgs = append(cmdArgs, sb.String())
			}
			if len(cmdArgs) > 0 && cmdArgs[0] != "" {
				calls = append(calls, cmdArgs)
			}
		}
		return true
	})
	return calls
}

// ---------------------------------------------------------------------------
// BAP policy helpers (shared by both POSIX and PowerShell paths)
// ---------------------------------------------------------------------------

// guardProtectedCommand refuses a command whose arguments would modify a protected asset. It runs
// before any grant is considered: approval never covers these targets.
func guardProtectedCommand(args []string, dir, ws string) error {
	if target, found := authz.ProtectedCommandTarget(args, dir, ws); found {
		return floorError{fmt.Errorf("BAP ZERO-TRUST SECURITY VIOLATION: %q may not modify protected asset %q", args[0], target)}
	}
	return nil
}

// guardSensitive refuses a change to a sensitive file that the approved command did not name: one
// reached through a variable or after a cd. An approval the broker holds for it lets it run.
func guardSensitive(found []authz.ZSPActionCheck, ws, sess string, authorization *authz.ExecutionAuthorization) error {
	if !authz.IsZSPEnforced() {
		return nil
	}
	for _, c := range found {
		if !authorization.Covers(c, ws, sess) {
			return fmt.Errorf("BAP ZERO-TRUST SECURITY VIOLATION: %q needs approval and the command did not name it; use your edit tool, or name the file from the workspace root", c.CanonicalResource)
		}
	}
	return nil
}

func sensitiveRedirect(target string, flags int, dir, ws string) []authz.ZSPActionCheck {
	if flags&(os.O_CREATE|os.O_TRUNC|os.O_APPEND) == 0 || authz.IsStandardDevicePath(target) {
		return nil
	}
	if c, ok := authz.SensitiveRedirect(target, dir, ws); ok {
		return []authz.ZSPActionCheck{c}
	}
	return nil
}

// guardRedirection screens a file the shell opens itself (>, >>, <, $(<file), source). Those never
// reach the command guard.
func guardRedirection(target string, flags int, dir, ws string) error {
	if authz.IsStandardDevicePath(target) {
		return nil
	}
	if authz.LooksLikeCredentialPath(target) || authz.LooksLikeCredentialPath(authz.ResolveCanonicalPath(target, dir)) {
		return floorError{fmt.Errorf("BAP POLICY DENIAL: Access to credential file %q is permanently denied", target)}
	}
	if flags&(os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0 && authz.IsProtectedTarget(target, dir, ws) {
		return floorError{fmt.Errorf("BAP ZERO-TRUST SECURITY VIOLATION: redirection may not modify protected asset %q", target)}
	}
	return nil
}

// bapGuard runs credential-access, authority-path, and ZSP checks against the
// original logical command (originalArgs) and returns nil when the command is
// permitted.  On success the caller should execute using the (possibly
// platform-rewritten) execArgs.
func bapGuard(
	originalArgs []string,
	ws, sess, client string,
	timeout time.Duration,
	authorization *authz.ExecutionAuthorization,
	shadow *ShadowMode,
) error {
	cmdName := originalArgs[0]
	fullLine := strings.Join(originalArgs, " ")

	// 1. Hard-deny credential files and BAP authority paths
	for _, arg := range originalArgs {
		if authz.IsBAPAuthorityPath(arg) {
			return floorError{fmt.Errorf("BAP ZERO-TRUST SECURITY VIOLATION: Access to BAP authority/state path %q is strictly forbidden", arg)}
		}
		lower := strings.ToLower(filepath.ToSlash(arg))
		if strings.Contains(lower, ".env") ||
			strings.Contains(lower, ".aws/credentials") ||
			strings.Contains(lower, ".ssh/id_") {
			return floorError{fmt.Errorf("BAP POLICY DENIAL: Access to credential file %q is permanently denied", arg)}
		}
	}

	// Shadow mode skips the grant flow below. The floor still refuses; anything else enforcement
	// always refuses is recorded and allowed.
	if shadow != nil && shadow.Record != nil {
		if why, blocked := authz.Floor(fullLine, ws, ws, shadow.ProtectedAllowed); blocked {
			return floorError{fmt.Errorf("BAP POLICY DENIAL: %s is permanently denied", why)}
		}
		if why, blocked := authz.ShadowFloor(fullLine, ws, ws, shadow.ProtectedAllowed); blocked {
			shadow.Record(fmt.Sprintf("BAP POLICY DENIAL: %s is permanently denied", why))
		}
	}

	// 2. Read-only inspection within workspace needs no grant
	cmdArgs := ""
	if len(originalArgs) > 1 {
		cmdArgs = strings.Join(originalArgs[1:], " ")
	}
	if authz.IsLocalReadOnlyCommand(fullLine, cmdName, cmdArgs, ws) {
		return nil // permitted — no grant consumed
	}

	// 3. The broker already spent a grant use on this operation for this execution
	if authorization.Spend(originalArgs, ws, sess) {
		return nil
	}

	// 4. ZSP grant / HITL flow for mutating or high-risk commands
	zspDir := authz.ResolveZSPDir()
	zspChecks := authz.ResolveZSPCommandChecks(fullLine, cmdName, cmdArgs, "", "", ws)
	_, _, _, zspErr := authz.AuthorizeSessionCommandBatch(
		zspDir, sess, client, fullLine, ws, zspChecks, true,
		[]string{fmt.Sprintf("broker:%d", os.Getpid())},
		"bapsh",
	)
	if zspErr == nil {
		return nil // grant obtained
	}
	if shadow != nil {
		shadow.Record(fmt.Sprintf("%q: %s", fullLine, authz.ShadowVerdict(zspDir, sess, client, ws, zspChecks, zspErr)))
		return nil
	}
	if errors.Is(zspErr, authz.ErrHandoff) {
		return authz.HandOverError(fullLine)
	}

	// Load permission policy for decision routing
	var policy *authz.PermissionPolicy
	if _, _, _, secret, sErr := authz.EnsureSessionPrincipal(zspDir, sess, client); sErr == nil {
		policy, _ = authz.LoadPermissionPolicy(zspDir, secret)
	}
	if policy == nil {
		policy, _ = authz.DefaultPermissionPolicy()
	}

	if policy != nil {
		reqActions, reqResources, decision := authz.EvaluateApprovalScope(policy, zspChecks, ws, sess)
		if len(decision.Denied) > 0 {
			return fmt.Errorf("BAP POLICY DENIAL: Action(s) %s permanently denied by enterprise policy",
				authz.FormatPairs(decision.Denied))
		}
		if authz.RaisesApprovalRequest(policy, zspChecks, reqResources, decision, zspErr) {
			p, rErr := authz.RaisePendingApproval(zspDir, authz.PendingApproval{
				SessionID:           sess,
				RequestingSessionID: sess,
				ClientType:          client,
				Mission:             "TASK_EXECUTION",
				Goal:                fullLine,
				Command:             fullLine,
				Workspace:           ws,
				Shell:               "bapsh",
				Actions:             reqActions,
				Resources:           reqResources,
				MaxUses:             1,
				TTLSeconds:          300,
				Reason:              authz.ApprovalRefusalReason(decision, authz.SummarizeZSPActions(zspChecks), zspErr),
			})
			if rErr == nil && p != nil {
				return &noticeError{authz.ApprovalNoticeFor(p, "Action(s) require verified human approval.", "retry once approved."), zspErr}
			}
			return fmt.Errorf("HUMAN APPROVAL REQUIRED: the action requires interactive human approval, but no request could be recorded: %w", zspErr)
		}
	}
	return fmt.Errorf("ZeroStandingPrivilegeViolation: %w", zspErr)
}

// ---------------------------------------------------------------------------
// Run — main entry point
// ---------------------------------------------------------------------------

// Run executes a shell script string within a BAP-governed restricted interpreter.
//
// Shell engine selection (opts.Mode):
//   - ShellModeAuto       → auto-detect from environment and script content
//   - ShellModePOSIX      → mvdan.cc/sh/v3 (bash/sh/zsh-compatible)
//   - ShellModePowerShell → pwsh / powershell.exe
func Run(ctx context.Context, script string, opts Options) error {
	ws := opts.WorkspaceRoot
	if ws == "" {
		ws = authz.GetWorkspaceRoot()
	}
	sess := opts.SessionID
	if sess == "" {
		sess = "sess-bapsh-interactive"
	}
	client := opts.ClientType
	if client == "" {
		client = "agent"
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}

	envList := opts.Env
	if len(envList) == 0 {
		envList = os.Environ()
	}

	// Mark children as brokered, as the sandbox does. Each command is checked here, so a launcher's
	// PATH shim must run the real program instead of starting a second bapedge.
	envList = append(envList[:len(envList):len(envList)], "BAP_IN_BROKER=1")

	// Resolve the shell mode
	mode := opts.Mode
	if mode == ShellModeAuto {
		mode = detectMode(script, envList)
	}

	switch mode {
	case ShellModePowerShell:
		return runPowerShell(ctx, script, opts, ws, sess, client, timeout, envList)
	default:
		return runPOSIX(ctx, script, opts, ws, sess, client, timeout, envList)
	}
}

// ---------------------------------------------------------------------------
// runPOSIX — mvdan.cc/sh/v3 path (bash / sh / zsh)
// ---------------------------------------------------------------------------

func runPOSIX(
	ctx context.Context,
	script string,
	opts Options,
	ws, sess, client string,
	timeout time.Duration,
	envList []string,
) error {
	f, err := Parse(script)
	if err != nil {
		return err
	}

	subCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// The first refusal is returned from Run even when a pipeline or subshell swallows it.
	var refusalMu sync.Mutex // pipeline stages run concurrently
	var refusal error
	refuse := func(err error) error {
		refusalMu.Lock()
		defer refusalMu.Unlock()
		if refusal == nil {
			refusal = err
		}
		return err
	}

	openHandler := func(hCtx context.Context, path string, flags int, perm os.FileMode) (io.ReadWriteCloser, error) {
		if opts.GuardOpen != nil {
			if !authz.IsStandardDevicePath(path) {
				write := flags&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0
				if err := opts.GuardOpen(path, write, interp.HandlerCtx(hCtx).Dir); err != nil {
					return nil, refuse(err)
				}
			}
		} else if err := opts.block(guardRedirection(path, flags, interp.HandlerCtx(hCtx).Dir, ws)); err != nil {
			return nil, refuse(err)
		} else if err := opts.block(guardSensitive(sensitiveRedirect(path, flags, interp.HandlerCtx(hCtx).Dir, ws), ws, sess, opts.Authorization)); err != nil {
			return nil, refuse(err)
		}
		f, err := interp.DefaultOpenHandler()(hCtx, path, flags, perm)
		if err != nil {
			return nil, err
		}
		// Hide *os.File.Fd() for regular files so mvdan.cc/sh's cancelreader does not
		// block in kqueue EVFILT_READ at EOF on macOS when a file lacks a trailing newline.
		if osFile, ok := f.(*os.File); ok {
			if info, statErr := osFile.Stat(); statErr == nil && info.Mode().IsRegular() {
				return struct{ io.ReadWriteCloser }{osFile}, nil
			}
		}
		return f, nil
	}

	execHandler := func(hCtx context.Context, args []string) error {
		if len(args) == 0 {
			return nil
		}

		if opts.Exec != nil {
			hc := interp.HandlerCtx(hCtx)
			handled, code, err := opts.Exec(hCtx, args, hc.Dir, hc.Stdin, hc.Stdout, hc.Stderr)
			if handled {
				if err != nil {
					return refuse(err)
				}
				if code != 0 {
					return interp.NewExitStatus(uint8(code))
				}
				return nil
			}
		}

		if opts.Guard != nil {
			if err := opts.Guard(args, interp.HandlerCtx(hCtx).Dir); err != nil {
				return refuse(err)
			}
			return interp.DefaultExecHandler(timeout)(hCtx, args)
		}

		// originalArgs = what the script wrote ("ls", "Copy-Item", …)
		// Used for BAP policy classification so the authz layer sees semantic
		// intent, not the platform shim (cmd.exe /d /s /c dir).
		originalArgs := args

		// ── Platform-specific execution-path resolution ──────────────────
		//
		// Priority:
		//  1. Windows POSIX alias shim (ls→cmd /c dir, cat→cmd /c type, …)
		//  2. PowerShell cmdlet delegation (Copy-Item, Get-Content, …)
		//     Works on any OS where pwsh is installed.

		if rewritten, ok := resolveWindowsArgs(args); ok {
			// Windows POSIX alias: exec via cmd.exe shim
			if arg, unsafe := reinterpretedByCmd(args[1:]); unsafe {
				// Shadow mode records it and runs the program as written, without the cmd.exe shim.
				if err := opts.block(fmt.Errorf("BAP ZERO-TRUST SECURITY VIOLATION: cmd.exe would reinterpret argument %q of %q", arg, args[0])); err != nil {
					return refuse(err)
				}
			} else {
				args = rewritten
			}
		} else if rewritten, ok, psErr := resolvePowerShellCmdletArgs(args); psErr != nil {
			// PowerShell cmdlet detected but pwsh is not installed
			return psErr
		} else if ok {
			// PowerShell cmdlet: delegate to pwsh -Command "…", which reads the line again
			if err := opts.review(strings.Join(originalArgs, " "), interp.HandlerCtx(hCtx).Dir, ws); err != nil {
				return refuse(err)
			}
			args = rewritten
		}

		// ── BAP policy guard (always against originalArgs) ────────────────
		if err := opts.block(guardProtectedCommand(originalArgs, interp.HandlerCtx(hCtx).Dir, ws)); err != nil {
			return refuse(err)
		}
		if err := opts.block(guardSensitive(authz.HiddenSensitive(originalArgs, interp.HandlerCtx(hCtx).Dir, ws), ws, sess, opts.Authorization)); err != nil {
			return refuse(err)
		}
		// nil means permitted (or, in shadow mode, recorded). Non-nil means denied or needs approval.
		if err := opts.block(bapGuard(originalArgs, ws, sess, client, timeout, opts.Authorization, opts.Shadow)); err != nil {
			// A handover must reach the caller even from a pipeline or subshell.
			if errors.Is(err, authz.ErrHandoff) {
				return refuse(err)
			}
			return err
		}

		return interp.DefaultExecHandler(timeout)(hCtx, args)
	}

	var runnerOpts []interp.RunnerOption
	runnerOpts = append(runnerOpts, interp.ExecHandler(execHandler))
	runnerOpts = append(runnerOpts, interp.OpenHandler(openHandler))
	dir := opts.Dir
	if dir == "" {
		dir = ws
	}
	runnerOpts = append(runnerOpts, interp.Dir(dir))
	if len(opts.Params) > 0 {
		runnerOpts = append(runnerOpts, interp.Params(opts.Params...))
	}
	runnerOpts = append(runnerOpts, interp.StdIO(opts.Stdin, opts.Stdout, opts.Stderr))
	runnerOpts = append(runnerOpts, interp.Env(expand.ListEnviron(envList...)))

	runner, err := interp.New(runnerOpts...)
	if err != nil {
		return fmt.Errorf("bapsh init error: %w", err)
	}
	runErr := runner.Run(subCtx, f)
	refusalMu.Lock()
	defer refusalMu.Unlock()
	if refusal != nil {
		return refusal
	}
	return runErr
}

// ---------------------------------------------------------------------------
// runPowerShell — pwsh / powershell.exe path
// ---------------------------------------------------------------------------

// runPowerShell executes the script via pwsh, applying BAP policy per
// statement before invoking the subprocess.
//
// Because PowerShell scripts cannot be AST-walked by mvdan.cc/sh/v3, we apply
// a statement-level pre-check by splitting on semicolons and newlines and
// running bapGuard on each apparent command before handing the whole script to
// pwsh.  This is a best-effort pre-flight: a fully policy-compliant script
// that generates no pre-flight violations is then executed atomically by pwsh.
func runPowerShell(
	ctx context.Context,
	script string,
	opts Options,
	ws, sess, client string,
	timeout time.Duration,
	envList []string,
) error {
	psExe := resolvePowerShellExe()
	if psExe == "" {
		return fmt.Errorf(
			"BAP BAPSH: ShellModePowerShell requested but pwsh/powershell is not installed.\n" +
				"  Linux/macOS: https://learn.microsoft.com/powershell/scripting/install/installing-powershell\n" +
				"  Windows:     winget install Microsoft.PowerShell",
		)
	}

	// Refuse protected targets, and leave changes that cannot be verified to the developer,
	// before any grant is spent.
	if err := opts.review(script, ws, ws); err != nil {
		return err
	}

	// ── Pre-flight BAP policy check per logical statement ─────────────────
	// Split the script into logical lines and check each one before execution.
	// This is intentionally conservative: if any line is denied, the entire
	// script is blocked (consistent with the POSIX per-command AST check).
	for _, rawLine := range splitPowerShellStatements(script) {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		tokens := tokenizePowerShellLine(line)
		if len(tokens) == 0 {
			continue
		}
		if err := opts.block(bapGuard(tokens, ws, sess, client, timeout, opts.Authorization, opts.Shadow)); err != nil {
			return err
		}
	}

	// ── Execute via pwsh ──────────────────────────────────────────────────
	subCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := []string{"-NoProfile", "-NonInteractive", "-Command", script}
	cmd := exec.CommandContext(subCtx, psExe, args...)
	cmd.Dir = ws
	cmd.Env = envList
	cmd.Stdin = opts.Stdin
	cmd.Stdout = opts.Stdout

	// Capture stderr so we can surface it cleanly
	var stderrBuf bytes.Buffer
	if opts.Stderr != nil {
		cmd.Stderr = io.MultiWriter(opts.Stderr, &stderrBuf)
	} else {
		cmd.Stderr = &stderrBuf
	}

	if err := cmd.Run(); err != nil {
		if stderrBuf.Len() > 0 {
			return fmt.Errorf("bapsh[pwsh]: %w\nstderr: %s", err, strings.TrimSpace(stderrBuf.String()))
		}
		return fmt.Errorf("bapsh[pwsh]: %w", err)
	}
	return nil
}

// splitPowerShellStatements splits a PowerShell script into individual
// statements for pre-flight BAP checking.  It splits on newlines and
// semicolons while respecting quoted strings and here-strings.
func splitPowerShellStatements(script string) []string {
	var stmts []string
	var cur strings.Builder
	inSingle := false
	inDouble := false

	for i := 0; i < len(script); i++ {
		ch := script[i]
		switch {
		case ch == '\'' && !inDouble:
			inSingle = !inSingle
			cur.WriteByte(ch)
		case ch == '"' && !inSingle:
			inDouble = !inDouble
			cur.WriteByte(ch)
		case (ch == '\n' || ch == ';') && !inSingle && !inDouble:
			stmts = append(stmts, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		stmts = append(stmts, cur.String())
	}
	return stmts
}

// tokenizePowerShellLine splits a single PowerShell statement into tokens,
// stripping simple quoting so that bapGuard receives the logical command name
// and arguments (e.g. ["Copy-Item", "src.txt", "dst.txt"]).
func tokenizePowerShellLine(line string) []string {
	// Strip pipeline continuation — take only the first command segment
	// so that "Get-Content foo.txt | Select-String bar" is classified as
	// ["Get-Content", "foo.txt"] (the read side that determines grant need).
	if idx := strings.Index(line, " | "); idx >= 0 {
		line = line[:idx]
	}
	var tokens []string
	var cur strings.Builder
	inQ := false
	qCh := byte(0)

	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch {
		case !inQ && (ch == '\'' || ch == '"'):
			inQ = true
			qCh = ch
		case inQ && ch == qCh:
			inQ = false
		case !inQ && (ch == ' ' || ch == '\t'):
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}
