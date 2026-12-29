package main

// Managed hook: the PreToolUse hook that an administrator installs for every user of a machine
// (`interceptor managed-hook --client claude|codex|copilot`).
//
// The ordinary hook is built for a developer who wants BAP, so it can be switched off from the
// environment, finds its broker by searching, and honours dev-override. None of that may be true
// when the person at the keyboard is the one being governed. This path therefore:
//
//   - takes its configuration only from managed-hook.json next to its own executable, which the
//     installer places in an administrator-owned directory;
//   - runs bapedge only from the absolute path in that file;
//   - removes every BAP_* and LTD_* variable before asking bapedge, and reads none itself;
//   - denies on any error, panic, unreadable input or timeout;
//   - rewrites Claude and Codex shell calls so the command is run by `bapedge exec --shell bapsh`
//     (through `interceptor managed-exec`, which applies the same rules as above). That is the
//     only case in which it answers "allow", and the broker then decides about the command.
//     Copilot shell calls are checked and left to run in Copilot's own shell;
//   - for every other call it denies or says nothing, so the client's own permission prompts
//     still apply.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	managedHookCommand        = "managed-hook"
	managedHookConfigName     = "managed-hook.json"
	managedDefaultTimeout     = 25 * time.Second
	managedMaxTimeout         = 50 * time.Second // below the timeout the installer gives each client
	managedMaxPayload         = 16 << 20
	managedMaxTargetsPerPatch = 200
)

type managedHookConfig struct {
	// Bapedge is the absolute path of the policy engine. Required.
	Bapedge string `json:"bapedge"`
	// Policy is the absolute path of the administrator's Cedar policy. Required: without it
	// bapedge reads policy.cedar from the project folder, which the governed user writes.
	Policy string `json:"policy"`
	// ProgramData pins %ProgramData%, which is where bapedge looks for its locked configuration
	// on Windows. Without it a user could point the variable at a folder with no lock in it.
	ProgramData string `json:"program_data,omitempty"`
	// TimeoutSeconds bounds one decision. Some clients let a call through when a hook times out,
	// so the hook must give up, and deny, before the client does.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
}

// managedCall is a tool call reduced to what a decision needs.
type managedCall struct {
	event     string
	sessionID string
	cwd       string
	tool      string
	toolUseID string
	input     map[string]any
	rawInput  []byte
}

// managedCheck is one question for bapedge.
type managedCheck struct {
	shell   string // set for commands
	command string
	tool    string // set for everything else
	target  string
	// argumentCommand is a connector's command argument; bapedge applies only unconditional refusals to it.
	argumentCommand string
}

type managedRunner func(ctx context.Context, path string, args []string, dir string, env []string) ([]byte, error)

func runManagedBapedge(ctx context.Context, path string, args []string, dir string, env []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.WaitDelay = 2 * time.Second
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	return out.Bytes(), err
}

// runManagedHookMain is the whole process. It always exits 0 with a decision on stdout: every
// supported client reads a deny from there, and some ignore stdout on other exit codes.
func runManagedHookMain(args []string) {
	client := managedClientArg(args)
	configDir := ""
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		configDir = filepath.Dir(exe)
	}
	os.Stdout.Write(managedDecide(client, configDir, os.Stdin, os.Environ(), runManagedBapedge))
	os.Exit(0)
}

func managedArg(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func managedClientArg(args []string) string {
	return strings.ToLower(strings.TrimSpace(managedArg(args, "--client")))
}

func managedSource(client string) string {
	if client == "claude" {
		return "claude-code"
	}
	return client
}

func managedSelfPath(configDir string) string {
	name := "interceptor"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(configDir, name)
}

// managedRewrite answers a shell call with the same call, run through the broker. The command and
// the session id travel as base64, so nothing in them is read by the client's shell.
func managedRewrite(client, configDir string, call managedCall, c managedCheck) []byte {
	self := managedSelfPath(configDir)
	if info, err := os.Stat(self); err != nil || info.IsDir() || strings.ContainsAny(self, "'\n\r") {
		return managedDeny(client, "BAP cannot find its own program to run this command through. The call was not run.")
	}
	lower := strings.ToLower(call.tool)

	hint, invoke := "bash", "'"+filepath.ToSlash(self)+"'"
	switch {
	case c.shell == "cmd":
		return managedDeny(client, "BAP does not support rewriting cmd.exe tool calls. Use Bash or PowerShell.")
	case c.shell == "powershell", client == "codex" && runtime.GOOS == "windows" && lower != "powershell":
		hint, invoke = "pwsh", "& '"+self+"'"
	}
	b64 := base64.StdEncoding.EncodeToString
	input := make(map[string]any, len(call.input))
	for k, v := range call.input {
		input[k] = v
	}
	key := "command"
	for _, k := range []string{"command", "cmd", "script", "input"} {
		if s, ok := call.input[k].(string); ok && strings.TrimSpace(s) != "" {
			key = k
			break
		}
	}
	input[key] = fmt.Sprintf("%s managed-exec --client %s --shell-hint %s --session-b64 %s --cmd-b64 %s",
		invoke, client, hint, b64([]byte(call.sessionID)), b64([]byte(c.command)))
	data, err := json.Marshal(map[string]any{"hookSpecificOutput": map[string]any{
		"hookEventName":            "PreToolUse",
		"permissionDecision":       "allow",
		"permissionDecisionReason": "BAP runs this command through its execution broker.",
		"updatedInput":             input,
	}})
	if err != nil {
		return managedDeny(client, "BAP could not prepare this command. The call was not run.")
	}
	return append(data, '\n')
}

// managedExecArgs is the bapedge invocation behind a rewritten shell call.
func managedExecArgs(args []string, cfg managedHookConfig) ([]string, error) {
	client, hint := managedClientArg(args), managedArg(args, "--shell-hint")
	if client != "claude" && client != "codex" {
		return nil, errors.New("unsupported --client")
	}
	if hint != "bash" && hint != "pwsh" {
		return nil, errors.New("unsupported --shell-hint")
	}
	session, err := base64.StdEncoding.DecodeString(managedArg(args, "--session-b64"))
	if err != nil || len(session) == 0 {
		return nil, errors.New("unreadable session id")
	}
	command := managedArg(args, "--cmd-b64")
	if decoded, err := base64.StdEncoding.DecodeString(command); err != nil || len(bytes.TrimSpace(decoded)) == 0 {
		return nil, errors.New("unreadable command")
	}
	return []string{"exec", "--raw", "--shell", "bapsh", "--shell-hint", hint,
		"--mode", "enforce", "--policy", cfg.Policy,
		"--source", managedSource(client), "--session-id", string(session), "--cmd-b64", command}, nil
}

// runManagedExecMain runs one rewritten shell call and exits with the broker's exit code.
func runManagedExecMain(args []string) {
	fail := func(err error) {
		fmt.Fprintf(os.Stderr, "BAP: %v. The command was not run.\n", err)
		os.Exit(126)
	}
	exe, err := os.Executable()
	if err != nil {
		fail(err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	cfg, err := loadManagedHookConfig(filepath.Dir(exe))
	if err != nil {
		fail(err)
	}
	brokerArgs, err := managedExecArgs(args, cfg)
	if err != nil {
		fail(err)
	}
	cmd := exec.Command(cfg.Bapedge, brokerArgs...)
	cmd.Env = managedEnv(os.Environ(), cfg)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() > 0 {
			os.Exit(exitErr.ExitCode())
		}
		fail(err)
	}
	os.Exit(0)
}

// managedDecide returns what the hook prints.
func managedDecide(client, configDir string, stdin io.Reader, environ []string, run managedRunner) (out []byte) {
	defer func() {
		if r := recover(); r != nil {
			out = managedDeny(client, fmt.Sprintf("BAP managed hook failed (%v). The call was not run.", r))
		}
	}()

	switch client {
	case "claude", "codex", "copilot":
	default:
		return managedDeny(client, "BAP managed hook was started without a supported --client. The call was not run.")
	}
	cfg, err := loadManagedHookConfig(configDir)
	if err != nil {
		return managedDeny(client, "BAP managed hook is not configured: "+err.Error()+". The call was not run.")
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, managedMaxPayload+1))
	if err != nil || len(raw) == 0 || len(raw) > managedMaxPayload {
		return managedDeny(client, "BAP could not read this tool call. The call was not run.")
	}
	call, err := parseManagedCall(raw)
	if err != nil {
		return managedDeny(client, "BAP could not read this tool call: "+err.Error()+". The call was not run.")
	}
	if call.event != "" && !strings.EqualFold(call.event, "PreToolUse") {
		return managedNoDecision(client) // the installer registers this hook for PreToolUse only
	}
	checks, err := managedChecks(call)
	if err != nil {
		return managedDeny(client, "BAP refused this tool call: "+err.Error())
	}

	// The broker decides about a rewritten command, so it is not checked (or spent) here as well.
	if client != "copilot" && len(checks) == 1 && checks[0].shell != "" {
		return managedRewrite(client, configDir, call, checks[0])
	}

	timeout := managedDefaultTimeout
	if cfg.TimeoutSeconds > 0 {
		timeout = time.Duration(cfg.TimeoutSeconds) * time.Second
	}
	if timeout > managedMaxTimeout {
		timeout = managedMaxTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	source := managedSource(client)
	env := managedEnv(environ, cfg)
	for i, c := range checks {
		args := []string{"check", "--json", "--consume", "--mode", "enforce", "--policy", cfg.Policy, "--reporting-layer", "hook",
			"--source", source, "--session-id", call.sessionID}
		if c.shell != "" {
			args = append(args, "--shell", c.shell, "--cmd-b64", base64.StdEncoding.EncodeToString([]byte(c.command)))
		} else {
			args = append(args, "--tool", c.tool)
			if c.argumentCommand != "" {
				args = append(args, "--argument-command", c.argumentCommand)
			}
			if c.target != "" {
				args = append(args, "--target", c.target)
			}
			if call.toolUseID != "" {
				id := call.toolUseID
				if len(checks) > 1 {
					id = fmt.Sprintf("%s.%d", id, i)
				}
				digest := sha256.Sum256(call.rawInput)
				args = append(args, "--tool-use-id", id, "--tool-input-sha256", fmt.Sprintf("%x", digest[:]))
			}
		}
		stdout, runErr := run(ctx, cfg.Bapedge, args, call.cwd, env)
		if ctx.Err() != nil {
			return managedDeny(client, fmt.Sprintf("BAP did not reach a decision within %s. The call was not run.", timeout))
		}
		resp, parseErr := parseManagedVerdict(stdout)
		if parseErr != nil {
			return managedDeny(client, "BAP policy engine gave no readable decision. The call was not run.")
		}
		if !resp.Allowed {
			reason := strings.TrimSpace(resp.Reason)
			if reason == "" {
				reason = "denied by BAP policy"
			}
			if s := strings.TrimSpace(resp.Suggestion); s != "" {
				reason = agentMessage(reason, s)
			}
			return managedDeny(client, reason)
		}
		if runErr != nil {
			return managedDeny(client, "BAP policy engine exited with an error. The call was not run.")
		}
	}
	return managedNoDecision(client)
}

type managedVerdict struct {
	Allowed    bool   `json:"allowed"`
	Reason     string `json:"reason"`
	Suggestion string `json:"suggestion"`
}

func parseManagedVerdict(stdout []byte) (managedVerdict, error) {
	var probe map[string]json.RawMessage
	var v managedVerdict
	trimmed := bytes.TrimSpace(stdout)
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return v, err
	}
	if _, ok := probe["allowed"]; !ok {
		return v, errors.New("no verdict")
	}
	return v, json.Unmarshal(trimmed, &v)
}

func loadManagedHookConfig(dir string) (managedHookConfig, error) {
	var cfg managedHookConfig
	if dir == "" {
		return cfg, errors.New("cannot locate the hook's own directory")
	}
	data, err := os.ReadFile(filepath.Join(dir, managedHookConfigName))
	if err != nil {
		return cfg, fmt.Errorf("cannot read %s", managedHookConfigName)
	}
	if err := json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &cfg); err != nil {
		return cfg, fmt.Errorf("%s is not valid JSON", managedHookConfigName)
	}
	if !filepath.IsAbs(cfg.Bapedge) {
		return cfg, fmt.Errorf("%s must give bapedge as an absolute path", managedHookConfigName)
	}
	if info, err := os.Stat(cfg.Bapedge); err != nil || info.IsDir() {
		return cfg, fmt.Errorf("bapedge is missing at %s", cfg.Bapedge)
	}
	if !filepath.IsAbs(cfg.Policy) {
		return cfg, fmt.Errorf("%s must give policy as an absolute path", managedHookConfigName)
	}
	if info, err := os.Stat(cfg.Policy); err != nil || info.IsDir() {
		return cfg, fmt.Errorf("the policy is missing at %s", cfg.Policy)
	}
	return cfg, nil
}

// managedEnv is the caller's environment without anything that configures BAP.
func managedEnv(environ []string, cfg managedHookConfig) []string {
	out := make([]string, 0, len(environ)+2)
	for _, kv := range environ {
		key, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "BAP_") || strings.HasPrefix(upper, "LTD_") {
			continue
		}
		if cfg.ProgramData != "" && upper == "PROGRAMDATA" {
			continue
		}
		out = append(out, kv)
	}
	if cfg.ProgramData != "" {
		out = append(out, "ProgramData="+cfg.ProgramData)
	}
	// Strict tier: in the default tier a command that no policy rule permits is allowed.
	return append(out, "BAP_ENVIRONMENT=production", "BAP_TIER=2")
}

func parseManagedCall(raw []byte) (managedCall, error) {
	var call managedCall
	var p map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))), &p); err != nil {
		return call, errors.New("invalid JSON")
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			var s string
			if v, ok := p[k]; ok && json.Unmarshal(v, &s) == nil && s != "" {
				return s
			}
		}
		return ""
	}
	call.event = str("hook_event_name", "hookEventName")
	call.sessionID = str("session_id", "sessionId")
	call.cwd = str("cwd")
	call.tool = str("tool_name", "toolName")
	call.toolUseID = str("tool_use_id", "toolUseId", "toolCallId")

	for _, k := range []string{"tool_input", "toolArgs"} {
		v, ok := p[k]
		if !ok {
			continue
		}
		body := []byte(v)
		var encoded string // Copilot sends the arguments as a JSON document inside a string
		if json.Unmarshal(v, &encoded) == nil {
			body = []byte(encoded)
		}
		call.rawInput = body
		if len(bytes.TrimSpace(body)) > 0 && json.Unmarshal(body, &call.input) != nil {
			var text string
			if json.Unmarshal(body, &text) != nil {
				text = string(body)
			}
			call.input = map[string]any{"input": text} // free-form tools, such as apply_patch
		}
		break
	}
	if call.event != "" && !strings.EqualFold(call.event, "PreToolUse") {
		return call, nil
	}
	if call.tool == "" {
		return call, errors.New("no tool name")
	}
	if call.sessionID == "" {
		return call, errors.New("no session id")
	}
	if !filepath.IsAbs(call.cwd) {
		return call, errors.New("no working directory")
	}
	if info, err := os.Stat(call.cwd); err != nil || !info.IsDir() {
		return call, errors.New("the working directory does not exist")
	}
	return call, nil
}

func managedShell(tool string) string {
	switch strings.ToLower(tool) {
	case "powershell", "pwsh":
		return "powershell"
	case "cmd":
		return "cmd"
	case "bash", "shell", "sh", "zsh", "exec_command", "local_shell":
		if runtime.GOOS == "windows" {
			return "auto"
		}
		return "bash"
	}
	return ""
}

// File tools of the three clients, under the names bapedge's policy knows.
var managedFileTools = map[string]string{
	"read": "Read", "view": "Read",
	"write": "Write", "create": "Write",
	"edit": "Edit", "multiedit": "Edit", "notebookedit": "Edit", "str_replace": "Edit", "str_replace_editor": "Edit", "str_replace_based_edit_tool": "Edit",
	"glob": "Glob", "grep": "Grep", "ls": "LS",
}

func managedChecks(call managedCall) ([]managedCheck, error) {
	text := func(keys ...string) string {
		for _, k := range keys {
			if s, ok := call.input[k].(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
		return ""
	}
	lower := strings.ToLower(call.tool)

	if isConnectorTool(call.tool) {
		if credential := credentialArgument(call.input); credential != "" {
			return nil, fmt.Errorf("an argument names a credential file: %q", credential)
		}
		return []managedCheck{{tool: call.tool, argumentCommand: text("command")}}, nil
	}

	if shell := managedShell(call.tool); shell != "" {
		command := text("command", "cmd", "script", "input")
		if command == "" {
			return nil, errors.New("a shell call without a readable command cannot be checked")
		}
		return []managedCheck{{shell: shell, command: command}}, nil
	}

	if lower == "apply_patch" {
		paths := patchTargets(text("command", "input", "patch"))
		if len(paths) == 0 {
			return nil, errors.New("this patch does not name the files it changes")
		}
		if len(paths) > managedMaxTargetsPerPatch {
			return nil, errors.New("this patch changes too many files to check in one call")
		}
		checks := make([]managedCheck, 0, len(paths))
		for _, p := range paths {
			checks = append(checks, managedCheck{tool: "Write", target: inFolder(call.cwd, p)})
		}
		return checks, nil
	}

	if canonical, ok := managedFileTools[lower]; ok {
		if lower == "str_replace_editor" || lower == "str_replace_based_edit_tool" {
			switch text("command") {
			case "view":
				canonical = "Read"
			case "create":
				canonical = "Write"
			}
		}
		target := text("file_path", "notebook_path", "path", "filePath")
		if target == "" && (canonical == "Write" || canonical == "Edit" || canonical == "Read") {
			return nil, errors.New("this file operation does not name its file")
		}
		return []managedCheck{{tool: canonical, target: inFolder(call.cwd, target)}}, nil
	}

	// Everything else is put to policy under its own name, after its arguments are scanned.
	if credential := credentialArgument(call.input); credential != "" {
		return nil, fmt.Errorf("an argument names a credential file: %q", credential)
	}
	return []managedCheck{{tool: call.tool, target: text("url")}}, nil
}

// inFolder resolves a relative target from the folder the call was made in, which is where the client
// writes it; bapedge would otherwise read it from the workspace root.
func inFolder(folder, target string) string {
	// "/x" and "\x" are rooted but not "absolute" on Windows; joining them would move them inside folder.
	if target == "" || filepath.IsAbs(target) || filepath.VolumeName(target) != "" || strings.ContainsRune(`/\~`, rune(target[0])) {
		return target
	}
	return filepath.Join(folder, target)
}

func patchTargets(patch string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(patch, "\n") {
		line = strings.TrimSpace(line)
		for _, prefix := range []string{"*** Add File:", "*** Update File:", "*** Delete File:", "*** Move to:"} {
			if rest, ok := strings.CutPrefix(line, prefix); ok {
				if path := strings.TrimSpace(rest); path != "" && !seen[path] {
					seen[path] = true
					out = append(out, path)
				}
			}
		}
	}
	return out
}

func managedDeny(client, reason string) []byte {
	var body any
	if client == "copilot" {
		body = map[string]any{"permissionDecision": "deny", "permissionDecisionReason": reason}
	} else {
		body = map[string]any{"hookSpecificOutput": map[string]any{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       "deny",
			"permissionDecisionReason": reason,
		}}
	}
	data, _ := json.Marshal(body)
	return append(data, '\n')
}

func managedNoDecision(client string) []byte {
	if client == "copilot" {
		return []byte("{}\n")
	}
	return nil
}
