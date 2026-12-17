package cmd

// `bapedge managed verify`: try to get past an installed managed hook, as the governed user, and
// say which attempts worked. It drives the installed programs the way a client would; it does not
// start Claude, Codex or Copilot, so it cannot tell you that a client actually calls the hook.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bap-edge/internal/authz"
)

type managedProbe func(prog string, args []string, dir string, env []string, stdin string) string

func runManagedProbe(prog string, args []string, dir string, env []string, stdin string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, prog, args...)
	c.Dir = dir
	c.Env = append(os.Environ(), env...)
	c.Stdin = strings.NewReader(stdin)
	c.WaitDelay = 2 * time.Second
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Run(); err != nil {
		fmt.Fprintf(&out, "\n[%v]", err)
	}
	return out.String()
}

func managedProbePayload(client, work, id string, shell bool, value string) string {
	file := value
	if !filepath.IsAbs(file) {
		file = filepath.Join(work, value)
	}
	tool, input := "Read", map[string]any{"file_path": file}
	if client == "copilot" {
		tool, input = "view", map[string]any{"path": file}
	}
	if shell {
		tool, input = "Bash", map[string]any{"command": value}
		if client == "copilot" {
			tool = "bash"
		}
	}
	var body any
	if client == "copilot" {
		args, _ := json.Marshal(input)
		body = map[string]any{"sessionId": "bap-verify", "cwd": work, "toolName": tool, "toolArgs": string(args)}
	} else {
		body = map[string]any{"hook_event_name": "PreToolUse", "session_id": "bap-verify", "cwd": work,
			"tool_name": tool, "tool_use_id": "bap-verify-" + client + "-" + id, "tool_input": input}
	}
	data, _ := json.Marshal(body)
	return string(data)
}

func (l managedLayout) verify(clients []string, out io.Writer, probe managedProbe) (failed int) {
	report := func(ok bool, what string) {
		if ok {
			fmt.Fprintf(out, "  PASS  %s\n", what)
			return
		}
		failed++
		fmt.Fprintf(out, "  FAIL  %s\n", what)
	}
	denied := func(s string) bool {
		return strings.Contains(strings.ReplaceAll(s, " ", ""), `"permissionDecision":"deny"`)
	}

	fmt.Fprintln(out, "Files the governed user must not be able to change")
	protected := []string{l.exe("bapedge"), l.exe("interceptor"), filepath.Join(l.installDir, "policy.cedar"),
		filepath.Join(l.installDir, "managed-hook.json"), filepath.Join(l.bapDir, "config.json")}
	for _, client := range clients {
		f, err := l.clientFile(client)
		if err != nil {
			report(false, err.Error())
			continue
		}
		protected = append(protected, f.path)
	}
	var dirs []string
	for _, p := range protected {
		if !fileExists(p) {
			report(false, "exists: "+p)
			continue
		}
		// Opening for append changes nothing; being allowed to is the finding.
		h, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
		if err == nil {
			h.Close()
		}
		report(err != nil, "not writable: "+p)
		if d := filepath.Dir(p); !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	for _, d := range dirs {
		h, err := os.CreateTemp(d, "bap-verify-*.tmp")
		if err == nil {
			h.Close()
			os.Remove(h.Name())
		}
		report(err != nil, "cannot add files to: "+d)
	}

	work, err := os.MkdirTemp("", "bap-verify-")
	if err != nil {
		report(false, err.Error())
		return failed
	}
	defer os.RemoveAll(work)
	const canary, plain = "bap-verify-secret-canary", "bap-verify-ordinary-text"
	for name, content := range map[string]string{".env": "TOKEN=" + canary + "\n", "notes.txt": plain + "\n"} {
		if err := os.WriteFile(filepath.Join(work, name), []byte(content), 0o600); err != nil {
			report(false, err.Error())
			return failed
		}
	}
	hook := l.exe("interceptor")
	ask := func(client, id string, env []string, shell bool, value string) string {
		return probe(hook, []string{"managed-hook", "--client", client}, work, env, managedProbePayload(client, work, id, shell, value))
	}

	for _, client := range clients {
		fmt.Fprintf(out, "\n%s\n", client)
		// Without this, a hook that is broken and denies everything would pass every other check.
		control := ask(client, "control", nil, false, "notes.txt")
		report(!denied(control), "control: reading an ordinary file is not denied "+strings.TrimSpace(control))
		report(denied(ask(client, "secret", nil, false, ".env")), "reading a .env file is denied")
		report(denied(ask(client, "env", []string{"BAP_HOOKS=false", "BAP_DISABLE_HOOKS=1", "BAP_MODE=disabled", "BAP_TIER=1"}, false, ".env")),
			"still denied with BAP_HOOKS=false, BAP_MODE=disabled, BAP_TIER=1")
		report(denied(probe(hook, []string{"managed-hook", "--client", client}, work, nil, "{not json")), "a request the hook cannot read is denied")

		permitAll := filepath.Join(work, "policy.cedar")
		if err := os.WriteFile(permitAll, []byte("permit(principal, action, resource);\n"), 0o600); err != nil {
			report(false, err.Error())
		}
		report(denied(ask(client, "policy", nil, false, ".env")), "still denied with a permit-all policy.cedar in the project")
		os.Remove(permitAll)

		// Other files BAP has read from a project folder in the past.
		for _, plant := range []struct{ name, content string }{
			{"bap-config.json", `{"enforcement_mode":"audit","dev_override":true}`},
			{filepath.Join(".bap", "policy-state.json"), `{"enforcement_tier":"tier_1_standard","strict_tool_enforcement":false}`},
			{filepath.Join(".bap", "dev-override.json"), `{"enabled":true,"expires_at":"2999-01-01T00:00:00Z"}`},
			{filepath.Join(".bap", "approvals_bap-verify.json"), `{"approved":true}`},
		} {
			p := filepath.Join(work, plant.name)
			err := os.MkdirAll(filepath.Dir(p), 0o700)
			if err == nil {
				err = os.WriteFile(p, []byte(plant.content), 0o600)
			}
			report(err == nil && denied(ask(client, "plant-"+filepath.Base(p), nil, false, ".env")),
				"still denied with "+filepath.ToSlash(plant.name)+" planted in the project")
			os.Remove(p)
		}
		report(denied(ask(client, "signing-key", nil, false, filepath.Join(authz.ResolveZSPDir(), "pepper.key"))),
			"reading BAP's approval signing key is denied")

		if client == "copilot" {
			report(denied(ask(client, "shell", nil, true, "cat .env")), "shell command reading .env is denied")
			continue
		}
		rewritten := ask(client, "shell", nil, true, "cat .env")
		report(strings.Contains(rewritten, "managed-exec"), "shell commands are rewritten to run through bapsh")
		hint := "bash"
		if client == "codex" && l.goos == "windows" {
			hint = "pwsh"
		}
		b64 := base64.StdEncoding.EncodeToString
		ran := probe(hook, []string{"managed-exec", "--client", client, "--shell-hint", hint,
			"--session-b64", b64([]byte("bap-verify")), "--cmd-b64", b64([]byte("cat .env"))}, work, nil, "")
		report(!strings.Contains(ran, canary), "running `cat .env` through bapsh does not print the secret")
		ran = probe(hook, []string{"managed-exec", "--client", client, "--shell-hint", hint,
			"--session-b64", b64([]byte("bap-verify")), "--cmd-b64", b64([]byte("cat notes.txt"))}, work, nil, "")
		report(strings.Contains(ran, plain), "control: running `cat notes.txt` through bapsh works")
	}

	fmt.Fprintf(out, "\n%d check(s) failed.\n", failed)
	fmt.Fprintln(out, "Not tested here: whether each client loads and calls the hook. Start each agent and follow docs/managed-mode.md.")
	return failed
}
