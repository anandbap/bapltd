package cmd

import (
	"slices"
	"testing"
)

func TestBuildSandboxedAgentArgsDefaultOff(t *testing.T) {
	t.Setenv("BAP_AGENT_SANDBOX", "")
	use, agentArgs, err := buildSandboxedAgentArgs("codex", []string{"--no-daemon"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if use || len(agentArgs) != 0 {
		t.Fatalf("expected sandbox off by default, got use=%v args=%v", use, agentArgs)
	}
}

func TestBuildSandboxedAgentArgsCodexFlag(t *testing.T) {
	t.Setenv("BAP_AGENT_SANDBOX", "")
	ws := t.TempDir()
	use, agentArgs, err := buildSandboxedAgentArgs("codex", []string{
		"--sandbox",
		"--gateway", "http://127.0.0.1:8081",
		"--allow", "api.github.com",
		"--workspace", ws,
		"--no-daemon",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !use {
		t.Fatal("expected useSandbox=true")
	}
	opts, err := parseAgentArgs(agentArgs, ws)
	if err != nil {
		t.Fatalf("parseAgentArgs failed on %v: %v", agentArgs, err)
	}
	if opts.definition != "codex" {
		t.Errorf("definition = %q, want codex", opts.definition)
	}
	if opts.gateway != "127.0.0.1:8081" {
		t.Errorf("gateway = %q, want 127.0.0.1:8081", opts.gateway)
	}
	if !slices.Equal(opts.command, []string{"codex", "--no-daemon"}) {
		t.Errorf("command = %v, want [codex --no-daemon]", opts.command)
	}
	for _, host := range []string{"api.openai.com", "auth.openai.com", "chatgpt.com", "api.github.com"} {
		if !slices.Contains(opts.profile.EgressAllow, host) {
			t.Errorf("expected egress host %q in %v", host, opts.profile.EgressAllow)
		}
	}
}

func TestBuildSandboxedAgentArgsClaudeEnvAndOptOut(t *testing.T) {
	t.Setenv("BAP_AGENT_SANDBOX", "1")
	ws := t.TempDir()

	use, agentArgs, err := buildSandboxedAgentArgs("claude", []string{"--workspace", ws, "-p", "hello"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !use {
		t.Fatal("expected BAP_AGENT_SANDBOX=1 to enable sandbox")
	}
	opts, err := parseAgentArgs(agentArgs, ws)
	if err != nil {
		t.Fatalf("parseAgentArgs failed: %v", err)
	}
	if opts.definition != "claude" {
		t.Errorf("definition = %q, want claude", opts.definition)
	}
	if !slices.Equal(opts.command, []string{"claude", "-p", "hello"}) {
		t.Errorf("command = %v, want [claude -p hello]", opts.command)
	}
	if !slices.Contains(opts.profile.EgressAllow, "api.anthropic.com") {
		t.Errorf("expected api.anthropic.com in %v", opts.profile.EgressAllow)
	}

	// Explicit --no-sandbox overrides env.
	use, _, err = buildSandboxedAgentArgs("claude", []string{"--no-sandbox", "-p", "hello"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if use {
		t.Fatal("expected --no-sandbox to disable sandbox even when BAP_AGENT_SANDBOX=1")
	}
}
