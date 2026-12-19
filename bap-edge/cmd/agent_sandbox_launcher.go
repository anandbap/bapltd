package cmd

import (
	"fmt"
	"os"
	"strings"
)

// defaultSandboxHosts are the minimum model-provider endpoints an agent CLI needs
// when launched via `bap codex --sandbox` or `bap claude --sandbox`.
var defaultSandboxHosts = map[string][]string{
	"codex":  {"api.openai.com", "auth.openai.com", "chatgpt.com"},
	"claude": {"api.anthropic.com", "claude.ai", "console.anthropic.com"},
}

var defaultSandboxBinary = map[string]string{
	"codex":  "codex",
	"claude": "claude",
}

func envBoolTrue(name string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	return v == "1" || v == "true" || v == "yes"
}

// buildSandboxedAgentArgs checks whether a `bap codex` / `bap claude` invocation
// requested OS sandbox isolation (--sandbox / --box or BAP_AGENT_SANDBOX=1) and,
// if so, translates it into arguments for `RunAgent`.
//
// When useSandbox is false, callers should proceed with their normal launcher flow.
func buildSandboxedAgentArgs(client string, args []string) (useSandbox bool, agentArgs []string, err error) {
	useSandbox = envBoolTrue("BAP_AGENT_SANDBOX")
	optOut := false

	var (
		gateway    string
		workspace  string
		addr       string
		useBapsh   bool
		confine    bool
		allows     []string
		reads      []string
		envs       []string
		downstream []string
	)

	takeValue := func(flagName string, i *int) (string, error) {
		if *i+1 >= len(args) {
			return "", fmt.Errorf("missing value for %s", flagName)
		}
		*i++
		return args[*i], nil
	}

	afterDashDash := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if afterDashDash {
			downstream = append(downstream, a)
			continue
		}
		switch {
		case a == "--":
			afterDashDash = true
		case a == "--sandbox" || a == "--box":
			useSandbox = true
		case a == "--no-sandbox":
			optOut = true
		case a == "--bapsh":
			useBapsh = true
		case a == "--confine":
			confine = true
		case strings.HasPrefix(a, "--gateway="):
			gateway = strings.TrimPrefix(a, "--gateway=")
		case a == "--gateway":
			v, vErr := takeValue(a, &i)
			if vErr != nil {
				return false, nil, vErr
			}
			gateway = v
		case strings.HasPrefix(a, "--workspace="):
			workspace = strings.TrimPrefix(a, "--workspace=")
		case a == "--workspace":
			v, vErr := takeValue(a, &i)
			if vErr != nil {
				return false, nil, vErr
			}
			workspace = v
		case strings.HasPrefix(a, "--addr="):
			addr = strings.TrimPrefix(a, "--addr=")
		case a == "--addr":
			v, vErr := takeValue(a, &i)
			if vErr != nil {
				return false, nil, vErr
			}
			addr = v
		case strings.HasPrefix(a, "--allow="):
			allows = append(allows, strings.TrimPrefix(a, "--allow="))
		case a == "--allow":
			v, vErr := takeValue(a, &i)
			if vErr != nil {
				return false, nil, vErr
			}
			allows = append(allows, v)
		case strings.HasPrefix(a, "--read="):
			reads = append(reads, strings.TrimPrefix(a, "--read="))
		case a == "--read":
			v, vErr := takeValue(a, &i)
			if vErr != nil {
				return false, nil, vErr
			}
			reads = append(reads, v)
		case strings.HasPrefix(a, "--env="):
			envs = append(envs, strings.TrimPrefix(a, "--env="))
		case a == "--env":
			v, vErr := takeValue(a, &i)
			if vErr != nil {
				return false, nil, vErr
			}
			envs = append(envs, v)
		default:
			downstream = append(downstream, a)
		}
	}

	if optOut || !useSandbox {
		return false, nil, nil
	}

	bin := defaultSandboxBinary[client]
	if bin == "" {
		bin = client
	}

	out := []string{"--name", client}
	if gateway != "" {
		out = append(out, "--gateway", gateway)
	}
	if workspace != "" {
		out = append(out, "--workspace", workspace)
	}
	if addr != "" {
		out = append(out, "--addr", addr)
	}
	if useBapsh {
		out = append(out, "--bapsh")
	}
	if confine {
		out = append(out, "--confine")
	}

	seenHost := make(map[string]bool)
	for _, h := range append(append([]string(nil), defaultSandboxHosts[client]...), allows...) {
		h = strings.TrimSpace(h)
		if h == "" || seenHost[h] {
			continue
		}
		seenHost[h] = true
		out = append(out, "--allow", h)
	}
	for _, r := range reads {
		out = append(out, "--read", r)
	}
	for _, e := range envs {
		out = append(out, "--env", e)
	}
	out = append(out, "--", bin)
	out = append(out, downstream...)
	return true, out, nil
}
