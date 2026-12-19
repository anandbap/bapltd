package cmd

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"bap-edge/internal/capability"
	"bap-edge/internal/identityd"
)

// stringList is a flag that may be given more than once.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

type agentOptions struct {
	definition string
	gateway    string // host:port on this machine's loopback, or ""
	addr       string
	bapsh      bool
	confine    bool
	profile    capability.Profile
	command    []string
}

// RunAgent implements `bapedge agent [options] -- COMMAND [ARGS...]`: the command runs as a registered
// agent instance, inside an operating-system sandbox.
func RunAgent(args []string) error {
	opts, err := parseAgentArgs(args, currentWorkspace())
	if err != nil {
		return err
	}
	return runBoxedAgent(opts)
}

func parseAgentArgs(args []string, workspace string) (agentOptions, error) {
	const usage = "usage: bapedge agent [--name NAME] [--bapsh] [--gateway http://127.0.0.1:8081] [--allow HOST]... [--read PATH]... -- COMMAND [ARGS...]"
	own, command := splitDashDash(args)
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	name := fs.String("name", "", "What kind of agent this is, shown in the dashboard and used in rules (default: the command's name)")
	gateway := fs.String("gateway", os.Getenv("BAP_GATEWAY_URL"), "BAP gateway on this machine that the agent may call")
	addr := fs.String("addr", "", "Identity service address")
	ws := fs.String("workspace", workspace, "The one folder the agent can write")
	useBapsh := fs.Bool("bapsh", false, "Run the agent's shell commands through bapsh: each command is checked against your policy, and asks for approval where the policy says so")
	confine := fs.Bool("confine", false, "Experimental: installed programs the agent starts are checked against your policy, and ask for approval where the policy says so. Includes --bapsh (needs Landlock)")
	var allow, read, env stringList
	fs.Var(&allow, "allow", "Internet host the agent may reach, such as its model's API (repeatable; default: none)")
	fs.Var(&read, "read", "Extra folder the agent can read, such as a toolchain (repeatable)")
	fs.Var(&env, "env", "Name of an environment variable the agent may see (repeatable)")
	if err := fs.Parse(own); err != nil {
		return agentOptions{}, err
	}
	if len(command) == 0 || fs.NArg() != 0 {
		return agentOptions{}, errors.New(usage)
	}
	o := agentOptions{definition: *name, addr: *addr, bapsh: *useBapsh || *confine, confine: *confine, command: command}
	if o.definition == "" {
		o.definition = strings.TrimSuffix(filepath.Base(command[0]), ".exe")
	}
	if *gateway != "" {
		u, err := url.Parse(*gateway)
		if err != nil || u.Scheme != "http" || u.User != nil || strings.Trim(u.Path, "/") != "" {
			return agentOptions{}, errors.New("--gateway must be an origin on this machine, such as http://127.0.0.1:8081")
		}
		host, port, err := net.SplitHostPort(u.Host)
		if err != nil || host != "127.0.0.1" || port == "" {
			return agentOptions{}, errors.New("--gateway must be an address on 127.0.0.1 with a port, such as http://127.0.0.1:8081")
		}
		o.gateway = u.Host
	}
	absWS, err := filepath.Abs(*ws)
	if err != nil {
		return agentOptions{}, err
	}
	if resolved, err := filepath.EvalSymlinks(absWS); err == nil {
		absWS = resolved
	}
	if home, err := os.UserHomeDir(); err == nil && pathContains(absWS, home) {
		return agentOptions{}, fmt.Errorf("the workspace %s contains your home folder, so the agent would see your credentials. cd into the project folder first, or pass --workspace", absWS)
	}
	p := capability.New(absWS)
	p.EnvAllow = append(p.EnvAllow, env...)
	p.ReadOnly = read
	for _, h := range allow {
		if p, err = p.AddEgress(h); err != nil {
			return agentOptions{}, err
		}
	}
	if err := p.Validate(); err != nil {
		return agentOptions{}, err
	}
	o.profile = p
	return o, nil
}

// pathContains reports whether inner is dir or lies below it.
func pathContains(dir, inner string) bool {
	rel, err := filepath.Rel(dir, inner)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func agentUsable(addr, id string) (bool, error) {
	data, err := identityd.Do(addr, "/v1/status", map[string]string{"instance_id": id})
	if err != nil {
		return false, err
	}
	var out struct {
		Usable bool `json:"usable"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return false, err
	}
	return out.Usable, nil
}
