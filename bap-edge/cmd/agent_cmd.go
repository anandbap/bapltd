package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"bap-edge/internal/capability"
	"bap-edge/internal/config"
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
	noChildren bool // the agent may start no programs (Windows)
	// localID marks an unapproved program: it is not registered and gets no identity socket.
	localID string
	onEnd   func() // called however the run ends (Windows)
	profile capability.Profile
	command []string
}

// RunAgent implements `bapedge agent [options] -- COMMAND [ARGS...]`: the command runs as a registered
// agent instance, inside an operating-system sandbox.
func RunAgent(args []string) error {
	opts, err := parseAgentArgs(args, currentWorkspace())
	if err != nil {
		return err
	}
	opts.command = fullPaths(opts.command)
	return runBoxedAgent(opts)
}

// fullPaths names the program, and a script it is given, in full: an approval is for their contents, and
// the identity service reads them from the process's own command line.
func fullPaths(command []string) []string {
	out := append([]string(nil), command...)
	if found, err := exec.LookPath(out[0]); err == nil {
		if abs, err := filepath.Abs(found); err == nil {
			out[0] = abs
		}
	}
	absoluteScript(out)
	return out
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
	confine := fs.Bool("confine", false, "Experimental: installed programs the agent starts are checked against your policy, and ask for approval where the policy says so. Includes --bapsh (needs Landlock). Not a boundary: the dynamic loader can still start readable binaries")
	noChildren := fs.Bool("no-children", false, "Windows, experimental: the agent can start no programs at all, so it has no shell")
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
	if *noChildren {
		if runtime.GOOS != "windows" {
			return agentOptions{}, errors.New("--no-children is only implemented on Windows")
		}
		o.noChildren = true
	}
	if o.definition == "" {
		o.definition = strings.TrimSuffix(filepath.Base(command[0]), ".exe")
	}
	// Only when one was asked for: an agent with no gateway is not given one.
	if *gateway != "" {
		if *gateway = config.PermittedGatewayURL(*gateway); *gateway == "" {
			return agentOptions{}, errors.New("that gateway is not allowed: an enrolled machine uses its administrator's gateway, or one on this machine")
		}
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

// superviseAgent stops the agent once it is revoked. The returned function ends the watch and waits for
// it, so kill never runs after the caller has released the process.
func superviseAgent(addr, id string, kill func()) (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		warned := false
		for {
			// Jittered, so agents started together do not all ask at once.
			select {
			case <-done:
				return
			case <-time.After(time.Second + rand.N(time.Second)):
			}
			usable, err := agentUsable(addr, id)
			switch {
			case err != nil:
				if !warned {
					fmt.Fprintf(os.Stderr, "bap: cannot check whether this agent was revoked, still trying: %v\n", err)
					warned = true
				}
			case !usable:
				fmt.Fprintln(os.Stderr, "bap: this agent was revoked. Stopping it and everything it started.")
				kill()
				return
			default:
				warned = false
			}
		}
	}()
	return func() { close(done); wg.Wait() }
}

// persistentAgentHome returns the sandbox home of one kind of agent in one workspace, so a CLI login
// persists across runs, and nothing planted in one workspace's home is run in another's.
func persistentAgentHome(definition, workspace, fallbackDir string) (string, error) {
	base, err := os.UserConfigDir()
	if runtime.GOOS == "windows" {
		base, err = os.UserCacheDir() // %LOCALAPPDATA%
	}
	if err != nil || base == "" {
		return filepath.Join(fallbackDir, "home"), nil
	}
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(definition)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(workspace))))
	dir := filepath.Join(base, "BAP", "agent-homes", b.String()+"-"+hex.EncodeToString(sum[:6]))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// programReadRoots is what a sandbox must see to run the program name: its folder, where a link to it
// leads, and for a `#!/usr/bin/env` script the folder of its interpreter.
func programReadRoots(name string) []string {
	exe, err := exec.LookPath(name)
	if err != nil {
		return nil
	}
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	paths := programMounts(exe)
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return paths
	}
	if real != exe {
		paths = append(paths, programMounts(real)...)
	}
	if f, err := os.Open(real); err == nil {
		head := make([]byte, 128)
		n, _ := f.Read(head)
		_ = f.Close()
		line, _, _ := strings.Cut(string(head[:n]), "\n")
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "#!/usr/bin/env" && fields[1] != name {
			paths = append(paths, programReadRoots(fields[1])...)
		}
	}
	return paths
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
