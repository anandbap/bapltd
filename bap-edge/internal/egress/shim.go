package egress

import (
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ServeUnix serves the proxy on a unix socket (0600). The socket is the ONLY thing bind-mounted into a
// network-less sandbox, so the proxy is the sole way out. It returns a stop function.
func ServeUnix(p *Proxy, path string) (func(), error) {
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	srv := &http.Server{Handler: p}
	go func() { _ = srv.Serve(l) }()
	return func() { _ = srv.Close(); _ = os.Remove(path) }, nil
}

// ServeTCP serves the proxy on a free loopback port, for a sandbox that shares the host's network
// (Seatbelt). It returns the port and a stop function.
func ServeTCP(p *Proxy) (int, func(), error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, err
	}
	srv := &http.Server{Handler: p}
	go func() { _ = srv.Serve(l) }()
	return l.Addr().(*net.TCPAddr).Port, func() { _ = srv.Close() }, nil
}

// ProxyEnv points HTTP(S)_PROXY-aware tools at the proxy on the given loopback port.
func ProxyEnv(port int) []string {
	url := fmt.Sprintf("http://127.0.0.1:%d", port)
	return []string{"HTTP_PROXY=" + url, "HTTPS_PROXY=" + url, "http_proxy=" + url, "https_proxy=" + url,
		"NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost"}
}

// Relay accepts TCP connections on listenAddr and pipes each to the unix socket. It runs INSIDE the
// sandbox so ordinary HTTP(S)_PROXY-aware tools can reach the socket. It returns the bound address.
func Relay(listenAddr, socket string) (net.Listener, error) {
	l, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	go pipeTo(l, "unix", socket)
	return l, nil
}

// ForwardTCP listens on a new unix socket and pipes each connection to one fixed TCP address. It is
// how a sandbox is given a single host service, such as the BAP gateway, and nothing else. It returns a
// stop function.
func ForwardTCP(path, target string) (func(), error) {
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	go pipeTo(l, "tcp", target)
	return func() { _ = l.Close(); _ = os.Remove(path) }, nil
}

// ForwardUnix listens on a new unix socket and pipes each connection to the socket at target. The runner
// uses it so that a sandbox reaches a host service without being given access to the service's own
// socket or its folder. It returns a stop function.
func ForwardUnix(path, target string) (func(), error) {
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	go pipeTo(l, "unix", target)
	return func() { _ = l.Close(); _ = os.Remove(path) }, nil
}

// pipeTo connects everything l accepts to target, until l is closed.
func pipeTo(l net.Listener, network, target string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			u, err := net.Dial(network, target)
			if err != nil {
				c.Close()
				return
			}
			go func() { defer u.Close(); defer c.Close(); _, _ = io.Copy(u, c) }()
			defer u.Close()
			defer c.Close()
			_, _ = io.Copy(c, u)
		}()
	}
}

// modelPlaceholder is the credential a contained agent is given for a model gateway. It has no value
// anywhere. bap-gateway/internal/fakemodel holds the same string.
const modelPlaceholder = "bap-placeholder-not-a-credential"

// ShimOptions are the sockets the sandbox was given.
type ShimOptions struct {
	Socket        string // egress proxy
	ModelSocket   string // optional model gateway (ADR-009)
	GatewaySocket string // optional BAP gateway (binds 127.0.0.1:0 and sets BAP_GATEWAY_URL)
	// Forwards are host services the sandbox was given, each as "127.0.0.1:PORT=/path/to/socket".
	Forwards []string
	// NoChildren starts the command so that it can start no programs of its own (Windows only).
	NoChildren bool
}

// ParseShimArgs reads `[--no-children] [--socket PATH] [--model-socket PATH] [--gateway-socket PATH] [--forward ADDR=PATH]... [--] cmd args...`.
func ParseShimArgs(args []string) (ShimOptions, []string) {
	var o ShimOptions
	if len(args) > 0 && args[0] == "--no-children" {
		o.NoChildren, args = true, args[1:]
	}
	for len(args) >= 2 && (args[0] == "--socket" || args[0] == "--model-socket" || args[0] == "--gateway-socket" || args[0] == "--forward") {
		switch args[0] {
		case "--socket":
			o.Socket = args[1]
		case "--model-socket":
			o.ModelSocket = args[1]
		case "--gateway-socket":
			o.GatewaySocket = args[1]
		default:
			o.Forwards = append(o.Forwards, args[1])
		}
		args = args[2:]
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	return o, args
}

// modelEnv points Claude Code at the model relay. Its configuration goes into configDir because the
// user's own is not reachable from the sandbox. Loopback must bypass the egress proxy, which refuses it.
func modelEnv(addr, configDir string) []string {
	return []string{
		"ANTHROPIC_BASE_URL=http://" + addr,
		"ANTHROPIC_AUTH_TOKEN=" + modelPlaceholder,
		"CLAUDE_CONFIG_DIR=" + configDir,
		"NO_PROXY=127.0.0.1,localhost",
		"no_proxy=127.0.0.1,localhost",
	}
}

// RunShim is the in-sandbox entrypoint (`bap __shim -- cmd args`): start the relays on loopback, point
// the environment at them, run the real command, return its exit status.
func RunShim(o ShimOptions, argv []string) (int, error) {
	if len(argv) == 0 {
		return 2, fmt.Errorf("shim: no command")
	}
	env := os.Environ()
	if o.Socket != "" || (len(o.Forwards) == 0 && o.GatewaySocket == "" && o.ModelSocket == "") {
		l, err := Relay("127.0.0.1:0", o.Socket)
		if err != nil {
			return 2, err
		}
		defer l.Close()
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
			env = append(env, k+"=http://"+l.Addr().String())
		}
	}
	if o.GatewaySocket != "" {
		gl, err := Relay("127.0.0.1:0", o.GatewaySocket)
		if err != nil {
			return 2, fmt.Errorf("shim: gateway relay: %w", err)
		}
		defer gl.Close()
		env = append(env,
			"BAP_GATEWAY_URL=http://"+gl.Addr().String(),
			"NO_PROXY=127.0.0.1,localhost",
			"no_proxy=127.0.0.1,localhost",
		)
	}
	for _, f := range o.Forwards {
		addr, socket, ok := strings.Cut(f, "=")
		if !ok {
			return 2, fmt.Errorf("shim: --forward wants ADDR=SOCKET, got %q", f)
		}
		fl, err := Relay(addr, socket)
		if err != nil {
			return 2, fmt.Errorf("shim: forward %s: %w", addr, err)
		}
		defer fl.Close()
	}
	if len(o.Forwards) > 0 {
		env = append(env, "NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost")
	}
	if o.ModelSocket != "" {
		model, err := Relay("127.0.0.1:0", o.ModelSocket)
		if err != nil {
			return 2, fmt.Errorf("shim: model relay: %w", err)
		}
		defer model.Close()
		// Next to the socket: the one folder of this run that the sandbox may write.
		configDir := filepath.Join(filepath.Dir(o.ModelSocket), "agent-config")
		if err := os.MkdirAll(configDir, 0o700); err != nil {
			return 2, fmt.Errorf("shim: agent configuration folder: %w", err)
		}
		defer reportFiles(os.Stderr, configDir)
		env = append(env, modelEnv(model.Addr().String(), configDir)...)
	}
	if o.NoChildren {
		return runWithoutChildren(argv, env)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env // for a repeated name the last value wins, so these override anything passed through
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), nil
		}
		return 127, err
	}
	return 0, nil
}

// reportFiles names what the agent left in its configuration folder, which is removed with the run.
func reportFiles(w io.Writer, dir string) {
	const limit = 40
	var names []string
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if rel, rerr := filepath.Rel(dir, path); rerr == nil {
				names = append(names, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	fmt.Fprintf(w, "bap shim: %d file(s) in the agent configuration folder\n", len(names))
	for _, name := range names[:min(len(names), limit)] {
		fmt.Fprintf(w, "bap shim: wrote %s\n", name)
	}
}
