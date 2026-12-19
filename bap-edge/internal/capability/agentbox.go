package capability

import (
	"errors"
	"path/filepath"
	"strings"
)

// Paths inside an agent's box.
const (
	BoxEdge           = "/run/bap/bapedge"
	BoxIdentitySocket = "/run/bap/identity.sock"
	BoxGatewaySocket  = "/run/bap/gateway.sock"
	BoxEgressSocket   = "/run/bap/egress.sock"
	BoxShellSocket    = "/run/bap/shell.sock"
	BoxHome           = "/tmp/home"
	BoxProgramDir     = "/run/bap/bin"          // links to bapedge, one per installed program, for a confined agent
	BoxHelperSocket   = "/tmp/.bap-helper.sock" // where a confined agent asks for a program to be run
)

// AgentBox is the sandbox `bapedge agent` runs an agent in (Linux, bubblewrap). The agent has its own
// network namespace. What it can reach is exactly the sockets listed here.
type AgentBox struct {
	Profile        Profile
	Self           string   // bapedge on the host, mounted read-only as the relay and as the agent's BAP client
	IdentitySocket string   // host path of the identity service's socket for boxed agents
	GatewayAddr    string   // 127.0.0.1:PORT the gateway has on the host, and keeps inside the box; "" for none
	GatewaySocket  string   // host path of the socket forwarded to GatewayAddr
	EgressSocket   string   // host path of the allowlisting proxy's socket; "" for no internet
	ShellSocket    string   // host path of the socket that decides about shell commands; "" for the normal shell
	ShellPaths     []string // paths of the system's shells, which bapedge is mounted over when ShellSocket is set
	Confine        bool     // let the agent start only its own runtime and bapedge; other programs are asked for
	ProgramDir     string   // host path of the directory of program links, mounted at BoxProgramDir when Confine is set
	HomeDir        string   // host folder kept as the agent's home, so logins persist; "" for a throwaway one
}

// fileMounts is the part every bubblewrap box shares: read paths, the workspace, extra write paths and,
// last, what is held back inside the workspace.
func fileMounts(p Profile) ([]string, error) {
	var args []string
	// -try: a listed folder that does not exist is skipped, not fatal.
	for _, ro := range p.ReadOnly {
		args = append(args, "--ro-bind-try", expandHome(ro), expandHome(ro))
	}
	ws := filepath.ToSlash(p.Workspace)
	args = append(args, "--bind", ws, ws)
	for _, w := range p.ExtraWrite {
		args = append(args, "--bind-try", expandHome(w), expandHome(w))
	}
	protect, err := protectMounts(p.Workspace)
	if err != nil {
		return nil, err
	}
	return append(args, protect...), nil
}

// BwrapArgs renders the bubblewrap arguments that run argv in the box.
func (b AgentBox) BwrapArgs(argv []string) ([]string, error) {
	if err := b.Profile.Validate(); err != nil {
		return nil, err
	}
	if b.Self == "" || b.IdentitySocket == "" || len(argv) == 0 {
		return nil, errors.New("an agent box needs the bapedge path, the identity socket and a command")
	}
	if (b.GatewayAddr == "") != (b.GatewaySocket == "") {
		return nil, errors.New("an agent box needs both the gateway's address and its socket, or neither")
	}
	if b.Confine && (b.ShellSocket == "" || b.ProgramDir == "") {
		return nil, errors.New("a confined agent box needs the shell socket and the program links")
	}
	ws := filepath.ToSlash(b.Profile.Workspace)
	args := []string{"--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
		"--ro-bind", "/usr", "/usr",
		"--ro-bind-try", "/bin", "/bin", "--ro-bind-try", "/sbin", "/sbin",
		"--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
		"--ro-bind-try", "/etc/alternatives", "/etc/alternatives", "--ro-bind-try", "/etc/hosts", "/etc/hosts",
		"--ro-bind-try", "/etc/ssl", "/etc/ssl", "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
		"--ro-bind-try", "/etc/passwd", "/etc/passwd", "--ro-bind-try", "/etc/group", "/etc/group",
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"}
	if b.HomeDir != "" {
		args = append(args, "--bind", b.HomeDir, BoxHome)
	} else {
		args = append(args, "--dir", BoxHome)
	}
	// After --tmpfs /tmp, so a workspace or read path under /tmp is still mounted.
	mounts, err := fileMounts(b.Profile)
	if err != nil {
		return nil, err
	}
	args = append(args, mounts...)
	args = append(args, "--chdir", ws)
	args = append(args,
		"--ro-bind", b.Self, BoxEdge,
		"--bind", b.IdentitySocket, BoxIdentitySocket)
	if b.ShellSocket != "" {
		if len(b.ShellPaths) == 0 {
			return nil, errors.New("no system shell was found to replace with bapsh")
		}
		// After every other mount that could contain these paths.
		for _, p := range b.ShellPaths {
			args = append(args, "--ro-bind", b.Self, p)
		}
		args = append(args, "--bind", b.ShellSocket, BoxShellSocket)
	}
	for _, kv := range EnvValues(b.Profile) {
		for i := 0; i < len(kv); i++ {
			if kv[i] == '=' {
				args = append(args, "--setenv", kv[:i], kv[i+1:])
				break
			}
		}
	}
	// Set last, so nothing passed through from the host replaces them.
	args = append(args, "--setenv", "HOME", BoxHome, "--setenv", "TMPDIR", "/tmp",
		"--setenv", "BAP_IDENTITY_ADDR", "unix:"+BoxIdentitySocket, "--setenv", "BAP_EDGE", BoxEdge)
	if b.Confine {
		path := "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
		for _, kv := range EnvValues(b.Profile) {
			if v, ok := strings.CutPrefix(kv, "PATH="); ok && v != "" {
				path = v
			}
		}
		args = append(args, "--ro-bind", b.ProgramDir, BoxProgramDir, "--setenv", "PATH", BoxProgramDir+":"+path)
	}
	var shim []string
	if b.GatewaySocket != "" {
		args = append(args, "--bind", b.GatewaySocket, BoxGatewaySocket,
			"--setenv", "BAP_GATEWAY_URL", "http://"+b.GatewayAddr)
		shim = append(shim, "--forward", b.GatewayAddr+"="+BoxGatewaySocket)
	}
	if b.EgressSocket != "" {
		args = append(args, "--bind", b.EgressSocket, BoxEgressSocket,
			"--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf")
		shim = append(shim, "--socket", BoxEgressSocket)
	}
	args = append(args, "--")
	if len(shim) > 0 {
		args = append(args, BoxEdge, "__shim")
		args = append(args, shim...)
		args = append(args, "--")
	}
	// Last, so it applies to the agent and not to the relay.
	if b.Confine {
		args = append(args, BoxEdge, "__confine", "--ask", "--")
	}
	return append(args, argv...), nil
}
