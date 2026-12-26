package identityd

import (
	"os"
	"path"
	"path/filepath"
	"strings"

	"bap-edge/internal/capability"
	"bap-edge/internal/egress"
)

// A sandboxed agent's process is a wrapper. An approval must name the program inside it: approving the
// wrapper would approve every program it can run. Whatever cannot be told gets no fingerprint.

// sameAsSelf reports whether file is this program. A variable so tests can stand in.
var sameAsSelf = func(file string) bool {
	self, err := os.Executable()
	if err != nil {
		return false
	}
	a, errA := os.Stat(self)
	b, errB := os.Stat(file)
	return errA == nil && errB == nil && os.SameFile(a, b)
}

// wrapperName is the sandbox program at exe, or "".
func wrapperName(exe string) string {
	switch name := filepath.Base(exe); name {
	case "bwrap", "sandbox-exec":
		return name
	}
	return ""
}

// unwrap finds the program a sandbox is about to run. Only the system's own sandbox is believed: a copy
// elsewhere could say anything on its command line.
func unwrap(exe string, args []string) (string, []string, bool) {
	wrapper := wrapperName(exe)
	if wrapper == "" {
		return exe, args, true
	}
	if dir := path.Dir(filepath.ToSlash(exe)); dir != "/usr/bin" && dir != "/bin" {
		return "", nil, false
	}
	if wrapper == "sandbox-exec" { // sandbox-exec -p PROFILE PROGRAM ARGS...
		if len(args) < 4 || args[1] != "-p" || !strings.HasPrefix(args[3], "/") {
			return "", nil, false
		}
		return args[3], args[3:], true
	}
	return unwrapBox(args)
}

// bwrapOperands is how many values each option that capability.AgentBox writes takes.
var bwrapOperands = map[string]int{"--unshare-all": 0, "--die-with-parent": 0, "--new-session": 0, "--clearenv": 0,
	"--proc": 1, "--dev": 1, "--tmpfs": 1, "--dir": 1, "--chdir": 1,
	"--setenv": 2, "--bind": 2, "--bind-try": 2, "--ro-bind": 2, "--ro-bind-try": 2}

// boxTargets are the places inside the box that BAP mounts its own things.
var boxTargets = map[string]bool{capability.BoxEdge: true, capability.BoxIdentitySocket: true,
	capability.BoxGatewaySocket: true, capability.BoxEgressSocket: true, capability.BoxShellSocket: true,
	capability.BoxHome: true, capability.BoxProgramDir: true}

func unwrapBox(args []string) (string, []string, bool) {
	var moved [][2]string // mounts that put one path's contents at another
	i := 1
	for ; i < len(args) && args[i] != "--"; i++ {
		n, known := bwrapOperands[args[i]]
		if !known || i+n >= len(args) {
			return "", nil, false
		}
		if strings.Contains(args[i], "bind") && args[i+1] != args[i+2] {
			// Only the mounts BAP writes may put one thing where another was: any other could swap
			// the program for another, and path text does not show which paths are the same.
			from, to := args[i+1], args[i+2]
			if !boxTargets[to] && from != "/dev/null" && !sameAsSelf(from) {
				return "", nil, false
			}
			moved = append(moved, [2]string{from, to})
		}
		i += n
	}
	if i+1 >= len(args) {
		return "", nil, false
	}
	rest := args[i+1:]
	// BAP's relay and its confinement run inside the box, ahead of the agent.
	for len(rest) > 1 && rest[0] == capability.BoxEdge {
		ours := false
		for _, m := range moved {
			if m[1] == capability.BoxEdge {
				ours = sameAsSelf(m[0])
			}
		}
		switch {
		case ours && rest[1] == "__shim":
			_, rest = egress.ParseShimArgs(rest[2:])
		case ours && rest[1] == "__confine":
			for len(rest) > 0 && rest[0] != "--" {
				rest = rest[1:]
			}
			if len(rest) > 0 {
				rest = rest[1:]
			}
		default:
			return "", nil, false
		}
	}
	if len(rest) == 0 {
		return "", nil, false
	}
	// The file is hashed where it is on the host, so it, and a script it is given, must be the same
	// file inside the box.
	for _, named := range rest[:min(len(rest), 2)] {
		for _, m := range moved {
			if named == m[1] || strings.HasPrefix(named, strings.TrimSuffix(m[1], "/")+"/") {
				return "", nil, false
			}
		}
	}
	if !strings.HasPrefix(rest[0], "/") {
		return "", nil, false
	}
	return rest[0], rest, true
}
