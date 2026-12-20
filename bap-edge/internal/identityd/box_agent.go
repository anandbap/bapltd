package identityd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Variables so tests can stand in for a sandbox's process tree.
var (
	boxParent  = ParentOf
	boxCmdline = commandLine

	// boxExe names the program pid runs.
	boxExe = func(pid int) string {
		exe, _, err := attestProcessOS(pid)
		if err != nil {
			return ""
		}
		return filepath.Base(exe)
	}

	// boxPIDs lists pid's numbers from our PID namespace down to its own. Linux only.
	boxPIDs = func(pid int) []string {
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			return nil
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if rest, ok := strings.CutPrefix(line, "NSpid:"); ok {
				return strings.Fields(rest)
			}
		}
		return nil
	}
)

// boxAgent reports whether pid is the agent inside the bubblewrap sandbox rooted at root. The
// registered process is bwrap, and the agent runs below it: bwrap's init is number 1 in the sandbox,
// and what it starts is number 2, either the agent or BAP's relay, which runs the agent.
//
// Position under bwrap is not enough: a detached process is re-parented to that init. A script in a
// namespace of its own has one more number, so it cannot pass as number 2 either.
func boxAgent(root, pid int) bool {
	if boxExe(root) != "bwrap" {
		return false
	}
	numbered := func(p int, n string) bool {
		ids := boxPIDs(p)
		return len(ids) == 2 && (n == "" || ids[1] == n)
	}
	relay := func(p int) bool {
		args, err := boxCmdline(p)
		return err == nil && len(args) > 1 && args[1] == "__shim" && isBAPClient(p)
	}
	if numbered(pid, "2") {
		return !relay(pid)
	}
	parent, err := boxParent(pid)
	return err == nil && numbered(pid, "") && numbered(parent, "2") && relay(parent)
}
