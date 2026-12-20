package identityd

import (
	"strings"
	"testing"
)

// The sandboxed agent may ask as itself; nothing it starts may.
func TestOnlyTheSandboxedAgentIsTheAgent(t *testing.T) {
	oldParent, oldCmdline, oldExe, oldPIDs, oldClient := boxParent, boxCmdline, boxExe, boxPIDs, isBAPClient
	defer func() {
		boxParent, boxCmdline, boxExe, boxPIDs, isBAPClient = oldParent, oldCmdline, oldExe, oldPIDs, oldClient
	}()

	// 100 is bwrap, 101 its init inside the sandbox, 102 what the init started.
	const root = 100
	parents := map[int]int{101: 100, 102: 101, 103: 102, 105: 103, 106: 101, 107: 103}
	ids := map[int]string{
		101: "101 1", 102: "102 2", 103: "103 3",
		105: "105 5",   // a script the agent started
		106: "106 6",   // a detached process, now a child of the init
		107: "107 7 2", // a script in a PID namespace of its own
	}
	relay := true
	boxParent = func(p int) (int, error) { return parents[p], nil }
	boxExe = func(int) string { return "bwrap" }
	boxPIDs = func(p int) []string { return strings.Fields(ids[p]) }
	isBAPClient = func(p int) bool { return p == 102 }
	boxCmdline = func(p int) ([]string, error) {
		if p == 102 && relay {
			return []string{"bapedge", "__shim"}, nil
		}
		return []string{"python3"}, nil
	}

	check := func(want map[int]bool) {
		for pid, ok := range want {
			if boxAgent(root, pid) != ok {
				t.Errorf("relay=%v pid %d: want %v", relay, pid, ok)
			}
		}
	}
	check(map[int]bool{102: false, 103: true, 105: false, 106: false, 107: false})
	relay = false
	check(map[int]bool{102: true, 103: false, 106: false, 107: false})

	boxExe = func(int) string { return "python3" }
	check(map[int]bool{102: false})
}
