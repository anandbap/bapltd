package authz

import "testing"

// The commands and settings only a person may use (SEC-8).
func TestHumanOnlyCommandsTable(t *testing.T) {
	for _, command := range []string{
		"bapedge login --server https://cp.example.com",
		"bapedge register",
		"bapedge logout",
		"bapedge managed install",
		"BAP_SESSION_ID=other bapedge exec ls",
		"export BAP_STATE_DIR=/tmp/x",
		"$env:BAP_SESSION_ID = 'other'",
		"bapedge zsp approve req-1",
	} {
		if _, ok := HumanOnlyBAPCommand(command); !ok {
			t.Errorf("%q is open to an agent", command)
		}
	}
	for _, command := range []string{
		"bapedge status",
		"bapedge policy show",
		"bapedge pin list",
		"git log --oneline",
		"FOO=1 go test ./...",
	} {
		if name, ok := HumanOnlyBAPCommand(command); ok {
			t.Errorf("%q is refused as %q", command, name)
		}
	}
}
