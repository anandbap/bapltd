package bapsh

import (
	"os"
	"testing"

	"bap-edge/internal/authz"
)

// TestMain runs this package's tests in the `ask` flow, whatever the developer's machine says.
// Handoff tests switch it on themselves.
func TestMain(m *testing.M) {
	authz.HandoffEnabled = func() bool { return false }
	os.Exit(m.Run())
}
