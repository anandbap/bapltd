//go:build !windows

package cmd

import (
	"os"
	"testing"
)

// The Windows TestMain lives with the AppContainer tests; this is the same isolation elsewhere.
func TestMain(m *testing.M) {
	if d, err := os.MkdirTemp("", "bapstate"); err == nil {
		os.Setenv("BAP_STATE_DIR", d)
	}
	cleanup := isolateFromWorkstation()
	code := m.Run()
	cleanup()
	os.Exit(code)
}
