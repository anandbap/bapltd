//go:build windows

package identityd

import (
	"os"
	"os/exec"
	"slices"
	"testing"
)

// A launch is checked while its process is still suspended.
func TestTheEnvironmentOfAHeldProcessIsRead(t *testing.T) {
	child := exec.Command(os.Args[0], "-test.run=^TestSleepingChild$")
	child.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "BAP_TEST_MARKER=1"}
	held, err := StartHeld(child)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Abort()
	environ, err := environment(child.Process.Pid)
	if err != nil || !slices.Contains(environ, "BAP_TEST_MARKER=1") {
		t.Fatalf("%v %v", environ, err)
	}
}
