package egress

import (
	"os"
	"os/exec"
	"testing"
)

// TestChildProbe is run by the test below in a process of its own.
func TestChildProbe(t *testing.T) {
	if os.Getenv("BAP_CHILD_PROBE") != "1" {
		t.Skip("run by TestRestrictedProgramCannotStartAnother")
	}
	if exec.Command("cmd.exe", "/c", "exit 0").Run() != nil {
		os.Exit(7)
	}
	os.Exit(0)
}

func TestRestrictedProgramCannotStartAnother(t *testing.T) {
	argv := []string{os.Args[0], "-test.run=^TestChildProbe$"}
	env := append(os.Environ(), "BAP_CHILD_PROBE=1")

	// Unrestricted, the probe starts its child, so a 7 below means the restriction did it.
	control := exec.Command(argv[0], argv[1:]...)
	control.Env = env
	if err := control.Run(); err != nil {
		t.Fatalf("unrestricted probe: %v", err)
	}

	code, err := runWithoutChildren(argv, env)
	if err != nil || code != 7 {
		t.Fatalf("restricted probe: code %d, %v; want 7, which says its child was refused", code, err)
	}
}
