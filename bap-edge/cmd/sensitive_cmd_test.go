package cmd

import "testing"

func TestRunSensitivePathUsage(t *testing.T) {
	if err := RunSensitivePath(nil); err == nil {
		t.Fatal("a missing target must be an error, which the hook reads as yes")
	}
	if err := RunSensitivePath([]string{"--target", ".github/workflows/ci.yml"}); err != nil {
		t.Fatal(err)
	}
}
