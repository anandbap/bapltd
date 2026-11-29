package main

import (
	"os"
	"testing"
)

// TestMain keeps the workstation's own enforcement mode from deciding what these tests see.
func TestMain(m *testing.M) {
	os.Setenv("BAP_ENFORCEMENT_MODE", "enforce")
	os.Exit(m.Run())
}
