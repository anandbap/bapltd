package cmd

import (
	"os"
	"strings"
	"testing"

	"bap-edge/internal/audit"
)

func TestDangerRefusalIsAudited(t *testing.T) {
	t.Setenv("BAP_STATE_DIR", t.TempDir())
	const id, why = "audit-mode", "refused for this test only"
	dangerRefusalsLogged.Delete(id)
	t.Cleanup(func() { dangerRefusalsLogged.Delete(id) })

	gate := auditedDangerGate(func(string) (bool, string) { return false, why })
	for range 2 {
		if ok, got := gate(id); ok || got != why {
			t.Fatalf("the gate's answer changed: %v %q", ok, got)
		}
	}

	data, err := os.ReadFile(audit.DefaultLogPath())
	if err != nil {
		t.Fatalf("nothing was logged: %v", err)
	}
	if n := strings.Count(string(data), `"reason":"danger-zone option audit-mode refused: `+why); n != 1 {
		t.Fatalf("want one record of the refusal, got %d in:\n%s", n, data)
	}
}
