package cmd

import (
	"strings"
	"testing"

	"bap-edge/pkg/version"
)

func TestStatusShowsEnforcementMode(t *testing.T) {
	t.Setenv("BAP_ENFORCEMENT_MODE", "audit")
	got := resolveStatusEnforcement()
	if got.Locked {
		t.Skip("a locked managed config decides the mode on this machine")
	}
	want := "enforce"
	if version.AuditModeAvailable() {
		want = "audit"
	}
	if got.Mode != want || got.Configured != "audit" || !strings.Contains(got.Source, "BAP_ENFORCEMENT_MODE") {
		t.Fatalf("got %+v, want mode %q from BAP_ENFORCEMENT_MODE", got, want)
	}
	if !strings.HasPrefix(got.describe(), strings.ToUpper(want)) {
		t.Fatalf("describe() = %q", got.describe())
	}

	t.Setenv("BAP_ENFORCEMENT_MODE", "enforce")
	if got := resolveStatusEnforcement(); got.Mode != "enforce" || !strings.HasPrefix(got.describe(), "ENFORCE [") {
		t.Fatalf("enforce: got %+v / %q", got, got.describe())
	}
}
