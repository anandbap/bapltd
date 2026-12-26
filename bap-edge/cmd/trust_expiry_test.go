package cmd

import (
	"path/filepath"
	"testing"
	"time"

	"bap-edge/internal/authz"
)

// --months takes a value and may follow the path.
func TestTrustTakesMonthsAfterThePath(t *testing.T) {
	t.Setenv("BAP_IN_BROKER", "")
	t.Setenv("BAP_GLOBAL_PERMISSIONS", filepath.Join(t.TempDir(), "global.json"))
	folder := t.TempDir()
	if err := RunTrust([]string{"--global", folder, "--months", "3"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range authz.ListAllPermissions(t.TempDir(), "s") {
		if p.Until.After(time.Now().AddDate(0, 2, 0)) {
			return
		}
	}
	t.Fatal("no three-month permission was recorded")
}
