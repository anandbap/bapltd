package authz

import (
	"path/filepath"
	"testing"
	"time"
)

func TestTrustedPathsExpire(t *testing.T) {
	ws, outside := t.TempDir(), t.TempDir()
	t.Setenv("BAP_GLOBAL_PERMISSIONS", filepath.Join(t.TempDir(), "global.json"))
	trusted := func() bool {
		ok, _ := IsTargetAuthorized(ws, "s", outside, "write")
		return ok
	}
	if err := GrantPermission(ws, "s", outside, "project", []string{"write"}); err != nil {
		t.Fatal(err)
	}
	if !trusted() {
		t.Fatal("a fresh grant must hold")
	}
	file := filepath.Join(ws, ".bap", "project_permissions.json")
	for name, until := range map[string]time.Time{
		"expired": time.Now().Add(-time.Minute),
		"undated": {},
		"forever": time.Now().AddDate(50, 0, 0),
	} {
		perms := readPermissionsFile(file)
		perms[0].Until = until
		if err := writePermissionsFile(file, perms); err != nil {
			t.Fatal(err)
		}
		if trusted() {
			t.Errorf("%s grant was accepted", name)
		}
	}
	if err := GrantPermission(ws, "s", outside, "project", []string{"write"}); err != nil || !trusted() {
		t.Fatalf("granting again must renew: %v", err)
	}
	if err := GrantPermissionFor(ws, "s", outside, "project", []string{"write"}, 2); err == nil {
		t.Error("2 months is not a choice")
	}
}
