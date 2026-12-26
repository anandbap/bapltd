package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTrustedPathsExpire(t *testing.T) {
	ws, outside := t.TempDir(), t.TempDir()
	t.Setenv("BAP_GLOBAL_PERMISSIONS", filepath.Join(t.TempDir(), "global.json"))
	file := filepath.Join(ws, ".bap", "project_permissions.json")
	if err := grantTargetPermission(ws, "s", outside, "project", []string{"write"}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := isTargetAuthorized(ws, "s", outside, "write"); !ok {
		t.Fatal("a fresh grant must hold")
	}
	for _, until := range []time.Time{time.Now().Add(-time.Minute), {}} {
		data, _ := json.Marshal(map[string]any{"trusted_paths": []PathPermission{{Path: outside, Actions: []string{"write"}, Scope: "project", Until: until}}})
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if ok, _ := isTargetAuthorized(ws, "s", outside, "write"); ok {
			t.Errorf("a grant until %v was accepted", until)
		}
	}
	if err := grantTargetPermission(ws, "s", outside, "project", []string{"write"}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := isTargetAuthorized(ws, "s", outside, "write"); !ok {
		t.Fatal("granting again must renew")
	}
}
