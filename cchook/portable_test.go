package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHookPortableFolderReplacesInheritedLocations(t *testing.T) {
	root := t.TempDir()
	if markedDir(root) != "" {
		t.Fatal("a folder without the marker is a regular install")
	}
	state := filepath.Join(root, ".bapstate")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{
		filepath.Join(root, "bap-portable"): "",
		filepath.Join(state, "config.json"): `{"controlplane_url":"http://127.0.0.1:18080"}`,
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if portableEdgeOnly(root, "bapedge") == nil || portableEdgeOnly(root, `"`+filepath.ToSlash(filepath.Join(root, "bapedge.exe"))+`"`) != nil {
		t.Fatal("only the folder's own bapedge may run")
	}
	for _, name := range portableVars {
		t.Setenv(name, "regular-install")
	}
	applyPortable(markedDir(root))
	if got := os.Getenv("BAP_STATE_DIR"); got != state {
		t.Fatalf("state = %q", got)
	}
	if got := os.Getenv("BAP_SERVER_URL"); got != "http://127.0.0.1:18080" {
		t.Fatalf("server = %q", got)
	}
	if got := os.Getenv("BAP_PROOFKEY_STORE"); got != "" {
		t.Fatalf("proof key store = %q", got)
	}
	if path, err := globalPermissionsPath(); err != nil || path != filepath.Join(state, "global_permissions.json") {
		t.Fatalf("global permissions = %q %v", path, err)
	}
}
