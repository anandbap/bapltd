package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPortableServerStaysInItsFolder(t *testing.T) {
	root := t.TempDir()
	if markedDir(root) != "" {
		t.Fatal("a folder without the marker is a regular install")
	}
	if err := os.WriteFile(filepath.Join(root, "bap-portable"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(wd)
		portable, defaultPort, listenHost = false, 8080, ""
	})
	for _, name := range []string{"BAP_ADMIN_TOKEN", "BAP_DB_PATH", "BAP_DB_URL", "BAP_SECRET_KEY", "BAP_MCP_CONFIG", "BAP_ALLOW_REMOTE_ADMIN", "PORT", "BAP_PORT", "BAP_STATE_DIR", "BAP_ISSUER_URL"} {
		t.Setenv(name, "regular-install")
	}
	if err := applyPortable(markedDir(root)); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("BAP_DB_PATH"); got != "" {
		t.Fatalf("database path = %q", got)
	}
	if got := pidPath(); got != "bap-controlplane.pid" {
		t.Fatalf("process file = %q", got)
	}
	if defaultPort != portablePort || listenHost != "127.0.0.1" {
		t.Fatalf("listening on %s:%d", listenHost, defaultPort)
	}
}
