package state

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPortableFolderReplacesInheritedLocations(t *testing.T) {
	root := t.TempDir()
	if markedDir(root) != "" {
		t.Fatal("a folder without the marker is a regular install")
	}
	if err := os.Mkdir(filepath.Join(root, ".bapstate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if markedDir(root) != "" {
		t.Fatal(".bapstate alone must not mean portable: ~/bin has one")
	}
	if err := os.WriteFile(filepath.Join(root, portableMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	adapter := filepath.Join(root, "plugins", "claude", "scripts")
	if rootFor(adapter) != root {
		t.Fatal("the folder's plugin adapter belongs to the folder")
	}
	if rootFor(filepath.Join(root, "nested", "bin")) != "" {
		t.Fatal("a marker higher up must not apply to other programs")
	}
	if edgeCommand("") != "bapedge" {
		t.Fatal("a regular install is named bapedge")
	}
	if got := edgeCommand(root); !strings.Contains(got, filepath.ToSlash(filepath.Join(root, "bapedge"))) {
		t.Fatalf("a portable install is named by its path, got %q", got)
	}
	if got := edgeCommand(filepath.Join(root, "my box")); !strings.Contains(got, "'") {
		t.Fatalf("a path with a space must be quoted, got %q", got)
	}
	for _, name := range portableVars {
		t.Setenv(name, "regular-install")
	}
	applyPortable(markedDir(root))
	if got := os.Getenv("BAP_CREDENTIALS"); got != filepath.Join(root, ".bapstate", "credentials.json") {
		t.Fatalf("credentials = %q", got)
	}
	if got := os.Getenv("BAP_STATE_DIR"); got != filepath.Join(root, ".bapstate") {
		t.Fatalf("state = %q", got)
	}
	if _, ok := os.LookupEnv("BAP_SERVER_URL"); ok {
		t.Fatal("an inherited server address must be dropped")
	}
	if err := os.WriteFile(filepath.Join(root, ".bapstate", "config.json"), []byte(`{"gateway_url":"http://127.0.0.1:19090"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	applyPortable(root)
	if got := os.Getenv("BAP_GATEWAY_URL"); got != "http://127.0.0.1:19090" {
		t.Fatalf("gateway = %q", got)
	}
}
