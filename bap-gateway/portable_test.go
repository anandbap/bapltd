package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPortableGatewayKeepsToItsFolder(t *testing.T) {
	root := t.TempDir()
	if markedDir(root) != "" {
		t.Fatal("a folder without the marker is a regular install")
	}
	for name, text := range map[string]string{"bap-portable": "", "server/.bap-gateway-token": "sandbox-token\n"} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range portableVars {
		t.Setenv(name, "regular-install")
	}
	host, pid, audit := listenHost, legacyPIDFile, legacyAudit
	t.Cleanup(func() { listenHost, legacyPIDFile, legacyAudit = host, pid, audit })

	applyPortable(markedDir(root))

	if cp, port := resolveConfig(); cp != "http://127.0.0.1:18080" || port != 19090 {
		t.Fatalf("server %q, port %d", cp, port)
	}
	if got := os.Getenv("BAP_GATEWAY_TOKEN"); got != "sandbox-token" {
		t.Fatalf("token = %q", got)
	}
	if got := gatewayStateDir(); got != filepath.Join(root, ".bapstate") {
		t.Fatalf("state = %q", got)
	}
	if _, ok := os.LookupEnv("BAP_GITHUB_TOKEN"); ok {
		t.Fatal("the regular install's GitHub token must not reach the sandbox")
	}
	if listenHost != "127.0.0.1" || legacyPIDFile != "" {
		t.Fatal("a sandbox gateway listens locally and ignores the current folder's process file")
	}
}
