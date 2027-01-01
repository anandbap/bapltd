package main

import (
	"log"
	"os"
	"path/filepath"
	"strings"
)

// A portable install is a folder holding the programs and a "bap-portable" marker file. The control
// plane beside the marker keeps its database, keys, token and process file in <folder>/server.
// See docs/superpowers/specs/2026-12-26-portable-install-design.md.

// The port a portable server uses, so that a regular server on 8080 can keep running.
const portablePort = 18080

// defaultPort and listenHost change in a portable install.
var (
	defaultPort = 8080
	listenHost  = ""
)

var portable bool

func portableRoot() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	return markedDir(filepath.Dir(exe))
}

func markedDir(dir string) string {
	if fi, err := os.Stat(filepath.Join(dir, "bap-portable")); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	return dir
}

func applyPortable(root string) error {
	if root == "" {
		return nil
	}
	dir := filepath.Join(root, "server")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chdir(dir); err != nil {
		return err
	}
	// Settings for a regular server must not reach the sandbox one.
	for _, name := range []string{"BAP_ADMIN_TOKEN", "BAP_DB_PATH", "BAP_DB_URL", "BAP_SECRET_KEY", "BAP_MCP_CONFIG", "BAP_ALLOW_REMOTE_ADMIN", "PORT", "BAP_PORT", "BAP_GATEWAY_TOKEN"} {
		_ = os.Unsetenv(name)
	}
	_ = os.Setenv("BAP_STATE_DIR", dir)
	// Clients use this address, so identity tokens must name it too.
	_ = os.Setenv("BAP_ISSUER_URL", "http://127.0.0.1:18080")
	// The folder's gateway: its address for status, and the token it presents to spend a grant.
	_ = os.Setenv("BAP_GATEWAY_URL", "http://127.0.0.1:19090")
	_ = os.Setenv("BAP_GRANT_AUDIENCE", "http://127.0.0.1:19090")
	if token, err := os.ReadFile(filepath.Join(dir, ".bap-gateway-token")); err == nil {
		_ = os.Setenv("BAP_GATEWAY_TOKEN", strings.TrimSpace(string(token)))
	}
	portable, defaultPort, listenHost = true, portablePort, "127.0.0.1"
	return nil
}

// mustApplyPortable stops the server rather than let it run on a regular install's files.
func mustApplyPortable() {
	if err := applyPortable(portableRoot()); err != nil {
		log.Fatalf("[bapcontrolplane] portable folder is unusable: %v", err)
	}
}
