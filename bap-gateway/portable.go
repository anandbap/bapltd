package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// A portable install is a folder holding the programs and a "bap-portable" marker file. The gateway
// beside the marker keeps to that folder. See docs/superpowers/specs/2026-12-26-portable-install-design.md.

// The port a portable gateway uses, so that a regular one on 9090 can keep running.
const portableGatewayPort = "19090"

// These change in a portable install. The two file names are looked up in the current folder, where
// they would belong to another install; "" matches no file.
var (
	listenHost    = ""
	legacyPIDFile = "bap-gateway.pid"
	legacyAudit   = "ltd-audit.jsonl"
)

// portableVars are the regular install's settings, none of which may reach the sandbox gateway.
var portableVars = []string{
	"BAP_STATE_DIR", "BAP_CONFIG", "BAP_SERVER_URL", "BAP_CONTROL_PLANE_URL", "BAP_CONTROLPLANE_URL",
	"BAP_GATEWAY_PORT", "PORT", "BAP_SECRET_KEY", "BAP_ADMIN_TOKEN", "BAP_SESSION_TOKEN", "BAP_GATEWAY_TOKEN",
	"BAP_BACKEND_TOKEN", "BAP_GITHUB_TOKEN", "BAP_GITHUB_TOKEN_FILE", "BAP_TELEMETRY_TOKEN",
	"BAP_GATEWAY_AUDIENCE", "BAP_GRANT_ISSUER", "BAP_GRANT_ISSUER_JWKS", "BAP_GATEWAY_PUBLIC_URL",
	"BAP_GATEWAY_APIS", "BAP_GATEWAY_MIN_ASSURANCE", "BAP_GATEWAY_IDENTITY", "BAP_GATEWAY_TLS_CERT", "BAP_GATEWAY_TLS_KEY",
	"BAP_MCP_RESOURCE", "BAP_MCP_BACKEND", "BAP_APPROVED_TENANTS", "BAP_INSECURE_SKIP_VERIFY",
}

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

// applyPortable settles the server address and port as variables, which resolveConfig ranks above any
// config file it finds.
func applyPortable(root string) {
	if root == "" {
		return
	}
	for _, name := range portableVars {
		_ = os.Unsetenv(name)
	}
	dir := filepath.Join(root, ".bapstate")
	server := "http://127.0.0.1:18080"
	var cfg struct {
		URL string `json:"controlplane_url"`
	}
	if data, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil && json.Unmarshal(data, &cfg) == nil && strings.TrimSpace(cfg.URL) != "" {
		server = strings.TrimSpace(cfg.URL)
	}
	_ = os.Setenv("BAP_STATE_DIR", dir)
	_ = os.Setenv("BAP_SERVER_URL", server)
	_ = os.Setenv("BAP_GATEWAY_PORT", portableGatewayPort)
	// Shared with the folder's control plane, which refuses to spend a grant without it.
	if token, err := os.ReadFile(filepath.Join(root, "server", ".bap-gateway-token")); err == nil {
		_ = os.Setenv("BAP_GATEWAY_TOKEN", strings.TrimSpace(string(token)))
	}
	listenHost, legacyPIDFile, legacyAudit = "127.0.0.1", "", ""
}
