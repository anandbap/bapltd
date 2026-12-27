package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// A portable install is a folder holding the programs and a marker file. Programs beside the marker
// keep their state there. See docs/superpowers/specs/2026-12-26-portable-install-design.md.
// cchook/portable.go is the hook's copy.

const portableMarker = "bap-portable"

// portableVars are every variable applyPortable sets or removes.
var portableVars = []string{
	"BAP_STATE_DIR", "BAP_ZSP_DIR", "BAP_POLICY_DIR", "BAP_CONFIG", "BAP_CREDENTIALS", "BAP_GLOBAL_PERMISSIONS", "BAP_EDGE_BIN",
	"BAP_SERVER_URL", "BAP_CONTROL_PLANE_URL", "BAP_CONTROLPLANE_URL", "LTD_SERVER_URL", "BAP_GATEWAY_URL", "LTD_GATEWAY_URL",
	"BAP_ENVOY_URL", "BAP_ADMIN_TOKEN", "BAP_SESSION_TOKEN", "BAP_PROOFKEY_STORE",
}

// PortableRoot is the portable folder this program runs from, or "" for a regular install.
func PortableRoot() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	return rootFor(filepath.Dir(exe))
}

// rootFor also finds the folder from its own plugin adapters, in <root>/plugins/<agent>/scripts.
// No other parent is searched: a marker higher up must not turn a regular install into a sandbox.
func rootFor(exeDir string) string {
	if root := markedDir(exeDir); root != "" {
		return root
	}
	plugins := filepath.Dir(filepath.Dir(exeDir))
	if filepath.Base(exeDir) == "scripts" && filepath.Base(plugins) == "plugins" {
		return markedDir(filepath.Dir(plugins))
	}
	return ""
}

func markedDir(dir string) string {
	if fi, err := os.Stat(filepath.Join(dir, portableMarker)); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	return dir
}

// EdgeCommand is how a message tells a person to run this program. A portable one gives its full path,
// because a bare "bapedge" would be missing or be the regular install.
func EdgeCommand() string { return edgeCommand(PortableRoot()) }

func edgeCommand(root string) string {
	if root == "" {
		return "bapedge"
	}
	name := "bapedge"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.ToSlash(filepath.Join(root, name))
	if !strings.ContainsAny(path, " '&();$`") {
		return path
	}
	if runtime.GOOS == "windows" { // PowerShell
		return "& '" + strings.ReplaceAll(path, "'", "''") + "'"
	}
	return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
}

// ProfileHome is the profile folder whose BAP settings apply: none in a portable install.
// Do not use it to find files that need protecting; those stay under the real profile.
func ProfileHome() (string, error) {
	if PortableRoot() != "" {
		return "", os.ErrNotExist
	}
	return os.UserHomeDir()
}

// ApplyPortable points every BAP location at the portable folder, replacing inherited values, so
// that nothing from a regular install is read or written. Call it first in main.
func ApplyPortable() { applyPortable(PortableRoot()) }

func applyPortable(root string) {
	if root == "" {
		return
	}
	for _, name := range portableVars {
		_ = os.Unsetenv(name)
	}
	dir := filepath.Join(root, ".bapstate")
	edge := "bapedge"
	if runtime.GOOS == "windows" {
		edge += ".exe"
	}
	for name, value := range map[string]string{
		"BAP_STATE_DIR":          dir,
		"BAP_ZSP_DIR":            filepath.Join(dir, "zsp"),
		"BAP_POLICY_DIR":         filepath.Join(dir, "policy"),
		// BAP_CONFIG stays unset: a config named by variable may not set the approval mode.
		"BAP_CREDENTIALS":        filepath.Join(dir, "credentials.json"),
		"BAP_GLOBAL_PERMISSIONS": filepath.Join(dir, "global_permissions.json"),
		"BAP_EDGE_BIN":           filepath.Join(root, edge),
	} {
		_ = os.Setenv(name, value)
	}
	// The folder's server beats one named by a file in whatever project this runs from.
	// A locked managed config still wins over this.
	var cfg struct {
		URL     string `json:"controlplane_url"`
		Gateway string `json:"gateway_url"`
	}
	if data, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil && json.Unmarshal(data, &cfg) == nil {
		if url := strings.TrimSpace(cfg.URL); url != "" {
			_ = os.Setenv("BAP_SERVER_URL", url)
		}
		if url := strings.TrimSpace(cfg.Gateway); url != "" {
			_ = os.Setenv("BAP_GATEWAY_URL", url)
		}
	}
}
