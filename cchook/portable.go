package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// The hook's copy of bap-edge/internal/state/portable.go: keep the two in step.

// portableVars are every variable applyPortable sets or removes.
var portableVars = []string{
	"BAP_STATE_DIR", "BAP_ZSP_DIR", "BAP_POLICY_DIR", "BAP_CONFIG", "BAP_CREDENTIALS", "BAP_GLOBAL_PERMISSIONS", "BAP_EDGE_BIN",
	"BAP_SERVER_URL", "BAP_CONTROL_PLANE_URL", "BAP_CONTROLPLANE_URL", "LTD_SERVER_URL", "BAP_GATEWAY_URL", "LTD_GATEWAY_URL",
	"BAP_ENVOY_URL", "BAP_ADMIN_TOKEN", "BAP_SESSION_TOKEN", "BAP_PROOFKEY_STORE",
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

func applyPortable(root string) {
	if root == "" {
		return
	}
	// Nothing inherited from a regular install reaches the sandbox.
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

// portableEdgeOnly refuses a bapedge other than the folder's: a bare name finds the regular install.
func portableEdgeOnly(root, word string) error {
	if root == "" {
		return nil
	}
	word = strings.Trim(word, `"'`)
	want := filepath.Join(root, "bapedge")
	got := strings.TrimSuffix(filepath.Clean(filepath.FromSlash(word)), ".exe")
	if strings.EqualFold(got, want) {
		return nil
	}
	return brokerExecError("this is a portable install; run it as \"%s\"", filepath.ToSlash(filepath.Join(root, "bapedge")))
}

// brokerExecWord is how a rewritten shell command names bapedge. A regular install may use the bare
// name when it is on PATH; a portable one never may, because that name belongs to the regular install.
func brokerExecWord(root, ltdBin, tool string) string {
	if root == "" {
		base := filepath.Base(ltdBin)
		if found, err := exec.LookPath(base); err == nil && found != "" {
			return base
		}
	}
	word := ltdBin
	if abs, err := filepath.Abs(ltdBin); err == nil {
		word = abs
	}
	switch strings.ToLower(tool) {
	case "bash", "sh", "zsh":
		word = filepath.ToSlash(word)
	}
	if root != "" {
		word = filepath.ToSlash(word) // every shell takes it, and no backslash is read as an escape
	}
	if strings.Contains(word, " ") {
		if strings.EqualFold(tool, "powershell") || strings.EqualFold(tool, "pwsh") {
			return `& "` + word + `"`
		}
		return `"` + word + `"`
	}
	return word
}

// userSettingsHome is the profile folder whose BAP settings apply: none in a portable install.
// Do not use it to find files that need protecting; those stay under the real profile.
func userSettingsHome() (string, error) {
	if portableRoot() != "" {
		return "", os.ErrNotExist
	}
	return os.UserHomeDir()
}

func globalPermissionsPath() (string, error) {
	if path := os.Getenv("BAP_GLOBAL_PERMISSIONS"); path != "" {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".bap", "global_permissions.json"), nil
}
