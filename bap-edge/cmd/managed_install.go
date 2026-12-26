package cmd

// `bapedge managed install|uninstall|verify`: make BAP the administrator-enforced hook for the
// coding agents on a machine. What each client can and cannot be made to do is documented in
// docs/managed-mode.md; keep the two in step.

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"bap-edge/pkg/version"
)

// managedLayout says where everything goes. Tests point it at a temporary directory.
type managedLayout struct {
	goos        string
	installDir  string // bapedge, interceptor, policy, managed-hook.json
	bapDir      string // bapedge's locked configuration
	claudeDir   string
	codexDir    string
	copilotDir  string
	programData string
	run         func(name string, args ...string) error
}

func systemManagedLayout() (managedLayout, error) {
	run := func(name string, args ...string) error {
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %v: %s", name, err, bytes.TrimSpace(out))
		}
		return nil
	}
	switch runtime.GOOS {
	case "linux":
		return managedLayout{goos: "linux", installDir: "/opt/bap", bapDir: "/etc/bap",
			claudeDir: "/etc/claude-code", codexDir: "/etc/codex", copilotDir: "/etc/github-copilot", run: run}, nil
	case "windows":
		// Fixed paths: %ProgramFiles% and %ProgramData% can be changed by whoever sets the environment.
		return managedLayout{goos: "windows", installDir: `C:\Program Files\BAP`, bapDir: `C:\ProgramData\BAP`,
			claudeDir: `C:\Program Files\ClaudeCode`, codexDir: `C:\ProgramData\OpenAI\Codex`,
			copilotDir: `C:\ProgramData\GitHub\Copilot`, programData: `C:\ProgramData`, run: run}, nil
	}
	return managedLayout{}, fmt.Errorf("not supported by BAP on %s yet: managed install is implemented for Windows and Linux", runtime.GOOS)
}

func (l managedLayout) exe(name string) string {
	if l.goos == "windows" {
		name += ".exe"
	}
	return filepath.Join(l.installDir, name)
}

type managedFile struct {
	path string
	data []byte
	mode os.FileMode
}

var managedClients = []string{"claude", "codex", "copilot"}

func (l managedLayout) clientFile(client string) (managedFile, error) {
	hook := l.exe("interceptor")
	posix := func(c string) string {
		return fmt.Sprintf(`"%s" managed-hook --client %s`, filepath.ToSlash(hook), c)
	}
	asJSON := func(p string, v any) (managedFile, error) {
		data, err := json.MarshalIndent(v, "", "  ")
		return managedFile{path: p, data: append(data, '\n'), mode: 0o644}, err
	}
	switch client {
	case "claude":
		return asJSON(filepath.Join(l.claudeDir, "managed-settings.d", "50-bap.json"), map[string]any{
			"allowManagedHooksOnly": true,
			"permissions":           map[string]any{"disableBypassPermissionsMode": "disable"},
			"hooks": map[string]any{"PreToolUse": []any{map[string]any{
				"matcher": "*",
				"hooks": []any{map[string]any{
					"type": "command", "command": posix("claude"), "timeout": 60, "onFailure": "block",
				}},
			}}},
		})
	case "codex":
		dir := l.installDir
		if strings.Contains(dir, "'") {
			return managedFile{}, errors.New("the install directory must not contain a quote")
		}
		managedDirKey, commandKey, command := "managed_dir", "command", posix("codex")
		if l.goos == "windows" {
			managedDirKey, commandKey = "windows_managed_dir", "command_windows"
			// Codex runs this in PowerShell, which needs & before a quoted path; a hook that fails lets the call run.
			command = fmt.Sprintf(`& "%s" managed-hook --client codex`, hook)
		}
		body := fmt.Sprintf(`# Installed by: bapedge managed install
allow_managed_hooks_only = true
allowed_sandbox_modes = ["read-only", "workspace-write"]

[features]
hooks = true

[hooks]
%s = '%s'

[[hooks.PreToolUse]]
matcher = ".*"

[[hooks.PreToolUse.hooks]]
type = "command"
%s = '%s'
timeout = 60
`, managedDirKey, dir, commandKey, command)
		return managedFile{path: filepath.Join(l.codexDir, "requirements.toml"), data: []byte(body), mode: 0o644}, nil
	case "copilot":
		return asJSON(filepath.Join(l.copilotDir, "policy.d", "50-bap.json"), map[string]any{
			"version": 1,
			"hooks": map[string]any{"preToolUse": []any{map[string]any{
				"type":       "command",
				"bash":       posix("copilot"),
				"powershell": fmt.Sprintf(`& '%s' managed-hook --client copilot`, hook),
				"timeoutSec": 60,
			}}},
		})
	}
	return managedFile{}, fmt.Errorf("unknown client %q (supported: %s)", client, strings.Join(managedClients, ", "))
}

type managedInstallOptions struct {
	clients         []string
	bapedge         string
	interceptor     string
	policy          string
	controlPlaneURL string
}

// plan lists every file the install writes. Client configuration comes last, so an install that
// fails part way does not leave an agent pointed at a hook that is not there.
func (l managedLayout) plan(o managedInstallOptions) ([]managedFile, error) {
	var files []managedFile
	add := func(dst, src string, mode os.FileMode) error {
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		files = append(files, managedFile{path: dst, data: data, mode: mode})
		return nil
	}
	if err := add(l.exe("bapedge"), o.bapedge, 0o755); err != nil {
		return nil, err
	}
	if err := add(l.exe("interceptor"), o.interceptor, 0o755); err != nil {
		return nil, err
	}
	policy := filepath.Join(l.installDir, "policy.cedar")
	if err := add(policy, o.policy, 0o644); err != nil {
		return nil, err
	}
	if schema := filepath.Join(filepath.Dir(o.policy), "schema.json"); fileExists(schema) {
		if err := add(filepath.Join(l.installDir, "schema.json"), schema, 0o644); err != nil {
			return nil, err
		}
	}
	hookCfg := map[string]any{"bapedge": l.exe("bapedge"), "policy": policy}
	if l.programData != "" {
		hookCfg["program_data"] = l.programData
	}
	data, err := json.MarshalIndent(hookCfg, "", "  ")
	if err != nil {
		return nil, err
	}
	files = append(files, managedFile{path: filepath.Join(l.installDir, "managed-hook.json"), data: append(data, '\n'), mode: 0o644})
	lock, err := json.MarshalIndent(map[string]any{
		"lock_endpoints": true, "enforcement_mode": "enforce", "controlplane_url": o.controlPlaneURL,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	files = append(files, managedFile{path: filepath.Join(l.bapDir, "config.json"), data: append(lock, '\n'), mode: 0o644})
	for _, client := range o.clients {
		f, err := l.clientFile(client)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	return files, nil
}

// ownedDirs are the directories that must not be writable by ordinary users. On Windows any user
// can create folders under ProgramData, so one that already exists may belong to somebody else.
func (l managedLayout) ownedDirs(clients []string) []string {
	dirs := []string{l.installDir, l.bapDir}
	for _, client := range clients {
		switch client {
		case "claude":
			dirs = append(dirs, l.claudeDir)
		case "codex":
			dirs = append(dirs, l.codexDir)
		case "copilot":
			dirs = append(dirs, l.copilotDir)
		}
	}
	return dirs
}

func (l managedLayout) lockDir(dir string) error {
	if l.goos == "windows" {
		icacls := `C:\Windows\System32\icacls.exe`
		if err := l.run(icacls, dir, "/setowner", "*S-1-5-32-544", "/T", "/L"); err != nil {
			return err
		}
		if err := l.run(icacls, dir, "/reset", "/T", "/L"); err != nil {
			return err
		}
		return l.run(icacls, dir, "/inheritance:r", "/grant:r",
			"*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
	}
	if err := l.run("chown", "-R", "-h", "root:root", dir); err != nil {
		return err
	}
	return l.run("chmod", "-R", "go-w", dir)
}

func (l managedLayout) install(o managedInstallOptions) ([]string, error) {
	files, err := l.plan(o)
	if err != nil {
		return nil, err
	}
	// Look at everything before writing anything.
	var conflicts []string
	for _, f := range files {
		existing, err := os.ReadFile(f.path)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return nil, err
		case !bytes.Equal(existing, f.data):
			conflicts = append(conflicts, f.path)
		}
	}
	if len(conflicts) > 0 {
		return nil, fmt.Errorf("nothing was changed. These files already exist with different contents:\n  %s\nMerge or remove them yourself, or run `bapedge managed uninstall` if an earlier BAP install wrote them", strings.Join(conflicts, "\n  "))
	}
	for _, dir := range l.ownedDirs(o.clients) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("%w (are you running as Administrator or root?)", err)
		}
		if err := l.lockDir(dir); err != nil {
			return nil, fmt.Errorf("could not restrict %s to administrators: %w", dir, err)
		}
	}
	var written []string
	for _, f := range files {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			return written, err
		}
		if err := os.WriteFile(f.path, f.data, f.mode); err != nil {
			return written, err
		}
		written = append(written, f.path)
	}
	return written, nil
}

// uninstall removes the client configuration first, then BAP's own files. A client file that no
// longer looks like ours is left alone and reported.
func (l managedLayout) uninstall() (removed, kept []string, err error) {
	for _, client := range managedClients {
		f, ferr := l.clientFile(client)
		if ferr != nil {
			return removed, kept, ferr
		}
		existing, rerr := os.ReadFile(f.path)
		if errors.Is(rerr, os.ErrNotExist) {
			continue
		}
		if rerr != nil {
			return removed, kept, rerr
		}
		if !bytes.Equal(existing, f.data) {
			kept = append(kept, f.path)
			continue
		}
		if rerr := os.Remove(f.path); rerr != nil {
			return removed, kept, rerr
		}
		removed = append(removed, f.path)
	}
	if len(kept) > 0 {
		return removed, kept, nil // something may still call the hook; leave the hook in place
	}
	own := []string{filepath.Join(l.bapDir, "config.json"), filepath.Join(l.installDir, "managed-hook.json"),
		filepath.Join(l.installDir, "policy.cedar"), filepath.Join(l.installDir, "schema.json"),
		l.exe("interceptor"), l.exe("bapedge")}
	for _, p := range own {
		rerr := os.Remove(p)
		switch {
		case rerr == nil:
			removed = append(removed, p)
		case errors.Is(rerr, os.ErrNotExist):
		default:
			return removed, kept, rerr
		}
	}
	return removed, kept, nil
}

const managedUsage = `Usage:
  bapedge managed install --server <control-plane-url> --interceptor <path> --policy <policy.cedar>
                          [--clients claude,codex,copilot] [--allow-dev-build]
  bapedge managed verify  [--clients claude,codex,copilot]
  bapedge managed uninstall

install and uninstall need Administrator (Windows) or root (Linux).
verify is meant to be run as the ordinary user who will be governed.
See docs/managed-mode.md for what this does and does not protect against.
`

// RunManaged implements `bapedge managed`.
func RunManaged(args []string) error {
	if len(args) == 0 {
		fmt.Print(managedUsage)
		return nil
	}
	layout, err := systemManagedLayout()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("managed "+args[0], flag.ContinueOnError)
	clientList := fs.String("clients", strings.Join(managedClients, ","), "comma-separated clients")
	server := fs.String("server", "", "control plane URL to lock this machine to")
	interceptor := fs.String("interceptor", "", "path of the interceptor binary to install")
	policy := fs.String("policy", "", "path of the Cedar policy to install")
	allowDev := fs.Bool("allow-dev-build", false, "install a bapedge that still has developer overrides compiled in")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	var clients []string
	for _, c := range strings.Split(*clientList, ",") {
		if c = strings.ToLower(strings.TrimSpace(c)); c == "" {
			continue
		}
		if !slices.Contains(managedClients, c) {
			return fmt.Errorf("%s: not supported by BAP managed mode (supported: %s). See docs/managed-mode.md", c, strings.Join(managedClients, ", "))
		}
		clients = append(clients, c)
	}
	if len(clients) == 0 {
		return errors.New("no clients selected")
	}

	switch args[0] {
	case "install":
		if *server == "" || *interceptor == "" || *policy == "" {
			return errors.New("install needs --server, --interceptor and --policy")
		}
		if version.AllowDevOverrides != "false" && !*allowDev {
			return errors.New("this bapedge has developer overrides compiled in, so the governed user could switch enforcement off. Install a release build, or pass --allow-dev-build for a pilot with trusted users")
		}
		self, err := os.Executable()
		if err != nil {
			return err
		}
		written, err := layout.install(managedInstallOptions{clients: clients, bapedge: self,
			interceptor: *interceptor, policy: *policy, controlPlaneURL: *server})
		for _, p := range written {
			fmt.Println("wrote   ", p)
		}
		if err != nil {
			return err
		}
		fmt.Println("\nInstalled. Restart the agents, then run as the governed user:")
		fmt.Printf("  %s managed verify\n", layout.exe("bapedge"))
		return nil
	case "uninstall":
		removed, kept, err := layout.uninstall()
		for _, p := range removed {
			fmt.Println("removed ", p)
		}
		for _, p := range kept {
			fmt.Println("kept    ", p, "(changed since install; remove it yourself, then run uninstall again)")
		}
		return err
	case "verify":
		failed := layout.verify(clients, os.Stdout, runManagedProbe)
		if failed > 0 {
			return fmt.Errorf("%d check(s) failed", failed)
		}
		return nil
	}
	fmt.Print(managedUsage)
	return fmt.Errorf("unknown subcommand %q", args[0])
}
