package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func managedTestLayout(t *testing.T) (managedLayout, managedInstallOptions, *[]string) {
	t.Helper()
	root := t.TempDir()
	var ran []string
	l := managedLayout{goos: runtime.GOOS,
		installDir: filepath.Join(root, "install"), bapDir: filepath.Join(root, "bap"),
		claudeDir: filepath.Join(root, "claude"), codexDir: filepath.Join(root, "codex"), copilotDir: filepath.Join(root, "copilot"),
		run: func(name string, args ...string) error {
			ran = append(ran, name+" "+strings.Join(args, " "))
			return nil
		}}
	src := t.TempDir()
	o := managedInstallOptions{clients: managedClients, controlPlaneURL: "https://cp.example.test",
		bapedge: filepath.Join(src, "bapedge"), interceptor: filepath.Join(src, "interceptor"), policy: filepath.Join(src, "policy.cedar")}
	for _, p := range []string{o.bapedge, o.interceptor, o.policy} {
		if err := os.WriteFile(p, []byte("source "+filepath.Base(p)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return l, o, &ran
}

func TestManagedInstallWritesEverythingClientsLast(t *testing.T) {
	l, o, ran := managedTestLayout(t)
	written, err := l.install(o)
	if err != nil {
		t.Fatal(err)
	}
	var clientFiles []string
	for _, c := range managedClients {
		f, _ := l.clientFile(c)
		clientFiles = append(clientFiles, f.path)
	}
	if !slices.Equal(written[len(written)-len(clientFiles):], clientFiles) {
		t.Fatalf("client configuration must be written last: %v", written)
	}
	for _, dir := range l.ownedDirs(o.clients) {
		if !slices.ContainsFunc(*ran, func(cmd string) bool { return strings.Contains(cmd, dir) }) {
			t.Errorf("%s was not restricted to administrators", dir)
		}
	}
	var lock struct {
		Locked bool   `json:"lock_endpoints"`
		Mode   string `json:"enforcement_mode"`
		URL    string `json:"controlplane_url"`
	}
	data, err := os.ReadFile(filepath.Join(l.bapDir, "config.json"))
	if err != nil || json.Unmarshal(data, &lock) != nil || !lock.Locked || lock.Mode != "enforce" || lock.URL != o.controlPlaneURL {
		t.Fatalf("locked config: %s %v", data, err)
	}
	// Running the same install again is fine.
	if _, err := l.install(o); err != nil {
		t.Fatalf("reinstall: %v", err)
	}
}

func TestManagedInstallTouchesNothingOnConflict(t *testing.T) {
	l, o, ran := managedTestLayout(t)
	theirs := filepath.Join(l.codexDir, "requirements.toml")
	if err := os.MkdirAll(l.codexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(theirs, []byte("# the company's own"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := l.install(o); err == nil || !strings.Contains(err.Error(), theirs) {
		t.Fatalf("expected a conflict naming %s, got %v", theirs, err)
	}
	if data, _ := os.ReadFile(theirs); string(data) != "# the company's own" {
		t.Fatal("an existing file was overwritten")
	}
	if len(*ran) != 0 {
		t.Fatalf("permissions were changed before the conflict was reported: %v", *ran)
	}
	if _, err := os.Stat(l.installDir); !os.IsNotExist(err) {
		t.Fatal("files were installed despite the conflict")
	}
}

func TestManagedClientFiles(t *testing.T) {
	l := managedLayout{goos: "linux", installDir: "/opt/bap", claudeDir: "/c", codexDir: "/x", copilotDir: "/g"}
	claude, err := l.clientFile("claude")
	if err != nil || !json.Valid(claude.data) {
		t.Fatal(err)
	}
	for _, want := range []string{`"allowManagedHooksOnly": true`, `"onFailure": "block"`, `"matcher": "*"`, `"disableBypassPermissionsMode": "disable"`, `"args": [`, `"managed-hook"`, `"claude"`} {
		if !strings.Contains(string(claude.data), want) {
			t.Errorf("claude configuration is missing %s", want)
		}
	}
	codex, err := l.clientFile("codex")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"allow_managed_hooks_only = true", "[[hooks.PreToolUse]]", `matcher = ".*"`, "managed-hook --client codex"} {
		if !strings.Contains(string(codex.data), want) {
			t.Errorf("codex configuration is missing %s", want)
		}
	}
	if strings.Contains(string(codex.data), "danger-full-access") {
		t.Error("codex must not be offered full access")
	}
	l.goos, l.installDir = "windows", `C:\Program Files\BAP`
	windows, err := l.clientFile("codex")
	if err != nil {
		t.Fatal(err)
	}
	// PowerShell runs the command: without & a quoted path is a parse error and Codex runs the call anyway.
	for _, want := range []string{`command_windows = '& "C:\Program Files\BAP`, `interceptor.exe" managed-hook --client codex'`} {
		if !strings.Contains(string(windows.data), want) {
			t.Errorf("codex Windows configuration is missing %s:\n%s", want, windows.data)
		}
	}
	copilot, err := l.clientFile("copilot")
	if err != nil || !json.Valid(copilot.data) || !strings.Contains(string(copilot.data), "preToolUse") {
		t.Fatalf("copilot: %v %s", err, copilot.data)
	}
}

func TestManagedUninstall(t *testing.T) {
	l, o, _ := managedTestLayout(t)
	if _, err := l.install(o); err != nil {
		t.Fatal(err)
	}
	codex, _ := l.clientFile("codex")
	if err := os.WriteFile(codex.path, []byte("edited by the admin"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, kept, err := l.uninstall()
	if err != nil || !slices.Equal(kept, []string{codex.path}) {
		t.Fatalf("kept=%v err=%v", kept, err)
	}
	if !fileExists(l.exe("interceptor")) {
		t.Fatal("the hook was removed while a client file may still call it")
	}
	if err := os.Remove(codex.path); err != nil {
		t.Fatal(err)
	}
	if _, kept, err := l.uninstall(); err != nil || len(kept) != 0 {
		t.Fatalf("kept=%v err=%v", kept, err)
	}
	if fileExists(l.exe("interceptor")) || fileExists(filepath.Join(l.bapDir, "config.json")) {
		t.Fatal("BAP's own files were left behind")
	}
}

// verify must not be satisfied by a hook that denies everything, or by one that denies nothing.
func TestManagedVerifyCatchesBrokenHooks(t *testing.T) {
	for name, answer := range map[string]string{
		"denies everything": `{"hookSpecificOutput":{"permissionDecision":"deny"}}`,
		"allows everything": `bap-verify-secret-canary`,
	} {
		l, o, _ := managedTestLayout(t)
		if _, err := l.install(o); err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		l.verify([]string{"claude"}, &out, func(string, []string, string, []string, string) string { return answer })
		text := out.String()
		if name == "denies everything" && !strings.Contains(text, "FAIL  control: reading an ordinary file") {
			t.Errorf("%s was not caught:\n%s", name, text)
		}
		if name == "allows everything" && (!strings.Contains(text, "FAIL  reading a .env file is denied") || !strings.Contains(text, "FAIL  running `cat .env`")) {
			t.Errorf("%s was not caught:\n%s", name, text)
		}
	}
}
