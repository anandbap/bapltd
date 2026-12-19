package capability

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/internal/state"
)

func TestProfileRefusesMountsContainingCredentials(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	ws := filepath.Join(home, "project")
	if err := New(ws).Validate(); err != nil {
		t.Fatalf("a project folder below home is fine: %v", err)
	}
	for name, p := range map[string]Profile{
		"workspace is home":    New(home),
		"parent of home":       {Workspace: ws, ReadOnly: []string{filepath.Dir(home)}},
		"parent of gcloud":     {Workspace: ws, ReadOnly: []string{"~/.config"}},
		"home as extra write":  {Workspace: ws, ExtraWrite: []string{home}},
		"BAP state folder":     {Workspace: ws, ReadOnly: []string{state.Dir()}},
		"inside the state dir": {Workspace: ws, ReadOnly: []string{filepath.Join(state.Dir(), "profiles")}},
	} {
		if err := p.Validate(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestProtectedWorkspacePaths(t *testing.T) {
	ws := t.TempDir()
	for _, f := range []string{".git/config", "app/.env", "main.go"} {
		path := filepath.Join(ws, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cleanup, err := PrepareProtection(ws)
	if err != nil {
		t.Fatal(err)
	}
	args, err := BwrapArgs(New(ws), []string{"sh"})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(args, " ")
	slash := filepath.ToSlash(ws)
	for _, want := range []string{
		"--bind " + slash + "/.git " + slash + "/.git",
		"--ro-bind " + slash + "/.git/hooks",
		"--ro-bind " + slash + "/.git/config",
		"--ro-bind " + slash + "/.claude",
		"--ro-bind /dev/null " + slash + "/app/.env",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %s", want, got)
		}
	}
	if strings.Contains(got, "main.go") {
		t.Errorf("ordinary files must stay writable: %s", got)
	}
	cleanup()
	if _, err := os.Stat(filepath.Join(ws, ".claude")); err != nil {
		t.Errorf("another run may rely on the folder, so it must stay: %v", err)
	}
}

func TestWorktreePointerParentFoldersAndEnvTemplates(t *testing.T) {
	ws := t.TempDir()
	for _, f := range []string{".git", ".github/copilot-instructions.md", ".env.example"} {
		path := filepath.Join(ws, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Protect(ws)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(p.ReadOnly, "|"), filepath.Join(ws, ".git")) {
		t.Errorf("a .git file must be read-only: %v", p.ReadOnly)
	}
	if !strings.Contains(strings.Join(p.Pins, "|"), filepath.Join(ws, ".github")) {
		t.Errorf(".github must not be renameable: %v", p.Pins)
	}
	if len(p.Secrets) != 0 {
		t.Errorf("a template is not a secret: %v", p.Secrets)
	}
}

func TestSeatbeltProtectsWorkspaceAndNamesEachPort(t *testing.T) {
	ws := t.TempDir()
	p := New(ws)
	p.LoopbackPorts = []int{45123}
	p.UnixSockets = []string{"/tmp/identity.sock"}
	got, err := SeatbeltProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{".git/hooks", ".env", "/usr/bin/open", "localhost:45123", "/tmp/identity.sock"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %s", want, got)
		}
	}
	if strings.Contains(got, "localhost:*") {
		t.Errorf("wildcard loopback: %s", got)
	}
}
