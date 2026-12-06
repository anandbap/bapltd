package config

import (
	"os"
	"path/filepath"
	"testing"
)

// isolateMode points every workstation-level location at an empty temp dir and runs from a repository
// directory, so only the files a test writes can decide the mode.
func isolateMode(t *testing.T) (work, workstation string) {
	t.Helper()
	useManagedDir(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("ProgramData", t.TempDir())
	for _, k := range []string{"BAP_SERVER_URL", "BAP_CONTROL_PLANE_URL", "LTD_SERVER_URL", "BAP_ENFORCEMENT_MODE", "BAP_MODE"} {
		t.Setenv(k, "")
	}
	workstation = filepath.Join(t.TempDir(), "config.json")
	t.Setenv("BAP_CONFIG", workstation)
	work = t.TempDir()
	t.Chdir(work)
	return work, workstation
}

func TestModeRepositoryFileCannotSetAudit(t *testing.T) {
	work, _ := isolateMode(t)
	repoFile := filepath.Join(work, "bap-config.json")
	writeJSON(t, repoFile, map[string]any{"enforcement_mode": "audit"})
	cfg := ResolveEndpoints()
	if cfg.EnforcementMode != "enforce" {
		t.Fatalf("a repository file switched enforcement off: %+v", cfg)
	}
	if len(cfg.IgnoredModeSources) != 1 || cfg.IgnoredModeSources[0] != repoFile {
		t.Fatalf("the ignored file is not reported: %v", cfg.IgnoredModeSources)
	}
}

func TestModeWorkstationAuditAppliesInEveryCheckout(t *testing.T) {
	work, workstation := isolateMode(t)
	writeJSON(t, workstation, map[string]any{"enforcement_mode": "audit"})
	// A worktree carries its own tracked copy that says enforce; it must not change the answer.
	writeJSON(t, filepath.Join(work, "bap-config.json"), map[string]any{"enforcement_mode": "enforce"})
	main := t.TempDir()
	writeJSON(t, filepath.Join(main, "bap-config.json"), map[string]any{"enforcement_mode": "audit"})

	inWorktree := ResolveEndpoints()
	t.Chdir(main)
	inMain := ResolveEndpoints()
	if inWorktree.EnforcementMode != "audit" || inMain.EnforcementMode != inWorktree.EnforcementMode {
		t.Fatalf("worktree=%q main=%q: the mode depends on the directory", inWorktree.EnforcementMode, inMain.EnforcementMode)
	}
	if inWorktree.ModeSource != workstation {
		t.Fatalf("mode source = %q, want the workstation file", inWorktree.ModeSource)
	}
}

func TestModeTamperedWorkstationFileFailsClosed(t *testing.T) {
	_, workstation := isolateMode(t)
	writeJSON(t, workstation, map[string]any{"enforcement_mode": "audit"})
	if err := os.WriteFile(workstation, []byte(`{"enforcement_mode": "audit"`), 0o600); err != nil { // truncated
		t.Fatal(err)
	}
	if cfg := ResolveEndpoints(); cfg.EnforcementMode != "enforce" {
		t.Fatalf("a damaged mode file must enforce: %q", cfg.EnforcementMode)
	}
}

func TestModeLockedManagedConfigBeatsWorkstationFile(t *testing.T) {
	_, workstation := isolateMode(t)
	managed := useManagedDir(t)
	writeJSON(t, filepath.Join(managed, "config.json"), map[string]any{
		"controlplane_url": "https://bap.corp.example", "lock_endpoints": true, "enforcement_mode": "enforce"})
	writeJSON(t, workstation, map[string]any{"enforcement_mode": "audit"})
	t.Setenv("BAP_ENFORCEMENT_MODE", "audit")
	if cfg := ResolveEndpoints(); cfg.EnforcementMode != "enforce" || !cfg.Locked {
		t.Fatalf("a locked machine must stay enforced: %+v", cfg)
	}
}

func TestModeFileWithoutAModeDoesNotHideALaterOne(t *testing.T) {
	_, workstation := isolateMode(t)
	writeJSON(t, workstation, map[string]any{"controlplane_url": "http://localhost:8080"})
	home, _ := os.UserHomeDir()
	if err := os.MkdirAll(filepath.Join(home, ".bap"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(home, ".bap", "config.json"), map[string]any{"enforcement_mode": "audit"})
	if cfg := ResolveEndpoints(); cfg.EnforcementMode != "audit" {
		t.Fatalf("mode = %q, want audit from the user profile", cfg.EnforcementMode)
	}
}
