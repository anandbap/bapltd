package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestApprovalIsHandoffUnlessTheWorkstationSaysAsk(t *testing.T) {
	home := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(k, home)
	}
	t.Setenv("BAP_STATE_DIR", filepath.Join(home, ".bapstate"))
	t.Setenv("ProgramData", t.TempDir())
	work := t.TempDir()
	t.Chdir(work)
	write := func(dir string) {
		if err := os.MkdirAll(filepath.Join(dir, ".bap"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".bap", "config.json"), []byte(`{"approval":"ask"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if !ResolveEndpoints().Handoff() {
		t.Fatal("handoff is not the default")
	}
	t.Setenv("BAP_APPROVAL", "ask")
	write(work) // a repository file, which an agent can write
	if !ResolveEndpoints().Handoff() {
		t.Fatal("a repository file or the environment changed who runs commands")
	}
	write(home)
	if ResolveEndpoints().Handoff() {
		t.Fatal("the user's own configuration was ignored")
	}

	if runtime.GOOS != "windows" {
		return // the managed folder is fixed at /etc/bap elsewhere
	}
	managed := t.TempDir()
	t.Setenv("ProgramData", managed)
	if err := os.MkdirAll(filepath.Join(managed, "BAP"), 0o755); err != nil {
		t.Fatal(err)
	}
	locked := []byte(`{"lock_endpoints":true,"controlplane_url":"https://cp.example","approval":"handoff"}`)
	if err := os.WriteFile(filepath.Join(managed, "BAP", "config.json"), locked, 0o600); err != nil {
		t.Fatal(err)
	}
	if !ResolveEndpoints().Handoff() {
		t.Fatal("a locked managed configuration did not decide")
	}
}
