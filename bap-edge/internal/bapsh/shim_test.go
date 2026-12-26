package bapsh

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A launcher's PATH shim starts a second bapedge unless the child is marked as brokered.
func TestChildrenAreMarkedAsBrokered(t *testing.T) {
	var out bytes.Buffer
	ws := t.TempDir()
	err := Run(context.Background(), `echo "$BAP_IN_BROKER"`, Options{Mode: ShellModePOSIX, WorkspaceRoot: ws, Dir: ws, Stdout: &out})
	if err != nil || strings.TrimSpace(out.String()) != "1" {
		t.Fatalf("BAP_IN_BROKER = %q, %v", out.String(), err)
	}
}

func TestPowerShellShimIsNotPickedAsPowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("cmd shims are Windows only")
	}
	shims := t.TempDir()
	if err := os.WriteFile(filepath.Join(shims, "powershell.cmd"), []byte("@exit /b 1\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shims+string(os.PathListSeparator)+os.Getenv("PATH"))
	if got := resolvePowerShellExe(); !strings.HasSuffix(strings.ToLower(got), ".exe") {
		t.Fatalf("resolved %q", got)
	}
}
