package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bap-edge/internal/authz"
)

// The plugin hook runs its own checks before the exception is consulted: none may refuse the program.
func TestProgramExceptionThroughTheHook(t *testing.T) {
	f := newRetryFixture(t)
	program := filepath.Join(t.TempDir(), "acme-tool.exe") // outside the workspace, as required
	if err := os.WriteFile(program, []byte("program bytes"), 0o700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("program bytes"))
	original := authz.ProgramExceptionProvider
	t.Cleanup(func() { authz.ProgramExceptionProvider = original })
	authz.ProgramExceptionProvider = func() []authz.ProgramException {
		return []authz.ProgramException{{ID: "acme", Program: "acme-tool.exe", SHA256: hex.EncodeToString(sum[:]),
			Owner: "ops", Reason: "release", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}}
	}
	resp := evaluateWithBapedgeTool("sess-exception", "claude-code", "PowerShell", filepath.ToSlash(program)+" report", "")
	list, err := authz.ListPendingApprovals(f.zsp)
	if err != nil || !resp.Allowed || len(list) != 0 {
		t.Fatalf("excepted program must run without a request: allowed=%v requests=%d reason=%q err=%v", resp.Allowed, len(list), resp.Reason, err)
	}
}
