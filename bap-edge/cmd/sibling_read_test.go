package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"bap-edge/internal/authz"
)

// A sibling project's file is readable without a permit; writing it is not.
func TestSiblingReadNeedsNoPermit(t *testing.T) {
	t.Setenv("BAP_ZSP_STRICT_READS", "")
	projects := t.TempDir()
	sibling := filepath.Join(projects, "shared", "schema.go")
	if err := os.MkdirAll(filepath.Dir(sibling), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sibling, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(projects, "ws")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(ws)
	if root := authz.GetWorkspaceRoot(); !authz.IsWorkspaceReadOnlyToolCall("Read", sibling, root) {
		t.Fatalf("sibling read is not exempt with workspace root %q", root)
	}
	dotfile := filepath.Join(projects, "shared", ".npmrc")
	if err := os.WriteFile(dotfile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if resp := evaluateWithBapedgeTool("sess-sibling-dotfile", "claude-code", "Read", "", dotfile); resp.Allowed {
		t.Fatal("sibling dot file was read without a permit")
	}
	if resp := evaluateWithBapedgeTool("sess-sibling-read", "claude-code", "Read", "", sibling); !resp.Allowed {
		t.Fatalf("sibling read refused: %s", resp.Reason)
	}
	if resp := evaluateWithBapedgeTool("sess-sibling-write", "claude-code", "Write", "", sibling); resp.Allowed {
		t.Fatal("sibling write was allowed")
	}
}
