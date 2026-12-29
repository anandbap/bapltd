package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTrustedOutsideFolderStillGuardsCIFiles(t *testing.T) {
	outside := filepath.ToSlash(filepath.Join(t.TempDir(), ".github", "workflows", "ci.yml"))
	for _, answer := range []string{"yes\n", ""} {
		t.Setenv("BAP_FAKE_BAPEDGE_SENSITIVE", answer)
		decision, _ := standaloneDecision(t, preToolUse("Write", `{"file_path":"`+outside+`","content":"x"}`), `{"allowed":true}`)
		if !strings.Contains(decision, "needs approval") {
			t.Errorf("answer %q: %q", answer, decision)
		}
	}
}

func TestTrustedOutsideFolderStillAllowsOrdinaryFiles(t *testing.T) {
	outside := filepath.ToSlash(filepath.Join(t.TempDir(), "notes.txt"))
	t.Setenv("BAP_FAKE_BAPEDGE_SENSITIVE", "no\n")
	decision, _ := standaloneDecision(t, preToolUse("Write", `{"file_path":"`+outside+`","content":"x"}`), `{"allowed":true}`)
	if strings.Contains(decision, "needs approval") {
		t.Fatalf("an ordinary file was treated as sensitive: %q", decision)
	}
}

func TestRootedTargetsAreNotJoined(t *testing.T) {
	for _, target := range []string{"/etc/hosts", `\Windows\x`, "~/x"} {
		if got := inFolder(t.TempDir(), target); got != target {
			t.Errorf("%q became %q", target, got)
		}
	}
}

func TestManagedPatchTargetsUseTheCallFolder(t *testing.T) {
	f := newManagedFixture(t)
	f.decide("codex", f.payload(t, "apply_patch", map[string]any{"command": "*** Update File: ci.yml\n"}))
	if len(f.calls) != 1 || !slices.Contains(f.calls[0], filepath.Join(f.work, "ci.yml")) {
		t.Fatalf("calls = %v", f.calls)
	}
}

func TestHookSendsEveryEditToolTarget(t *testing.T) {
	for _, tool := range []string{"Edit", "Write", "MultiEdit", "NotebookEdit", "create_file", "delete_file"} {
		key := "file_path"
		if tool == "NotebookEdit" {
			key = "notebook_path"
		}
		decision, args := standaloneDecision(t, preToolUse(tool, `{"`+key+`":"notes.txt"}`), `{"allowed":false,"reason":"needs approval"}`)
		if !strings.Contains(args, "--target notes.txt") || !strings.Contains(decision, "deny") {
			t.Errorf("%s: args %q, decision %q", tool, args, decision)
		}
	}
}

func TestStandaloneApplyPatchIsNeverAllowedBlind(t *testing.T) {
	decision, args := standaloneDecision(t, preToolUse("apply_patch", `{"command":"surprise"}`), `{"allowed":true}`)
	if args != "" || !strings.Contains(decision, "deny") {
		t.Fatalf("args %q, decision %q", args, decision)
	}
	decision, args = standaloneDecision(t, preToolUse("apply_patch", `{"command":"*** Update File: a.go\n"}`), `{"allowed":false,"reason":"needs approval"}`)
	if !strings.Contains(args, "--tool Write") || !strings.Contains(args, "--target a.go") || !strings.Contains(decision, "needs approval") {
		t.Fatalf("args %q, decision %q", args, decision)
	}
}
