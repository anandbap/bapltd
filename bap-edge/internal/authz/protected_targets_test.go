package authz

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func protectedTargetWorkspace(t *testing.T) string {
	t.Helper()
	ws := t.TempDir()
	for _, name := range []string{"CLAUDE.md", "policy.cedar", "notes.txt", "other/CLAUDE.md", "out/keep.txt"} {
		path := filepath.Join(ws, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return ws
}

func TestProtectedCommandTargetRefuses(t *testing.T) {
	ws := protectedTargetWorkspace(t)
	for _, command := range []string{
		"rm policy.cedar", "rm -f ./POLICY.CEDAR", "del /q policy.cedar", "rm policy.cedar.",
		"rm policy.cedar::$DATA", "rm *.md", "rm policy.ceda?", "rm policy.cedar?", "rm policy.ced??", "rm -r .claude", "rm .bap/pins.json",
		"rm notes.txt schema.json", "mv CLAUDE.md x.md", "mv x.md AGENTS.md", "cp notes.txt GEMINI.md",
		"cp other/CLAUDE.md .", "cp -t . other/CLAUDE.md", "copy /y notes.txt bapedge.exe",
		"Copy-Item -Destination policy.cedar notes.txt", "Remove-Item notes.txt,policy.cedar",
		"Remove-Item -Path:policy.cedar", "tee -a .claude/settings.json", "sed -i s/a/b/ CLAUDE.md",
		"dd if=notes.txt of=policy.cedar", "cp CLAUDE.md out", "cp notes.txt policy.cedar --preserve=mode",
		"Copy-Item notes.txt policy.cedar -ErrorAction SilentlyContinue", "rm notes.txt;policy.cedar",
	} {
		if _, found := ProtectedCommandTarget(strings.Fields(command), ws, ws); !found {
			t.Errorf("%q must be refused", command)
		}
	}
}

func TestProtectedCommandTargetAllows(t *testing.T) {
	ws := protectedTargetWorkspace(t)
	for _, command := range []string{
		"cat CLAUDE.md", "cp notes.txt out", "cp policy.cedar backup.txt", "rm notes.txt", "rm *.txt",
		"sed s/a/b/ CLAUDE.md", "git status", "mv notes.txt out", "rm bap-edge/main.go",
	} {
		if target, found := ProtectedCommandTarget(strings.Fields(command), ws, ws); found {
			t.Errorf("%q must stay allowed, flagged %q", command, target)
		}
	}
}

func TestProtectedTargetIgnoresFoldersAboveTheWorkspace(t *testing.T) {
	ws := filepath.Join(t.TempDir(), ".claude", "worktrees", "w")
	if err := os.MkdirAll(ws, 0700); err != nil {
		t.Fatal(err)
	}
	if IsProtectedTarget("notes.txt", ws, ws) {
		t.Fatal("an ordinary file in a worktree under .claude must not be protected")
	}
	if !IsProtectedTarget(".claude/settings.json", ws, ws) {
		t.Fatal("settings inside the workspace stay protected")
	}
}
