package bapsh

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"bap-edge/internal/authz"
	"bap-edge/pkg/types"
)

// The broker screens the script text, so a path held in a shell variable is only visible to
// bapsh. These tests run against temporary files and temporary BAP state.

const (
	protectedSession = "sess-protected-target"
	original         = "original"
)

func protectedWorkspace(t *testing.T, root string) string {
	t.Helper()
	home := t.TempDir()
	for key, value := range map[string]string{
		"HOME": home, "USERPROFILE": home, "BAP_ZSP_DIR": filepath.Join(home, "zsp"),
		"BAP_STATE_DIR": filepath.Join(home, "state"), "BAP_WORKSPACE_ROOT": root,
	} {
		t.Setenv(key, value)
	}
	for _, name := range []string{"policy.cedar", "CLAUDE.md", ".bap/pins.json", "src.txt"} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(original), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// approvedFor stands in for a developer approval covering exactly the listed commands.
func approvedFor(t *testing.T, ws string, commands ...[]string) *authz.ExecutionAuthorization {
	t.Helper()
	var checks []authz.ZSPActionCheck
	for _, c := range commands {
		checks = append(checks, authz.ResolveZSPCommandChecks(strings.Join(c, " "), c[0], strings.Join(c[1:], " "), "", "", ws)...)
	}
	grant := &types.TaskGrant{AllowedResources: []string{"workspace://current", "system://local"}}
	for _, c := range checks {
		grant.AllowedActions = append(grant.AllowedActions, c.Action)
	}
	return authz.NewExecutionAuthorization(grant, checks, ws, protectedSession)
}

func runProtected(ws, script string, authorization *authz.ExecutionAuthorization) (string, error) {
	var output bytes.Buffer
	err := Run(context.Background(), script, Options{
		Mode: ShellModePOSIX, SessionID: protectedSession, ClientType: "claude-code", WorkspaceRoot: ws,
		Stdout: &output, Stderr: &output, Authorization: authorization,
	})
	return output.String(), err
}

func assertUntouched(t *testing.T, ws, name string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(ws, filepath.FromSlash(name)))
	if err != nil || string(data) != original {
		t.Fatalf("protected asset %s was changed: content=%q err=%v", name, data, err)
	}
}

func TestProtectedTarget_ApprovedCommandWithVariable(t *testing.T) {
	for name, tc := range map[string]struct {
		script, asset string
		approved      []string
	}{
		"delete":            {"f=policy.cedar; rm $f", "policy.cedar", []string{"rm", "policy.cedar"}},
		"move instructions": {"f=CLAUDE.md; mv $f moved.md", "CLAUDE.md", []string{"mv", "CLAUDE.md", "moved.md"}},
		"copy over":         {"f=policy.cedar; cp src.txt $f", "policy.cedar", []string{"cp", "src.txt", "policy.cedar"}},
		"after cd":          {"d=.bap; cd $d; rm pins.json", ".bap/pins.json", []string{"rm", "pins.json"}},
		"quoted wildcard":   {`f='policy.ced*'; rm "$f"`, "policy.cedar", []string{"rm", "policy.ced*"}},
	} {
		t.Run(name, func(t *testing.T) {
			ws := protectedWorkspace(t, t.TempDir())
			_, err := runProtected(ws, tc.script, approvedFor(t, ws, tc.approved))
			assertUntouched(t, ws, tc.asset)
			if err == nil || !strings.Contains(err.Error(), "protected asset") {
				t.Fatalf("want a protected asset refusal, got %v", err)
			}
		})
	}
}

// Redirections are opened by the shell itself and never reach the command guard.
func TestProtectedTarget_RedirectionWithVariable(t *testing.T) {
	for name, tc := range map[string]struct{ script, asset string }{
		"truncate":    {"f=policy.cedar; echo changed > $f", "policy.cedar"},
		"append":      {`f=CLAUDE.md; echo changed >> "$f"`, "CLAUDE.md"},
		"state file":  {"d=.bap; echo changed > $d/pins.json", ".bap/pins.json"},
		"in pipeline": {"f=policy.cedar; echo changed > $f | echo done", "policy.cedar"},
		"literal":     {"echo changed > policy.cedar", "policy.cedar"},
	} {
		t.Run(name, func(t *testing.T) {
			ws := protectedWorkspace(t, t.TempDir())
			_, err := runProtected(ws, tc.script, nil)
			assertUntouched(t, ws, tc.asset)
			if err == nil || !strings.Contains(err.Error(), "protected asset") {
				t.Fatalf("want a protected asset refusal, got %v", err)
			}
		})
	}
}

func TestProtectedTarget_CredentialInputRedirection(t *testing.T) {
	ws := protectedWorkspace(t, t.TempDir())
	if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("fixture-marker\n"), 0600); err != nil {
		t.Fatal(err)
	}
	output, err := runProtected(ws, "f=.env; read line < $f; echo $line", nil)
	if strings.Contains(output, "fixture-marker") || err == nil {
		t.Fatalf("credential file was read through a redirection: output=%q err=%v", output, err)
	}
}

// The Windows shim hands arguments to cmd.exe, where '&' would start a second command. "cat"
// needs no grant, so nothing else would stop it.
func TestProtectedTarget_CmdShimCannotStartSecondCommand(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("cmd.exe shim is Windows only")
	}
	ws := protectedWorkspace(t, t.TempDir())
	originalLookPath := lookPathFunc
	lookPathFunc = func(string) (string, error) { return "", exec.ErrNotFound }
	t.Cleanup(func() { lookPathFunc = originalLookPath })

	_, err := runProtected(ws, `f='src.txt&del,policy.cedar'; cat "$f"`, nil)
	assertUntouched(t, ws, "policy.cedar")
	if err == nil || !strings.Contains(err.Error(), "reinterpret") {
		t.Fatalf("want a refusal, got %v", err)
	}
}

func TestProtectedTarget_OrdinaryWorkUnchanged(t *testing.T) {
	// A workspace below a .claude folder (a worktree) must not make every file protected.
	ws := protectedWorkspace(t, filepath.Join(t.TempDir(), ".claude", "worktrees", "w"))
	script := "f=notes.txt; echo hello > $f; read line < CLAUDE.md; g=policy.cedar; echo $g; rm $f"
	if output, err := runProtected(ws, script, approvedFor(t, ws, []string{"rm", "notes.txt"})); err != nil {
		t.Fatalf("ordinary script refused: %v output=%s", err, output)
	}
	if _, err := os.Stat(filepath.Join(ws, "notes.txt")); !os.IsNotExist(err) {
		t.Fatalf("approved delete did not run: %v", err)
	}
	if output, err := runProtected(ws, "cp CLAUDE.md copy.txt", approvedFor(t, ws, []string{"cp", "CLAUDE.md", "copy.txt"})); err != nil {
		t.Fatalf("copying from a protected file must stay allowed: %v output=%s", err, output)
	}
}
