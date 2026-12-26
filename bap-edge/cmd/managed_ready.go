package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"bap-edge/pkg/version"
)

// codexHookCommand is the line Codex runs for its hook. managed install writes it and codexReady runs
// it, so the two cannot drift. On Windows Codex runs it in PowerShell, which needs & before a quoted
// path; a hook that fails lets the call run.
func (l managedLayout) codexHookCommand() string {
	if l.goos == "windows" {
		return fmt.Sprintf(`& "%s" managed-hook --client codex`, l.exe("interceptor"))
	}
	return fmt.Sprintf(`"%s" managed-hook --client codex`, filepath.ToSlash(l.exe("interceptor")))
}

// codexReady reports whether this machine's managed install can govern Codex: the files are the ones
// this bapedge would write, and the installed hook answers when run the way Codex runs it. It cannot
// show that Codex loads them.
func (l managedLayout) codexReady(probe managedProbe) error {
	notReady := func(format string, args ...any) error {
		return fmt.Errorf("Codex is not ready to be governed: "+format+
			". As administrator run `bapedge managed uninstall`, then `bapedge managed install --clients codex --server <url> --interceptor <path> --policy <policy.cedar>`", args...)
	}
	for _, path := range []string{l.exe("bapedge"), l.exe("interceptor"), filepath.Join(l.installDir, "policy.cedar"),
		filepath.Join(l.installDir, "managed-hook.json"), filepath.Join(l.bapDir, "config.json")} {
		if !fileExists(path) {
			return notReady("%s is missing", path)
		}
	}
	want, err := l.clientFile("codex")
	if err != nil {
		return err
	}
	if have, err := os.ReadFile(want.path); err != nil || !bytes.Equal(have, want.data) {
		return notReady("%s is missing or is not what this bapedge installs", want.path)
	}
	var installed version.Info
	out := probe(l.exe("bapedge"), []string{"version", "--json"}, l.installDir, nil, "")
	self := version.Get("bapedge")
	if json.Unmarshal([]byte(out), &installed) != nil || installed.Version != self.Version || installed.GitCommit != self.GitCommit {
		return notReady("the installed bapedge is not this version (%s %s)", self.Version, self.GitCommit)
	}
	work, err := os.MkdirTemp("", "bap-codex-ready-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	shell, args := "sh", []string{"-c", l.codexHookCommand()}
	if l.goos == "windows" {
		shell, args = "powershell", []string{"-NoProfile", "-NonInteractive", "-Command", l.codexHookCommand()}
	}
	// Only a hook that started and read its configuration rewrites a command; a deny proves nothing,
	// because it also denies when it is broken.
	out = probe(shell, args, work, nil, managedProbePayload("codex", work, filepath.Base(work), true, "git status"))
	compact := strings.ReplaceAll(out, " ", "")
	if !strings.Contains(compact, `"permissionDecision":"allow"`) || !strings.Contains(out, "managed-exec") {
		return notReady("the installed hook did not answer: %w", errors.New(strings.TrimSpace(out)))
	}
	return nil
}
