package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/pkg/version"
)

const codexHookAnswer = `{"hookSpecificOutput":{"permissionDecision":"allow","updatedInput":{"command":"interceptor managed-exec"}}}`

// readyProbe answers for the installed bapedge and the installed hook.
func readyProbe(installed, hook string) managedProbe {
	return func(_ string, args []string, _ string, _ []string, _ string) string {
		if args[0] == "version" {
			return installed
		}
		return hook
	}
}

func TestCodexReady(t *testing.T) {
	current := version.Get("bapedge").JSON()
	for name, c := range map[string]struct {
		break_          func(l managedLayout)
		installed, hook string
		ready           bool
	}{
		"fresh install": {installed: current, hook: codexHookAnswer, ready: true},
		"changed config": {installed: current, hook: codexHookAnswer, break_: func(l managedLayout) {
			f, _ := l.clientFile("codex")
			_ = os.WriteFile(f.path, []byte("edited"), 0o644)
		}},
		"no interceptor":   {installed: current, hook: codexHookAnswer, break_: func(l managedLayout) { _ = os.Remove(l.exe("interceptor")) }},
		"no locked config": {installed: current, hook: codexHookAnswer, break_: func(l managedLayout) { _ = os.Remove(filepath.Join(l.bapDir, "config.json")) }},
		"older bapedge":    {installed: `{"version":"v0.0.1","git_commit":"old"}`, hook: codexHookAnswer},
		"silent hook":      {installed: current, hook: ""},
		"parse error":      {installed: current, hook: "Unexpected token 'managed-hook' in expression or statement."},
		"hook denies":      {installed: current, hook: `{"hookSpecificOutput":{"permissionDecision":"deny"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			l, o, _ := managedTestLayout(t)
			if _, err := l.install(o); err != nil {
				t.Fatal(err)
			}
			if c.break_ != nil {
				c.break_(l)
			}
			err := l.codexReady(readyProbe(c.installed, c.hook))
			if c.ready {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "bapedge managed install") {
				t.Fatalf("got %v", err)
			}
		})
	}
}
