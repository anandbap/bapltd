package bapsh

import (
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/internal/authz"
	"bap-edge/pkg/types"
)

func TestBapshRefusesHiddenSensitiveWrite(t *testing.T) {
	ws := t.TempDir()
	t.Setenv("BAP_ZSP", "enforce")
	folder := filepath.Join(ws, ".github", "workflows")
	hidden := authz.HiddenSensitive([]string{"rm", "ci.yml"}, folder, ws)
	if len(hidden) != 1 || guardSensitive(hidden, ws, "s", nil) == nil {
		t.Fatalf("a write after cd was not refused: %v", hidden)
	}
	// The broker's approval for that file lets the shell run it.
	approved := authz.NewExecutionAuthorization(&types.TaskGrant{AllowedActions: []string{authz.SensitiveWriteAction},
		AllowedResources: []string{"repofile://.github/workflows/ci.yml"}}, hidden, ws, "s")
	if err := guardSensitive(hidden, ws, "s", approved); err != nil {
		t.Fatalf("an approved write was refused: %v", err)
	}
	// Named from the workspace root, the command's own approval covers it.
	if named := authz.HiddenSensitive([]string{"rm", ".github/workflows/ci.yml"}, ws, ws); len(named) != 0 {
		t.Fatalf("a named file was reported hidden: %v", named)
	}
	for _, script := range []string{
		"Set-Location .github/workflows; Remove-Item ci.yml",
		"Set-Location .github/workflows; 'x' > ci.yml",
	} {
		if err := reviewPowerShell(script, ws, ws); err == nil || !strings.Contains(err.Error(), "needs approval") {
			t.Errorf("%s: %v", script, err)
		}
	}
}
