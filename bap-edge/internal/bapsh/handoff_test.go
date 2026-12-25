package bapsh

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bap-edge/internal/authz"
)

func TestHandoffRaisesNoRequest(t *testing.T) {
	previous := authz.HandoffEnabled
	authz.HandoffEnabled = func() bool { return true }
	t.Cleanup(func() { authz.HandoffEnabled = previous })
	root := t.TempDir()
	zsp := filepath.Join(root, "zsp")
	for key, value := range map[string]string{
		"HOME": root, "USERPROFILE": root, "BAP_ZSP_DIR": zsp,
		"BAP_STATE_DIR": filepath.Join(root, "state"), "BAP_WORKSPACE_ROOT": root,
	} {
		t.Setenv(key, value)
	}
	for _, args := range [][]string{{"git", "commit", "-m", "x"}, {"git", "push"}, {"fixture-unknown-tool"}} {
		err := bapGuard(args, root, "sess-handoff-bapsh", "claude-code", time.Minute, nil, nil)
		if err == nil || !strings.HasPrefix(err.Error(), "BAP HANDOFF") {
			t.Fatalf("%v: want a handover, got %v", args, err)
		}
	}
	if list, err := authz.ListPendingApprovals(zsp); err != nil || len(list) != 0 {
		t.Fatalf("a handed-over command left a pending request: %+v %v", list, err)
	}
}
