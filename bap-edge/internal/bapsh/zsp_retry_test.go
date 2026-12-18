package bapsh

import (
	"path/filepath"
	"testing"
	"time"

	"bap-edge/internal/authz"
)

// A developer approves the request bapsh raised; the identical command must then pass.
// bapsh verifies an unrecognized executable against system://local, so the request has to
// name a resource that covers it.
func TestRetryAfterApproval_BapshUnrecognizedExecutable(t *testing.T) {
	root := t.TempDir()
	zsp := filepath.Join(root, "zsp")
	for key, value := range map[string]string{
		"HOME": root, "USERPROFILE": root, "BAP_ZSP_DIR": zsp,
		"BAP_STATE_DIR": filepath.Join(root, "state"), "BAP_WORKSPACE_ROOT": root,
	} {
		t.Setenv(key, value)
	}
	args := []string{"fixture-unknown-tool", "--check"}
	guard := func() error {
		return bapGuard(args, root, "sess-retry-bapsh-guard", "claude-code", time.Minute, nil, nil)
	}

	if err := guard(); err == nil {
		t.Fatal("first attempt must need human approval")
	}
	list, err := authz.ListPendingApprovals(zsp)
	if err != nil || len(list) != 1 {
		t.Fatalf("want exactly one pending request, got %+v err=%v", list, err)
	}
	t.Logf("approving %s actions=%v resources=%v", list[0].ID, list[0].Actions, list[0].Resources)
	if _, _, err := authz.DecidePendingApproval(zsp, list[0].ID, true); err != nil {
		t.Fatalf("approve: %v", err)
	}
	retryErr := guard()
	list, err = authz.ListPendingApprovals(zsp)
	if err != nil {
		t.Fatal(err)
	}
	if retryErr != nil || len(list) != 1 {
		t.Fatalf("approved retry must pass without a new request: requests=%d err=%v", len(list), retryErr)
	}
}
