package cmd

import (
	"strings"
	"testing"

	"bap-edge/internal/authz"
)

// A command policy allows, but that is never granted automatically, used to be refused with only
// "authorize yourself" once earlier grants were spent. It must give the developer something to approve.
func TestE2E_StaleGrantRefusalRaisesARequestInsteadOfSelfAuthorization(t *testing.T) {
	for name, command := range map[string]string{
		// Plain commits and branch switches now get an automatic permit. These stay policy-allowed but
		// are never permitted by the broker itself (history rewrite, a flag that runs another program).
		"commit": "git commit --amend -m second",
		"switch": "git rebase --exec true main",
	} {
		t.Run(name, func(t *testing.T) {
			zspDir := e2eEnv(t)
			t.Setenv("BAP_ZSP_AUTO_GRANTS", "1")
			sess := "sess-e2e-stale-" + name

			// Earlier work leaves a used-up grant behind.
			if err := authorize(sess, "--actions", "git:commit:write", "--resources", "workspace://current", "--max-uses", "1"); err != nil {
				t.Fatal(err)
			}
			// Spend it directly: with a standalone hook installed, the hook decision does not consume.
			if _, _, _, err := authz.VerifyOrConsumeSessionZSP(zspDir, sess, "claude-code", "git:commit:write",
				"workspace://current", "git commit -m first", authz.GetWorkspaceRoot(), false, true, nil); err != nil {
				t.Fatalf("spend the earlier grant: %v", err)
			}

			resp := evaluateWithBapedgeTool(sess, "claude-code", "Bash", command, "")
			if resp.Allowed {
				t.Fatal("a spent grant authorized another command")
			}
			if !strings.Contains(resp.Reason, "HumanApprovalRequired") || !strings.Contains(resp.Suggestion, "\nRun: bapedge zsp approve req-") {
				t.Fatalf("no request to approve: reason=%q suggestion=%q", resp.Reason, resp.Suggestion)
			}
			if strings.Contains(resp.Suggestion, "ask the developer to run this in their own terminal, then retry: bapedge zsp authorize") {
				t.Fatalf("agent told to authorize itself: %q", resp.Suggestion)
			}
			list, err := authz.ListPendingApprovals(zspDir)
			if err != nil || len(list) != 1 || list[0].Status != "pending" {
				t.Fatalf("want one pending request, got %+v (%v)", list, err)
			}

			if _, _, err := authz.DecidePendingApproval(zspDir, list[0].ID, true); err != nil {
				t.Fatalf("approve: %v", err)
			}
			if resp := evaluateWithBapedgeTool(sess, "claude-code", "Bash", command, ""); !resp.Allowed {
				t.Fatalf("retry after approval: reason=%q suggestion=%q", resp.Reason, resp.Suggestion)
			}
		})
	}
}
