package cmd

import (
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/internal/authz"
)

// nativeCheck evaluates one native tool call the way the hook does. Each call has its own ID.
func nativeCheck(tool, id string, extra ...string) []string {
	return append([]string{"--decision-only", "--consume", "--tool", tool,
		"--tool-use-id", id, "--tool-input-sha256", strings.Repeat("a", 64)}, extra...)
}

// Some native tool calls are refused before any grant is consulted. Raising an approval request for
// them looped forever: the developer approved, and the retry raised another.
func TestUngrantableNativeToolRaisesNoApprovalRequest(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "report.log")
	for name, target := range map[string]struct{ tool, path string }{
		"unlisted tool without a target":  {"mcp__other__search", ""},
		"read outside the workspace":      {"Read", outside},
		"web search naming outside files": {"WebSearch", outside},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRetryFixture(t)
			var extra []string
			if target.path != "" {
				extra = []string{"--target", target.path}
			}
			resp := f.broker(t, "sess-ungrantable", nativeCheck(target.tool, "toolu_1", extra...)...)
			if resp.Allowed {
				t.Fatal("the call must stay refused")
			}
			list, err := authz.ListPendingApprovals(f.zsp)
			if err != nil || len(list) != 0 {
				t.Fatalf("raised %+v (%v); approving it could not satisfy a retry", list, err)
			}
			if !strings.Contains(resp.Suggestion, "No approval request was raised") ||
				strings.Contains(resp.Suggestion, "bapedge zsp approve") {
				t.Fatalf("suggestion = %q (reason %q)", resp.Suggestion, resp.Reason)
			}
		})
	}
}

func TestToolLoadingNeedsNoGrant(t *testing.T) {
	f := newRetryFixture(t)
	t.Setenv("BAP_ZSP_STRICT_READS", "")
	resp := f.broker(t, "sess-load", nativeCheck("ToolSearch", "toolu_1")...)
	list, err := authz.ListPendingApprovals(f.zsp)
	if !resp.Allowed || err != nil || len(list) != 0 {
		t.Fatalf("allowed=%v requests=%+v err=%v reason=%q", resp.Allowed, list, err, resp.Reason)
	}
}

// The hook checks any tool with "task" in its name, so this one reached the permit check, where
// no permit could cover it.
func TestWithdrawingATaskCardNeedsNoGrant(t *testing.T) {
	f := newRetryFixture(t)
	t.Setenv("BAP_ZSP_STRICT_READS", "")
	resp := f.broker(t, "sess-dismiss", nativeCheck("mcp__ccd_session__dismiss_task", "toolu_1")...)
	if !resp.Allowed {
		t.Fatalf("reason=%q", resp.Reason)
	}
}

func TestToolLoadingNeedsApprovalWhenReadsDo(t *testing.T) {
	f := newRetryFixture(t)
	t.Setenv("BAP_ZSP_STRICT_READS", "1")
	f.approveOnlyRequest(t, f.broker(t, "sess-strict", nativeCheck("ToolSearch", "toolu_1")...))
	f.assertRetryAccepted(t, f.broker(t, "sess-strict", nativeCheck("ToolSearch", "toolu_2")...))
}

func TestWebFetchApprovalCoversOneFetchOfThatURL(t *testing.T) {
	f := newRetryFixture(t)
	const session, url = "sess-fetch", "https://docs.example.com/page"
	fetch := func(id, target string) []string { return nativeCheck("WebFetch", id, "--target", target) }

	f.approveOnlyRequest(t, f.broker(t, session, fetch("toolu_1", url)...))
	list, err := authz.ListPendingApprovals(f.zsp)
	if err != nil || len(list) != 1 || len(list[0].Resources) != 1 || list[0].Resources[0] != url {
		t.Fatalf("the developer must see and approve the URL: %+v (%v)", list, err)
	}
	for id, other := range map[string]string{"toolu_2": url + "?leak=data", "toolu_3": "https://docs.example.com.attacker.test/page"} {
		if resp := f.broker(t, session, fetch(id, other)...); resp.Allowed {
			t.Fatalf("approval for %s covered %s", url, other)
		}
	}
	if resp := f.broker(t, session, fetch("toolu_4", url)...); !resp.Allowed {
		t.Fatalf("approved fetch refused: %q %q", resp.Reason, resp.Suggestion)
	}
	if resp := f.broker(t, session, fetch("toolu_5", url)...); resp.Allowed {
		t.Fatal("one approval fetched twice")
	}
}

func TestUnfetchableURLRaisesNoApprovalRequest(t *testing.T) {
	for name, extra := range map[string][]string{
		"no url":         nil,
		"cloud metadata": {"--target", "http://169.254.169.254/latest/meta-data"},
		"local file":     {"--target", "file:///C:/Windows/win.ini"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRetryFixture(t)
			resp := f.broker(t, "sess-fetch-bad", nativeCheck("WebFetch", "toolu_1", extra...)...)
			list, err := authz.ListPendingApprovals(f.zsp)
			if resp.Allowed || err != nil || len(list) != 0 {
				t.Fatalf("allowed=%v requests=%+v err=%v", resp.Allowed, list, err)
			}
		})
	}
}

func TestWebSearchApprovalCoversExactlyOneSearch(t *testing.T) {
	f := newRetryFixture(t)
	const session = "sess-search"
	f.approveOnlyRequest(t, f.broker(t, session, nativeCheck("WebSearch", "toolu_1")...))
	f.assertRetryAccepted(t, f.broker(t, session, nativeCheck("WebSearch", "toolu_2")...))

	// The approval is spent, and it never covered another tool.
	for _, call := range [][]string{nativeCheck("WebSearch", "toolu_3"), nativeCheck("mcp__other__search", "toolu_4")} {
		if resp := f.broker(t, session, call...); resp.Allowed {
			t.Fatalf("%v allowed after the approval was spent", call)
		}
	}
}
