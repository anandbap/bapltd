package cmd

import (
	"strings"
	"testing"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/pkg/types"
)

func TestApprovalDetailNamesTheRuleAndWhoMadeIt(t *testing.T) {
	created := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)
	rule := authz.RememberedRule{
		ID: "session-ab12cd34", Scope: "go test in bap-edge", CreatedBy: "anand",
		CreatedAt: created, ExpiresAt: created.Add(4 * time.Hour), RequestID: "req-c360e397",
	}
	rules := func(id string) (authz.RememberedRule, bool) { return rule, id == rule.ID }
	open := func() (bool, time.Time, string) { return true, created.Add(time.Hour), "anand" }
	shut := func() (bool, time.Time, string) { return false, time.Time{}, "" }

	cases := []struct {
		name   string
		grant  *types.TaskGrant
		window windowLookup
		want   []string
	}{
		{"session pattern", &types.TaskGrant{DelegationType: authz.DelegationRememberedRule, RuleID: rule.ID}, shut,
			[]string{"session-pattern", "rule=session-ab12cd34", `scope="go test in bap-edge"`, "approved_by=anand", "request=req-c360e397", "expires=2026-12-17T22:00:00Z"}},
		{"session rule file gone", &types.TaskGrant{DelegationType: authz.DelegationRememberedRule, RuleID: "session-gone"}, shut,
			[]string{"session-pattern", "rule=session-gone", "cannot be shown"}},
		{"remembered rule", &types.TaskGrant{DelegationType: authz.DelegationRememberedRule, RuleID: "rule-1"}, shut,
			[]string{"remembered-rule", "rule=rule-1", "cannot be shown"}},
		{"auto-approve window open", &types.TaskGrant{DelegationType: authz.DelegationAutoApprove}, open,
			[]string{"auto-approve-window", "opened_by=anand", "until=2026-12-17T19:00:00Z"}},
		{"auto-approve window closed", &types.TaskGrant{DelegationType: authz.DelegationAutoApprove}, shut,
			[]string{"auto-approve-window", "no longer open"}},
	}
	for _, c := range cases {
		got := approvalDetailFor(c.grant, rules, c.window, noApproval)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: detail %q is missing %q", c.name, got, w)
			}
		}
	}
}

func TestApprovalDetailIsEmptyWhenNobodyApprovedByRule(t *testing.T) {
	none := func(string) (authz.RememberedRule, bool) { return authz.RememberedRule{}, false }
	shut := func() (bool, time.Time, string) { return false, time.Time{}, "" }
	for _, g := range []*types.TaskGrant{nil, {}, {DelegationType: "human_interactive_oob"}} {
		if got := approvalDetailFor(g, none, shut, noApproval); got != "" {
			t.Errorf("grant %+v: want no detail, got %q", g, got)
		}
	}
}

func noApproval(string) (authz.PendingApproval, bool) { return authz.PendingApproval{}, false }

func TestOneTimeApprovalNamesTheRequestAndApprover(t *testing.T) {
	at := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	approvals := func(id string) (authz.PendingApproval, bool) {
		if id != "grant-1" {
			return authz.PendingApproval{}, false
		}
		return authz.PendingApproval{ID: "req-9", DecidedBy: "anand", DecidedAt: at}, true
	}
	rules := func(string) (authz.RememberedRule, bool) { return authz.RememberedRule{}, false }
	window := func() (bool, time.Time, string) { return false, time.Time{}, "" }

	got := approvalDetailFor(&types.TaskGrant{GrantID: "grant-1", DelegationType: "human_interactive_oob"}, rules, window, approvals)
	if want := "one-time-approval request=req-9 approved_by=anand decided=2026-12-28T10:00:00Z"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if other := approvalDetailFor(&types.TaskGrant{GrantID: "grant-2", DelegationType: "human_interactive_oob"}, rules, window, approvals); other != "" {
		t.Fatalf("no request, no detail: %q", other)
	}
}
