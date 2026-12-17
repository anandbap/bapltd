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
		got := approvalDetailFor(c.grant, rules, c.window)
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
		if got := approvalDetailFor(g, none, shut); got != "" {
			t.Errorf("grant %+v: want no detail, got %q", g, got)
		}
	}
}
