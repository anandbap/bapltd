package cmd

import (
	"fmt"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/pkg/types"
)

// windowLookup reports the auto-approve window, replaceable in tests.
type windowLookup func() (on bool, until time.Time, by string)

// ruleLookup finds a remembered or session rule by id, replaceable in tests.
type ruleLookup func(id string) (authz.RememberedRule, bool)

func liveRuleLookup(id string) (authz.RememberedRule, bool) {
	rules, err := authz.ListRememberedRules(authz.ResolveZSPDir())
	if err != nil {
		return authz.RememberedRule{}, false
	}
	for _, r := range rules {
		if r.ID == id {
			return r, true
		}
	}
	return authz.RememberedRule{}, false
}

func liveWindow() (bool, time.Time, string) { return authz.AutoApproveStatus(authz.ResolveZSPDir()) }

func rfc(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// approvalLookup finds the approved request that issued a grant, replaceable in tests.
type approvalLookup func(grantID string) (authz.PendingApproval, bool)

func liveApprovalLookup(grantID string) (authz.PendingApproval, bool) {
	list, err := authz.ListPendingApprovals(authz.ResolveZSPDir())
	if err != nil || grantID == "" {
		return authz.PendingApproval{}, false
	}
	for _, p := range list {
		if p.Status == "approved" && p.GrantID == grantID {
			return p, true
		}
	}
	return authz.PendingApproval{}, false
}

// approvalDetailFor says who let a grant through: the request and person for a one-time approval, or the
// rule or window and who made that earlier decision. Empty when policy allowed it by itself, or when a
// person's grant has no request behind it.
//
//	one-time-approval request=req-1 approved_by=anand decided=...
//	session-pattern rule=session-ab12 scope="go test in bap-edge" approved_by=anand created=... expires=... request=req-1
//	remembered-rule rule=... approved_by=... created=... expires=... request=...
//	auto-approve-window opened_by=anand until=...
func approvalDetailFor(g *types.TaskGrant, rules ruleLookup, window windowLookup, approvals approvalLookup) string {
	if g == nil {
		return ""
	}
	switch approvalSourceFor(g) {
	case "human":
		if p, ok := approvals(g.GrantID); ok {
			return fmt.Sprintf("one-time-approval request=%s approved_by=%s decided=%s", p.ID, cleanApprover(p.DecidedBy), rfc(p.DecidedAt))
		}
	case "session":
		if r, ok := rules(g.RuleID); ok {
			return fmt.Sprintf("session-pattern rule=%s scope=%q approved_by=%s created=%s expires=%s request=%s",
				r.ID, r.Scope, cleanApprover(r.CreatedBy), rfc(r.CreatedAt), rfc(r.ExpiresAt), r.RequestID)
		}
		return fmt.Sprintf("session-pattern rule=%s (rule file not found: who approved it cannot be shown)", g.RuleID)
	case authz.DelegationRememberedRule:
		if r, ok := rules(g.RuleID); ok {
			return fmt.Sprintf("remembered-rule rule=%s approved_by=%s created=%s expires=%s request=%s",
				r.ID, cleanApprover(r.CreatedBy), rfc(r.CreatedAt), rfc(r.ExpiresAt), r.RequestID)
		}
		return fmt.Sprintf("remembered-rule rule=%s (rule file not found: who approved it cannot be shown)", g.RuleID)
	case authz.DelegationProgramException:
		return fmt.Sprintf("program-exception rule=%s (set by an administrator in the signed policy)", g.RuleID)
	case authz.DelegationAutoApprove:
		if on, until, by := window(); on {
			return fmt.Sprintf("auto-approve-window opened_by=%s until=%s", cleanApprover(by), rfc(until))
		}
		return "auto-approve-window (window no longer open: who opened it cannot be shown from here; see the auto_approve_on event)"
	}
	return ""
}
