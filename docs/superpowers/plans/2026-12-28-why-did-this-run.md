# Why Did This Run: Name the Request and Approver

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax. On this workstation a person runs tests and commits.

**Goal:** A command approved once says which request allowed it, who approved it and when, not only `human`.

**Architecture:** The command record already has `approval_detail`, which is uploaded and shown in session history, and filled only for rule-based approvals. Fill it for one-time approvals too, from the approval file that already links request and grant. The only new stored fact is who decided.

**Tech Stack:** Go (edge, control plane).

**Spec:** [showcase ideas, section 2](../specs/2026-12-28-showcase-ideas.md), narrowed to this link.

## Global Constraints

- The grant and its signature do not change.
- Recorded text: `one-time-approval request=req-… approved_by=<name> decided=<RFC3339>`.
- No approval file for the grant (for example `zsp authorize` typed by a person): no detail, as today.
- One-time approvals are not listed under "Rules and windows that approved actions".
- No dashboard change: history already prints `approval_detail`.

## Review Focus

1. A permit with several uses: every command under it names the same request.
2. An approval decided before this change has no name: say `approved_by=` with nothing invented.
3. `--session` approval: the first command shows the request; later ones show the session rule, as today.
4. History review must not show one "rule" line per one-time approval.
5. A denied request never lends its name to a command.

Not covered: file edits and connector tools approved in the agent's hook, whose records carry no approval fields (not traced beyond that); the prompt that led to a command; a typed reason.

---

### Task 1: Record it on the edge

**Files:**
- Modify: `bap-edge/internal/authz/pending_approval.go` (`PendingApproval`, `DecidePendingApprovalReviewed`, `decidePendingApproval`)
- Modify: `bap-edge/internal/authz/pending_approval_review_test.go` (new argument)
- Modify: `bap-edge/cmd/zsp_approval.go` (pass `approvalActor()`)
- Modify: `bap-edge/cmd/approval_detail.go`, `bap-edge/cmd/exec.go` (both `approvalDetailFor` calls)
- Test: `bap-edge/cmd/approval_detail_test.go`

**Interfaces:**
- `PendingApproval.DecidedBy string` (`json:"decided_by,omitempty"`).
- `DecidePendingApprovalReviewed(zspDir, id string, approve bool, by string, reviewed PendingApproval)`. `DecidePendingApproval` keeps its signature and records no name. `by` is set after the reviewed-snapshot comparison.
- `type approvalLookup func(grantID string) (authz.PendingApproval, bool)`; `liveApprovalLookup` searches `authz.ListPendingApprovals` for `Status == "approved"` and a non-empty matching `GrantID`.
- `approvalDetailFor(g, rules, window, approvals approvalLookup) string`.

- [ ] **Step 1: Write the failing test.** Existing calls pass an `approvals` lookup that finds nothing.

```go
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
```

- [ ] **Step 2: Run (person)**: `go -C bap-edge test ./cmd/ -run OneTimeApproval`. Expected: build failure on the new argument.
- [ ] **Step 3: Implement** the interfaces above; `case "human":` in `approvalDetailFor`, and correct its comment.
- [ ] **Step 4: Run (person)**: `go -C bap-edge vet ./...`, `go -C bap-edge test ./internal/authz/ ./cmd/`. Expected: `ok`.

### Task 2: Keep the review's rule list to rules

**Files:**
- Modify: `bap-edge/internal/history/review.go`, `bap-controlplane/internal/sessionhistory/review.go`
- Test: `bap-edge/internal/history/review_rules_test.go`

- [ ] **Step 1: Write the failing test**: give the existing `Approval: "human"` row the detail `one-time-approval request=req-9 approved_by=anand`. The existing count of rule uses must not change.
- [ ] **Step 2: Implement** in both files: call `ruleUse` only when `r.ApprovalDetail != "" && src != SourceHuman`.
- [ ] **Step 3: Run (person)**: `go -C bap-edge test ./internal/history/`, `go -C bap-controlplane test ./internal/sessionhistory/ ./internal/api/`. Expected: `ok`.
- [ ] **Step 4: Commit (person)**: `Name the request and approver on one-time approvals`.

### Check on an installed build (person)

Build and install the edge, have an agent run a command that needs approval, approve it, retry, then open the session in the dashboard. Expected: the row shows `one-time-approval request=… approved_by=<you>`.
