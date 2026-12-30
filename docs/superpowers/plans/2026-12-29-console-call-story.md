# Console v4: Call Story (phases 0 to 2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A new console page at `/dashboard/v4/` with one Activity row per call, and a panel on each call that answers the six questions from real events.

**Architecture:** The control plane already keeps a hash-chained audit log. It is missing the successful grant decisions and the gateway's grant ID; add both, then build call views from the log with a pure function and serve them on two read routes. Prompts are hidden from every API answer and returned only by a recorded reveal route.

**Tech Stack:** Go (`bap-controlplane`, `bap-gateway`), plain HTML and JavaScript (`internal/dashboardui/web`), Node for the page tests. No new dependencies.

**Spec:** [docs/superpowers/specs/2026-12-29-console-story-design.md](../specs/2026-12-29-console-story-design.md)

## Global Constraints

- The new console is **v4**. `v3.html` and `v2.html` are not edited. v3 stays the page at `/dashboard/`. The v1 name stays retired and its redirects stay.
- "Intent is never authority": no decision may read a stated intent.
- A question with no evidence says so. Never fill a gap with a guess or a default that looks verified.
- A status seen by the gateway is "the resource's answer", not independent verification.
- One row per call; every underlying event stays in the log and is readable from the call.
- Assurance is shown as recorded; today at most `process`.
- A hook-only session shows "session label only" under "Who acted".
- SIEM shows "not connected" until the SIEM plan is done.
- Git commands, and test runs BAP refuses, are handed to the person (CLAUDE.md). Commit blocks below are PowerShell, run from the repository root.

## Review Focus

1. More events than one read takes: the list says it is cut off, never silently partial (Task 5).
2. A grant issued and never used reads "Granted, not used", not "Allowed" (Task 4).
3. A replayed grant: the call keeps its first outcome and shows the refused replay (Task 4).
4. The instance is no longer known after a restart: "identity record unavailable", not blank or verified (Task 5).
5. A prompt leaking through a route or field nobody listed: hidden by default, checked across all read routes (Task 6).

## Phase 0: where today's screens go in v4

This plan builds v4's Activity only. v3 and `/agents` keep running; whether to remove them is decided when v4 has their screens (phase 4).

| Today | Place in v4 |
|---|---|
| v3 Agent activity | Home, and Activity calls |
| v3 Events | Activity, admin events |
| `/agents` Calls | Activity calls (this plan) |
| Registered agents (machines), Discovery & coverage | Agents |
| `/agents` Agents, Programs, Enroll a laptop | Agents; enrollment in Settings |
| `/agents` Needs attention | Home |
| `/agents` Access requests, STS & OBO tokens, HITL inbox, write approvals | Access |
| `/agents` Roles, Rules; Policy layers; Policies & approvals | Policies |
| Prompt reporting, `/agents` Settings | Settings |
| v3 kill switch and fleet freeze | Home (phase 4) |
| v3 record sync | Agents / Machines |
| v3 history review | Activity / Review |
| v3 session history | Opened from Activity / Sessions, Review, Home coverage and risky actions; prompt text only after Reveal |
| v3 risky actions | Activity / Security and admin events |
| `/agents` Passkeys | Settings |
| `showcase.html`, `/my` | Stay where they are; not part of the console |
| v3 Demo mode and walkthrough, Print summary, "This session" card, fleet dots, 24-hour timeline, stat cards, work-stream bars, OBO ladder drawing | Dropped: Home counts and the Activity filters replace them |
| v3 per-event defense-layer badges, blocked-action story and "Verify the seal", conversation view | Dropped: the call panel lists events and the chain state; session history with Reveal replaces the conversation |

---

### Task 1: Unused grants last 5 minutes

**Files:**
- Modify: `bap-controlplane/cmd/server/main.go` (`-ttl` flag, line 154), `bap-controlplane/internal/authz/grants.go:85`
- Test: `bap-controlplane/internal/authz/grants_test.go`

- [ ] **Step 1: Failing test** `TestDefaultGrantLifetimeIsFiveMinutes`: mint with `NewTokenMinter(secret, 0)`; assert `time.Until(expiresAt) <= 5*time.Minute` and `> 4*time.Minute`.
- [ ] **Step 2:** `go test ./internal/authz/ -run TestDefaultGrantLifetime` in `bap-controlplane`. Expected: FAIL (about 30m).
- [ ] **Step 3:** Change both defaults from 30 to 5.
- [ ] **Step 4:** `go test ./internal/authz/ ./cmd/...`. Expected: PASS. Then search the docs and deployment files for `-ttl` and update stated lifetimes.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/cmd/server/main.go bap-controlplane/internal/authz; git commit -m "Grants last 5 minutes by default"
```

### Task 2: Record every grant decision, with what allowed it

**Files:**
- Modify (under `bap-controlplane/`): `internal/api/agent_activity.go` (`recordAgentCall`), `internal/api/instances.go` (`handleInstanceGrant`), `internal/api/oauth.go` (`handleGrantExchange`), `internal/api/federation.go` (its `recordAgentCall` callers), `internal/api/agent_activity_test.go`, `internal/api/handlers.go` (`handleDelegateGrant`, `handlePolicySettings`), `internal/policy/grant_rules.go`, `internal/audit/store.go`
- Test: `internal/api/call_record_test.go` (new)

**Interfaces:**
- Produces: `func (s *Server) recordAgentCall(inst *instances.Instance, action, resource, sessionID, refusal string, grant *types.AcquireGrantResponse)`; `grant` is nil for a refusal.
- Produces: audit event `{Source: "controlplane-grants", Executable: "GRANT", Decision: "ALLOW"|"DENY", InstanceID, SPIFFEID: inst.ID, SessionID, UserEmail, CanonicalAction, CanonicalResource: recordedResource(resource), GrantID, PolicyVersion, GrantExpires, GrantMaxUses, Reason, ApprovalDetail, Lineage}`. `Lineage` is instance IDs from the root to this instance. `UserEmail` is the session's, empty if there is none.
- Produces: new `audit.Event` fields `PolicyVersion string` (`policy_version`), `GrantExpires string` (`grant_expires`, RFC 3339), `GrantMaxUses int` (`grant_max_uses`).
- Produces: `ApprovalDetail` is one of `rule: <agent_type> <action> <resource>, added by <who>`; `access <id>, approved by <who>`; `administrator's Cedar policy`; `no rule: rules are not enforced`.
- Produces: `GrantRule.AddedBy string` (`added_by`), not part of `Key()`. `func (g GrantRules) Match(agentType, action, resource string, now time.Time) (GrantRule, bool)`, using the matching the grant decider already uses.

- [ ] **Step 1: Failing tests**, set up as in `bounded_grant_test.go`:
  - `TestAnIssuedGrantIsRecordedWithItsActionAndResource`: after a 200 exchange, exactly one event with `Executable=="GRANT"`, `Decision=="ALLOW"`, the response's grant ID, `CanonicalAction=="HTTP:GET"`, `CanonicalResource=="/orders/7"`, `SPIFFEID==inst.ID`, `UserEmail=="alice@corp.test"`, a non-empty `PolicyVersion` and `GrantExpires`, and `ApprovalDetail=="no rule: rules are not enforced"`.
  - `TestARefusedGrantIsRecordedOnceForEachCause`: for a grant-rule refusal, a frozen fleet and a scope refusal, one `GRANT` event with `Decision=="DENY"`, the action, the resource and a non-empty `Reason`.
  - `TestADelegatedGrantRecordsItsChain`: with `delegateAs`, `Lineage == []string{parent.ID, child.ID}`.
  - `TestChangingARecordedGrantFieldBreaksTheChain`: altering `InstanceID`, `Lineage`, `ApprovalDetail`, `PolicyVersion`, `GrantExpires` or `GrantMaxUses` on a stored event makes `VerifyChain` fail.
  - `TestARuleRemembersWhoAddedIt`: saved with the admin token, `AddedBy=="admin token"`; saving again unchanged keeps it; a signed-in administrator's new rule carries their email; a client-sent `added_by` is ignored.
- [ ] **Step 2:** `go test ./internal/api/ -run "Recorded|DelegatedGrantRecords|BreaksTheChain|RemembersWho"`. Expected: FAIL.
- [ ] **Step 3:** Implement. Any of these fields the event hash does not yet cover goes into hash version 9 (`internal/audit/store.go`, near line 297); older events keep verifying with theirs. Call `recordAgentCall` on the `issueGrant` non-200 paths too, which record nothing for the call today. Keep the existing `auditRefusal` events.
- [ ] **Step 4:** `go test ./internal/api/ ./internal/policy/ ./internal/audit/`. Expected: PASS.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal; git commit -m "Record every grant decision with what allowed it"
```

### Task 3: The gateway names the grant in its event

**Files:**
- Modify: `bap-gateway/main.go` (`emitGatewayAudit`, `emitGatewayAuditWithTenant`) and their callers there, in `apis.go` and in `awss3.go`
- Test: `bap-gateway/call_event_test.go` (new)

**Interfaces:**
- Produces: gateway events carry `grant_id`, `canonical_action` and `canonical_resource` (the request path) whenever a grant was verified or presented and parsed; they are omitted otherwise. `exit_code` stays the resource's HTTP status for a forwarded request.

- [ ] **Step 1: Failing test** `TestGatewayEventNamesTheGrantAndTheResourcesAnswer`: a permitted request to a test backend that answers 201 produces an event with that `grant_id`, the action, `canonical_resource=="/orders/7"`, `exit_code==201`; a request with no token produces an event with no `grant_id`.
- [ ] **Step 2:** `go test ./... -run TestGatewayEventNames` in `bap-gateway`. Expected: FAIL.
- [ ] **Step 3:** Implement. A request the gateway rewrites to a canonical resource keeps that value.
- [ ] **Step 4:** Add to Task 2's test file `TestIngestKeepsTheGatewaysGrantID` (post such an event to `/api/v1/audit/ingest` with the telemetry identity; the stored event has the `GrantID` and `CanonicalAction`). `go test ./...` in `bap-gateway` and `go test ./internal/api/ -run Ingest` in `bap-controlplane`. Expected: PASS.
- [ ] **Step 5: Commit**

```powershell
git add bap-gateway bap-controlplane/internal/api/call_record_test.go; git commit -m "Name the grant in gateway events"
```

### Task 4: Build calls from the log

**Files:**
- Create: `bap-controlplane/internal/api/call_view.go`, `call_view_test.go`
- Modify: `bap-controlplane/internal/api/calls_summary.go` (`CallRecord` gains `EventIDs []string` `json:"event_ids,omitempty"`, filled in `resolveGroup`)

**Interfaces:**
- Consumes: the events of Tasks 2 and 3; `summarizeSessionCalls`.
- Produces:

```go
type CallView struct {
	ID             string   `json:"id"`   // "g-<grant id>", else "e-<first event id>"
	Time           string   `json:"time"`
	Kind           string   `json:"kind"` // "api" | "command"
	InstanceID     string   `json:"instance_id,omitempty"`
	SessionID      string   `json:"session_id,omitempty"`
	Person         string   `json:"person,omitempty"`
	Action         string   `json:"action"`
	Resource       string   `json:"resource,omitempty"`
	Outcome        string   `json:"outcome"` // allowed | refused | granted_unused | approval_pending | audit_only | failed | unclassified
	Reason         string   `json:"reason,omitempty"`
	GrantID        string   `json:"grant_id,omitempty"`
	Status         int      `json:"resource_status,omitempty"` // the resource's answer
	ReplaysRefused int      `json:"replays_refused,omitempty"`
	EventIDs       []string `json:"event_ids"`
}
func buildCallViews(events []audit.Event) []CallView // newest first
```

Grant-path events (`Executable` `GRANT`, `grant_consume`, `resource_authorization`, and `Source` `bap-gateway-pep`) group by `GrantID`; one without a grant ID is its own call. All other actions group per session through `summarizeSessionCalls`. Prompts, replies, heartbeats, admin requests, rule changes, `GRANT_RULES` records and intent attestations are not calls.

- [ ] **Step 1: Failing tests** with literal `audit.Event` values:
  - `TestIssueUseAndGatewayEventsAreOneCall`: four events sharing a grant ID give one call, `allowed`, `Status==200`, four `EventIDs`.
  - `TestARefusedGrantIsACall`: a `GRANT`/`DENY` event gives `refused` with its reason.
  - `TestAnUnusedGrantIsNotAllowed`: only the `GRANT`/`ALLOW` event gives `granted_unused`.
  - `TestAReplayKeepsTheFirstOutcome`: admitted, then `resource_authorization`/`DENIED` with the same grant ID: `allowed`, `ReplaysRefused==1`.
  - `TestACommandReportedByTwoLayersIsOneCall`, `TestAuditModeIsNotAllowed` (`shadow_deny` gives `audit_only`).
  - `TestConversationAndAdminEventsAreNotCalls`: an empty result.
- [ ] **Step 2:** `go test ./internal/api/ -run "Call|Grant|Replay|AuditMode|ConversationAndAdmin"`. Expected: the new tests FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Same command. Expected: PASS, including the existing `calls_summary` tests.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal/api; git commit -m "Build one view per call from the audit log"
```

### Task 5: Call list and call detail routes

**Files:**
- Create: `bap-controlplane/internal/api/call_routes.go`, `call_routes_test.go`
- Modify: `bap-controlplane/internal/api/handlers.go` (route registration, beside `/api/v1/audit/events`)

**Interfaces:**
- Consumes: `buildCallViews`, `s.instances.Get`, `s.lineage`, `s.sessionStore.Get`, `s.auditStore.List`, `s.auditStore.VerifyChain`.
- Produces: `GET /api/v1/calls?outcome=&agent=&person=&resource=&session=&limit=` returning `{"calls": [CallView], "truncated": bool}`, behind `requireAdminViewer`. It reads at most `callReadCap` = 5000 events; `truncated` is true when the log holds more.
- Produces: `GET /api/v1/calls/{id}` returning `CallDetail`, 404 if unknown:

```go
type CallDetail struct {
	Call CallView `json:"call"`
	Who  struct {
		Person     string `json:"person,omitempty"`
		Definition string `json:"definition,omitempty"`
		Instance   string `json:"instance,omitempty"`
		Assurance  string `json:"assurance,omitempty"`
		Identity   string `json:"identity"` // "instance" | "session label only" | "identity record unavailable"
	} `json:"who"`
	OnBehalfOf struct {
		Person string   `json:"person,omitempty"` // "" shows as "unknown"
		Chain  []string `json:"chain,omitempty"`
	} `json:"on_behalf_of"`
	Allowed struct {
		Action        string `json:"action,omitempty"`
		Resource      string `json:"resource,omitempty"`
		PolicyVersion string `json:"policy_version,omitempty"`
		GrantID       string `json:"grant_id,omitempty"`
		Expires       string `json:"expires,omitempty"`
		MaxUses       int    `json:"max_uses,omitempty"`
	} `json:"allowed"`
	AuthorizedBy struct {
		Policy   string `json:"policy"`             // allow | deny | approval_required | ""
		Rule     string `json:"rule,omitempty"`     // ApprovalDetail
		Approver string `json:"approver,omitempty"` // a person only
	} `json:"authorized_by"`
	Did struct {
		Requested      string `json:"requested"`
		Decision       string `json:"decision"`
		ResourceStatus int    `json:"resource_status,omitempty"`
	} `json:"did"`
	Evidence struct {
		LogChain    string   `json:"log_chain"`    // "intact" | "broken"
		ResourceLog string   `json:"resource_log"` // "not checked"
		SIEM        string   `json:"siem"`         // "not connected"
		Revoke      []string `json:"revoke"`       // "grant", "instance": only what is still live
	} `json:"evidence"`
	Events []audit.Event `json:"events"`
}
```

- [ ] **Step 1: Failing tests:** `TestCallsNeedAViewer` (401 without a credential); `TestCallListFilters` (each query parameter narrows); `TestCallListSaysWhenItIsCutOff` (lower the cap through an unexported server field, assert `truncated`); `TestCallDetailAnswersSixQuestions` (an allowed API call: `who.identity=="instance"`, `assurance=="process"`, rule text and policy version present, `log_chain=="intact"`, `siem=="not connected"`); `TestCallDetailOfAHookSessionIsALabel`; `TestCallDetailOfAnUnknownInstanceSaysSo`; `TestAViewerSeesNoOneElsesPrompt` on the `events` array.
- [ ] **Step 2:** `go test ./internal/api/ -run "Calls|CallList|CallDetail|ViewerSees"`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Same command, then `go test ./internal/api/`. Expected: PASS.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal/api; git commit -m "Serve the call list and call detail"
```

### Task 6: Prompts are hidden until a recorded reveal

This changes what v3 shows too: it lives in the control plane, not in a page. v3 gets no reveal button.

**Files:**
- Create: `bap-controlplane/internal/api/prompt_reveal.go`, `prompt_reveal_test.go`
- Modify: `prompt_privacy.go`, `activity.go` (stream, near line 1537), `handlers.go` (the masks near lines 3458, 4225 and 5265; route registration), `docs/TELEMETRY_PRIVACY.md`

**Interfaces:**
- Produces: every `/api/` answer, to administrators too, has prompt and reply text replaced by `[Protected: reveal to read]`. A signed-in viewer still sees their own. Filtered keys gain `prompt`, `mission`, `user_prompt` where not already listed.
- Produces: `POST /api/v1/prompts/reveal` with `{"session_id": "..."}` returning `{"items": [{"timestamp","kind","text"}]}`.
- Produces: `func (s *Server) mayRevealPrompts(r *http.Request) (who string, ok bool)`. With `BAP_PROMPT_READERS` (comma-separated emails) set, only those signed-in people. Unset, any administrator, the shared token recorded as `admin token` **(my call)**.
- Produces: an audit event per reveal and per refused attempt: `{Source: "controlplane-admin", Executable: "prompt.reveal", UserEmail: who, SessionID, Decision: "allowed"|"DENY"}`. No prompt text in it.
- Evidence exports (`/api/v1/audit/worm/export`, `/api/v1/audit/export/siem`) need `mayRevealPrompts`, are recorded the same way, and keep their content unchanged.

- [ ] **Step 1: Failing tests:** `TestAnAdministratorSeesNoPromptInAnyReadRoute` (seed a session whose prompt and reply contain `SECRET-MARKER`; GET every route `auth_surface_test.go` enumerates plus `/api/v1/calls` and `/api/v1/calls/{id}`, and read one activity stream event; no body contains the marker); `TestRevealReturnsTextAndRecordsWho`; `TestRevealIsLimitedToNamedReaders` (403, and a `DENY` record); `TestARevealNotRecordedReturnsNothing` (audit store unavailable gives 503); `TestExportsNeedAReader`.
- [ ] **Step 2:** `go test ./internal/api/ -run "Reveal|NoPrompt|ExportsNeed|Privacy"`. Expected: the new tests FAIL.
- [ ] **Step 3:** Implement at the one choke point, `serveFiltered`, with the reveal and export routes excepted.
- [ ] **Step 4:** `go test ./internal/api/`. Expected: PASS after updating older tests that expected an administrator to see text; list each changed test in the commit message.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal/api docs/TELEMETRY_PRIVACY.md; git commit -m "Hide prompts until a recorded reveal"
```

### Task 7: The v4 page, with Activity and the call panel

**Files:**
- Create (under `bap-controlplane/internal/dashboardui/web/`): `v4.html`, `calls.js`; and `tests/test_console_calls.cjs`
- Modify: `bap-controlplane/internal/api/ui.go` (serve `/dashboard/v4/`, redirect `/dashboard/v4` to it keeping the query, as v3 does), `bap-controlplane/internal/api/ui_token_test.go` (add `/dashboard/v4/` to its page list), `run_all_tests.bat`

**Interfaces:**
- Consumes: the two routes of Task 5, the reveal route of Task 6, and the sign-in v3 uses (admin token, or `/admin/signin`).
- Produces: `window.BapCalls = { row(call) -> html, panel(detail) -> html, outcomeText(outcome) -> string }`, also exported for Node with `module.exports`.

v4 has one view, Activity; screens of later plans get no placeholder menu items. A "Back to v3" link goes to `/dashboard/`.

Outcome words: `Allowed`, `Refused`, `Granted, not used`, `Waiting for approval`, `Ran in audit mode`, `Failed`, `Not evaluated`.

Panel rows, in this order: `Who acted`, `On behalf of`, `Allowed to`, `Authorized by`, `Did`, `Prove / stop`, then `Prompt` with a `Reveal` button. Empty values read `unknown`, `nothing`, `nobody` or `not checked`, never a blank.

- [ ] **Step 1: Failing Node test:** `row` shows time, agent, action, resource and outcome word and no prompt text; `panel` of a refused call shows the six labels in order, `nobody`, `SIEM: not connected`; a hook session shows `session label only`; a resource named `<img onerror=x>` is escaped. Add Go test `TestV4IsServedAndV3IsStillTheDefault` in `ui_token_test.go`.
- [ ] **Step 2:** `node tests/test_console_calls.cjs; go test ./internal/api/ -run V4IsServed` (the Go test in `bap-controlplane`). Expected: FAIL.
- [ ] **Step 3:** Implement `calls.js`, `v4.html` and the routes: filters (outcome, agent, person, resource, session), a "list is cut off" notice when `truncated`, and Revoke buttons only for what `evidence.revoke` names, each confirming what it stops ("this grant" / "this running agent and every agent it started"), calling `/api/v1/grants/revoke` and `/api/v1/instances/revoke`.
- [ ] **Step 4:** `node tests/test_console_calls.cjs; node tests/test_v3_roles.cjs; go test ./internal/dashboardui/ ./internal/api/`. Expected: PASS, and `git diff --stat` shows no change to `v3.html` or `v2.html`.
- [ ] **Step 5:** Start a control plane and gateway with `python scripts/codex_api_demo.py --no-codex --keep-open`, open `/dashboard/v4/`, and check one allowed and one refused call. Record what was seen.
- [ ] **Step 6: Commit**

```powershell
git add bap-controlplane/internal tests/test_console_calls.cjs run_all_tests.bat; git commit -m "Add console v4 with the Activity list and call panel"
```

## Not in this plan

Each gets its own plan, in this order: SIEM delivery (can start after Task 4); Security Assurance with the verification script, the 3-hop limit, the resource-side grant ID and revocation timing; the rest of v4 and Home; Resources.

Also left for later plans: admin and security events in Activity, and revoking every instance of an agent definition (this plan revokes a grant or a running agent).

One gap against the spec: rules, grants, gateway and log already share the resource path as the identifier on one gateway. Naming the gateway or API inside rules is left to the Resources plan.
