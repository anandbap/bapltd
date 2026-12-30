# Rule Replay Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax. On this workstation a person runs tests and commits.

**Goal:** Before deploying a Cedar rule, an administrator sees who it would have affected in real history.

**Architecture:** Extend `POST /api/v1/policies/cedar/simulate`: a `since` window replaces the "last 50 records" option, and the answer gains a `replay` summary. The policy screen draws it. No new endpoint, store or dependency.

**Tech Stack:** Go (control plane), plain JavaScript (dashboard).

**Spec:** [showcase ideas, section 1](../specs/2026-12-28-showcase-ideas.md), narrowed to allow or deny.

## Global Constraints

- Allow or deny only. No "ask a reason", no "ask approval", no teams (BAP has no team data).
- `since` accepts what history review accepts (`parseReviewSince`); the screen offers 7d, 30d (default), 90d.
- At most 20000 newest events are read. A cut-off is always said on screen.
- At most 50 rows in the answer; the rest are counted in `more_rows`.
- Count actions the way session totals do (`summarizeSessionCalls`), so the numbers agree.
- Command text and names are escaped before they reach the page.

## Review Focus

1. A rule that uses a fact history does not hold (`context.user_email`, `context.escapes_workspace`, `principal.department`) must warn, never read as "nobody affected". The edge supplies many more facts than the server's test does.
2. One command reported by hook and broker counts once.
3. Prompts, approval records and administrator actions are not commands.
4. History longer than 20000 events says it is partial.
5. A record with no user is shown as "not recorded", not counted as a person.

**Changed while building.** Only forbid rules are replayed, against what history says really happened. The real bundle's permit rules use facts history does not hold, so a full replay would refuse commands that ran and show "nobody affected". A draft that changes permits gets a warning (`permits_changed`). Only commands that ran count as newly denied, only blocked ones as newly allowed. The test in the repository replaces the one below.

Known limits, stated on screen or left: the same command repeated within 20 seconds counts once; file-tool records are replayed as their command text.

---

### Task 1: Replay in the control plane

**Files:**
- Create: `bap-controlplane/internal/api/rule_replay.go`
- Create: `bap-controlplane/internal/api/rule_replay_test.go`
- Modify: `bap-controlplane/internal/api/handlers.go` (`handleSimulateCedarPolicy`)
- Modify: `tests/test_cedar_policy_studio.py` (it sends the removed options: drop `include_historical_audit` in test 6; in test 7 send `"since": "7d"` and give the ingested event a `session_id` and the current time)

**Workstations still holding records.** The replay only knows what has been uploaded. The control plane can already demand it (`POST /api/v1/admin/sync/request`, **Request sync** on the dashboard), so `replaySummary` also carries `WorkstationsBehind int` (`workstations_behind`): rows of `s.auditSync.Snapshot(now)` with `Unsent > 0` or status `not_checking_in`. Add to the test, before the first `run`: `s.auditSync.Hello("ws-1", syncstate.Manifest{Unsent: 3}, time.Now())` (import `bap-controlplane/internal/syncstate`), and after it assert `got.WorkstationsBehind == 1`. The screen says "N workstation(s) have records that are not here yet. Request a sync, then simulate again."

**Interfaces:**
- Consumes: `parseReviewSince(v string, now time.Time)`, `summarizeSessionCalls(events)`, `sessionhistory.IsFixtureSession(id)`, `policy.SimulatePolicySandbox` (its `DiffItems` are in scenario order).
- Produces: request field `since` (string; empty means no replay). `include_historical_audit` and `max_historical` are removed. Response is the existing report plus:

```go
type replaySummary struct {
	Since            string      `json:"since"`
	EventsRead       int         `json:"events_read"`
	Truncated        bool        `json:"truncated"`
	CommandsReplayed int         `json:"commands_replayed"`
	People           int         `json:"people"`        // distinct known users affected
	NewlyDenied      int         `json:"newly_denied"`  // runs
	NewlyAllowed     int         `json:"newly_allowed"` // runs
	Days             []replayDay `json:"days"`          // {day "2006-01-02" UTC, runs}; affected only, every day in the window
	Rows             []replayRow `json:"rows"`          // {who, runs, command, change "denied"|"allowed"}; most runs first
	MoreRows         int         `json:"more_rows"`
	Unreplayable     []string    `json:"unreplayable"`  // facts the draft uses that history does not hold
	WorkstationsBehind int       `json:"workstations_behind"`
}
```

- [ ] **Step 1: Write the failing test**

```go
package api

import (
	"encoding/json"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
)

func TestRuleReplayCountsWhoTheRuleWouldAffect(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("test-admin", true)
	s.policyStore.Update("permit(principal, action, resource);", "", false)

	at := func(ago time.Duration) string { return time.Now().UTC().Add(-ago).Format(time.RFC3339Nano) }
	cmd := func(id, session, email, layer, command string, ago time.Duration) audit.Event {
		return audit.Event{EventID: id, SessionID: session, UserEmail: email, ReportingLayer: layer,
			Executable: "sha256sum", FullCommand: command, Decision: "allow", Timestamp: at(ago)}
	}
	_, err := s.auditStore.Ingest([]audit.Event{
		cmd("old", "s1", "a@example.test", "broker", "sha256sum old.zip", 40*24*time.Hour),
		cmd("a1", "s1", "a@example.test", "broker", "sha256sum release.zip", 3*time.Hour),
		cmd("a1-hook", "s1", "a@example.test", "hook", "sha256sum release.zip", 3*time.Hour),
		cmd("a2", "s1", "a@example.test", "broker", "sha256sum release.zip", 2*time.Hour),
		cmd("b1", "s2", "b@example.test", "broker", "sha256sum setup.msi", time.Hour),
		cmd("n1", "s3", "", "broker", "sha256sum x.bin", time.Hour),
		{EventID: "p", SessionID: "s1", Executable: "user_prompt", FullCommand: "USER_PROMPT_SUBMITTED", Timestamp: at(time.Hour)},
		{EventID: "adm", SessionID: "s1", Source: "controlplane-admin", Executable: "POLICY_SETTINGS", FullCommand: "sha256sum", Timestamp: at(time.Hour)},
	})
	if err != nil {
		t.Fatal(err)
	}

	run := func(rule string) replaySummary {
		body, _ := json.Marshal(map[string]any{"since": "30d", "draft_policy": "permit(principal, action, resource);\n" + rule})
		w := adminWorkspaceRequest(s, "POST", "/api/v1/policies/cedar/simulate", string(body), "test-admin")
		if w.Code != 200 {
			t.Fatalf("simulate: %d %s", w.Code, w.Body.String())
		}
		var out struct {
			Replay replaySummary `json:"replay"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Replay
	}

	got := run(`forbid(principal, action, resource) when { context.full_command like "*sha256sum*" };`)
	if got.CommandsReplayed != 4 || got.NewlyDenied != 4 || got.NewlyAllowed != 0 || got.People != 2 {
		t.Fatalf("counts: %+v", got)
	}
	if len(got.Rows) != 3 || got.Rows[0].Who != "a@example.test" || got.Rows[0].Runs != 2 || got.Rows[0].Change != "denied" {
		t.Fatalf("rows: %+v", got.Rows)
	}
	if len(got.Unreplayable) != 0 || got.Truncated {
		t.Fatalf("unexpected warning: %+v", got)
	}
	blind := run(`forbid(principal, action, resource) when { context.user_email == "a@example.test" };`)
	if len(blind.Unreplayable) != 1 || blind.Unreplayable[0] != "context.user_email" {
		t.Fatalf("unreplayable: %v", blind.Unreplayable)
	}
}
```

- [ ] **Step 2: Run it (person)**: `go -C bap-controlplane test ./internal/api/ -run RuleReplay`. Expected: fails to build, `undefined: replaySummary`.

- [ ] **Step 3: Implement** in `rule_replay.go`:
  - `const replayEventLimit = 20000`, `const replayRowLimit = 50`.
  - `replayActions(events []audit.Event, since time.Time) []replayAction` (`who`, `at`, `scenario policy.Scenario`). Drop events that are before `since`, have no session or command, are a fixture session, come from `controlplane-admin`, are on the `gateway` layer, or whose executable is `user_prompt`, `agent_response`, `zsp_approval`, `zsp_autoapprove` or `bapcontrolplane`. Group by session, run `summarizeSessionCalls`, and take each call's executable, arguments and user from an event of that session with the same `FullCommand`. `who` is `UserEmail`, else `UserID`, else `not recorded`.
  - `summarizeReplay(actions, diffs []policy.SimulationDiffItem, since, now)`: affected means `DiffType` is not `UNCHANGED`. Rows group by who and change; `command` is that group's most frequent. `not recorded` does not count in `People`.
  - `unreplayableFacts(draft string) []string`: every `context.X`, `context has X` or `context["X"]` where X is not `executable`, `full_command` or `args`, and every `principal.X`; sorted, without repeats.
- [ ] **Step 4: Wire the handler.** With `since` set: parse it (400 on error), read `s.auditStore.List(replayEventLimit)`, append the actions' scenarios after the request's own, simulate, then cut `DiffItems` back to the request's own scenarios and attach `replay`. `Truncated` is `len(events) >= replayEventLimit`.
- [ ] **Step 5: Run (person)**: `go -C bap-controlplane test ./internal/api/`. Expected: `ok`.
- [ ] **Step 6: Commit (person)**: `Replay a draft rule against recorded commands`.

### Task 2: Show it on the policy screen

**Files:**
- Modify: `bap-controlplane/internal/dashboardui/web/v3.html` (near `policySimulate`)
- Modify: `bap-controlplane/internal/dashboardui/web/admin.js` (`simulatePolicy`, `changeDraft`, `authChanged`, `init`)
- Test: `tests/test_v3_admin.cjs`

**Interfaces:**
- Consumes: `replay` from Task 1.
- Produces: `<select id="policySince">` (7d, 30d selected, 90d) and `<div id="policyReplay">`. The request sends `since: $('policySince').value || '30d'`.

- [ ] **Step 1: Write the failing test.** Make the fixture's `/simulate` answer include:

```js
replay:{since:'30d', events_read:3, truncated:true, commands_replayed:3, people:1, newly_denied:2, newly_allowed:0,
  days:[{day:'2026-12-27', runs:2}], rows:[{who:'a@example.test', runs:2, command:'<img src=x>', change:'denied'}],
  more_rows:0, unreplayable:['context.user_email']}
```

and after the existing simulate step assert:

```js
assert.equal(calls.filter(c => c.url.endsWith('/simulate')).at(-1).body.since, '30d');
const shown = el('policyReplay').innerHTML;
assert.match(shown, /a@example\.test/);
assert.match(shown, /&lt;img src=x&gt;/);
assert.doesNotMatch(shown, /<img/);
assert.match(shown, /context\.user_email/);
assert.match(shown, /newest 3 records/);
el('policyDraft').events.input();
assert.equal(el('policyReplay').innerHTML, '', 'A changed draft must not keep the old answer');
```

- [ ] **Step 2: Run it (person)**: `node tests/test_v3_admin.cjs`. Expected: fails on `since`.
- [ ] **Step 3: Implement** `renderReplay(replay)` in `admin.js`, building escaped HTML with `esc`: warnings first (unreplayable facts: "History does not hold X, so these numbers are not reliable for this rule"; truncated: "Only the newest N records were read"; workstations behind: the sentence in Task 1), update the "Recent audit records are included automatically" text in `v3.html`, then three figures (people, runs newly denied, runs newly allowed), daily bars with a text label of total and peak, and the table (who, runs, usual command, change), plus "N more rows". Nothing affected: "No recorded command changes." Clear `policyReplay` in `changeDraft`, `authChanged`, a `policySince` change (which also resets `simulated`) and at the start of each simulation.
- [ ] **Step 4: Run (person)**: `node tests/test_v3_admin.cjs`, `node tests/test_v3_permissions.cjs`, `go -C bap-controlplane test ./internal/dashboardui/`. Expected: all pass.
- [ ] **Step 5: Look at it (person).** Start a local control plane with some history, simulate a rule that forbids `sha256sum`, and check the figures against session history.
- [ ] **Step 6: Commit (person)**: `Show who a draft rule would affect`.
