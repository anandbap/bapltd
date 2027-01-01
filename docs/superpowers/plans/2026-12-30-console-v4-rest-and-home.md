# Console v4: the rest of the console and Home (phase 4) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** v4 at `/dashboard/v4/` has every useful screen of v3 and `/agents`, plus Home, and today's roles are still enforced.

**Architecture:** v4 becomes a shell (hash routing, sign-in, role table) that hosts pages. It reuses `admin.js`, `layers.js`, `discovery.js` and `/agents/app.js` instead of rewriting them, and ports only what lives inline in `v3.html` (sessions, machines, tokens) into small modules. The one new API is `GET /api/v1/home`, which counts the six steps from the control plane's own records.

**Tech Stack:** Go (`bap-controlplane`), plain HTML and JavaScript (`internal/dashboardui/web`), Node for page tests. No new dependencies.

**Spec:** [docs/superpowers/specs/2026-12-29-console-story-design.md](../specs/2026-12-29-console-story-design.md). Earlier phases: [call story](2026-12-29-console-call-story.md) (holds the phase 0 table), [Security Assurance](2026-12-30-console-security-assurance.md).

Paths below are under `bap-controlplane/internal/` unless they start with `tests/`, `docs/` or `run_all_tests.bat`. `web/` is `dashboardui/web/`.

## Global Constraints

- `v3.html` and `v2.html` are not edited. v3 stays the page at `/dashboard/`.
- `web/admin.js`, `web/layers.js` and `web/discovery.js` are shared with v3 and are not edited either.
- Today's roles are still enforced. The server is what refuses; the page only hides. No route's guard is loosened.
- "A question with no evidence says so." A source that could not be read reads "could not be read", never "none" or 0.
- "A requirement with no evidence never reads as passed." Home shows counts and what is missing, and no pass state or success color for a step.
- "Intent is never authority"; an autonomous agent never uses a human identity. Nothing added here decides anything from an intent or a person.
- Prompts stay hidden; only `POST /api/v1/prompts/reveal` returns them.
- **Revoke** and every other stop action says what it stops before it runs.
- Out of scope: SIEM delivery, Resources, grant and delegation views (phase 5), phase 6, and the separate designs at the end of the spec's "Order of work". Removing v3 or `/agents` is decided after this phase, not in it.
- Every value from the server is escaped or set with `textContent`.
- Per CLAUDE.md, a person runs git, `node`, `go` and any test run BAP refuses. Commit blocks are PowerShell from the repository root. The working tree already holds unrelated uncommitted files: add only the files each step names.

## Decisions made here (check these)

1. **Dropped, not ported:** Demo mode and the walkthrough, Print summary, the "This session" ID card (Activity filters by session), the fleet dots, 24-hour timeline, stat cards and work-stream bars (Home counts replace them), the static OBO ladder drawing, the per-event defense-layer badges and the blocked-action story drawer with "Verify the seal" (the call panel lists events and the chain state), the separate conversation view (session history plus Reveal replaces it), and the `/agents` Calls list (Activity replaces it). `showcase.html` and `/my` stay where they are.
2. **No Resources menu entry** until phase 5 gives it content.
3. **Viewers see no more than they can use today.** Events, Discovery, Access, Agents (programs, instances) and Policies (roles, rules, Cedar) are administrator-only, although the server would answer a viewer on a few of their reads.
4. **`/agents/app.js` is hosted by v4**, not copied, so approval and block logic has one implementation. `/agents` keeps working.
5. **The v4 default view becomes Home.**
6. **The dashboard process (`bapdashboard`) does not serve v4 today** (`dashboardui/server.go` has no `/dashboard/v4/` route, so it is a 404 there). Task 1 fixes it.

## Review Focus

1. A read fails or times out: "Needs you", coverage and step counts must say so, never "nothing needs you" or 0 (Tasks 7, 8).
2. The role drops in an open tab (sign-out, expired sign-in, wrong token): data already on the page is removed, not left behind a hidden menu (Tasks 1, 3).
3. A slow answer for a page already left arrives later and must not repaint it (Tasks 1, 5).
4. Agent-controlled text (host name, session ID, command, reason) in a new renderer must not become markup (Tasks 4, 5, 6).
5. A stop action that fails (freeze, stop session, deregister) must not read as done: show the error and re-read the state (Tasks 4, 5, 8).

## Pages, addresses and roles

Roles: `admin` (a verified admin token, or `/admin/me` role `realm-admin`), `viewer` (`realm-viewer`), `enclave` (`enclave-admin` or `enclave-viewer`), `''` (signed out: no pages, only sign-in). A = admin, V = viewer, E = enclave.

| Hash | Menu / page | Roles | Built by | Task |
|---|---|---|---|---|
| `#home` (default) | Home | A V | `home.js` | 8 |
| `#assurance` | Security Assurance | A V | `assurance.js` (exists) | 1 |
| `#activity` | Activity / Calls | A V | `calls.js` (exists) | 1 |
| `#activity/sessions` | Activity / Sessions | A V | `sessions.js` | 5 |
| `#activity/review` | Activity / Review | A V | `sessions.js` | 5 |
| `#activity/events` | Activity / Security and admin events | A | `admin.js` events, risky list from `sessions.js` | 2, 5 |
| `#agents/programs`, `#agents/instances` | Agents | A | `app.js` `programs`, `agents` | 3 |
| `#agents/machines` | Agents / Machines | A V | `machines.js` | 4 |
| `#agents/discovery` | Agents / Discovery | A | `discovery.js` | 2 |
| `#access` | Access / Requests | A | `app.js` `access` | 3 |
| `#access/approvals` | Access / Approval inbox | A | `admin.js` | 2 |
| `#access/tokens` | Access / Tokens | A | `tokens.js` | 6 |
| `#policies/roles`, `#policies/rules` | Policies | A | `app.js` `roles`, `rules` | 3 |
| `#policies/cedar` | Policies / Cedar, grant rules, sensitive paths | A | `admin.js` | 2 |
| `#policies/layers` | Policies / Layers | A V E | `layers.js` | 2 |
| `#settings/enrollment`, `#settings/passkeys`, `#settings/network` | Settings | A | `app.js` `enroll`, `passkeys`, `settings` | 3 |
| `#settings/platform` | Settings / Prompt reporting, write approval | A | `admin.js` | 2 |

---

### Task 1: The v4 shell, roles, and the dashboard port

**Files:**
- Create: `web/nav.js`, `web/v4.js`, `tests/test_console_nav.cjs`
- Modify: `web/v4.html`, `dashboardui/server.go`, `dashboardui/server_test.go`, `run_all_tests.bat`

**Interfaces:**
- Produces: `window.BapNav` (also `module.exports`): `role(me) -> 'admin'|'viewer'|'enclave'|''` (`me` is the `/admin/me` body or null); `pages(role) -> [{hash, menu, title}]` in menu order; `resolve(hash, role) -> hash` (the asked page if allowed, else the first allowed page, else `''`; empty hash means the default).
- Produces: `window.BapShell`, defined in `v4.js`: `getJSON(url) -> Promise<object>` (5 s timeout), `apiFetch(url, options) -> Promise<Response>` (rejects with `Error('HTTP <status>: <message>')`; same headers as v3's `apiFetch`), `token()`, `role()`, `say(text)`, `signIn()`, `register(hash, {show(), hide(), reset()})`. `show` returns nothing; a module checks `BapShell.epoch() ` before painting an answer and drops it if the epoch moved. `epoch()` changes on every navigation and role change.
- Markup: one `<section data-view="<hash>">` per page in `v4.html`; the shell shows exactly one.

The script now inline in `v4.html` moves into `v4.js`. The sign-in input id changes from `token` to `adminToken`. Role: with a stored token, `GET /api/v1/admin/inspector/data` succeeding means `admin`; otherwise ask `/admin/me`. A 401 or 403 from any read re-resolves the role. On a role change the shell calls `reset()` on every module and empties `#list`, `#assurance` and `#panel`, and closes the call dialog.

Add to each table row only when its task builds the page, so no menu entry is ever empty. This task adds `#assurance` and `#activity` (default until Task 8).

- [ ] **Step 1: Failing tests.** `tests/test_console_nav.cjs`: `role` maps the five cases (`realm-admin`, `realm-viewer`, `enclave-admin`, `enclave-viewer`, null); for each role `pages(role).map(p => p.hash)` equals the list in the table (for this task: A and V get `activity`, `assurance`; E and `''` get none); `resolve('#access', 'viewer') === 'activity'`; `resolve('#nonsense', 'admin') === 'activity'`; `resolve('#activity', '') === ''`. In the same file, run `v4.js` in `node:vm` with a fake DOM and `fetch`: a 401 on a read while `admin` calls every registered module's `reset()` once and leaves `#list` and `#panel` empty; `epoch()` differs after a hash change; a `/api/v1/calls` answer that resolves after the hash moved to `#assurance` does not paint `#list`. In `server_test.go`, `TestTheDashboardServesV4`: `GET /dashboard/v4/` is 200 and contains `BAP Console v4`; `GET /dashboard/v4?session=a` is 307 to `/dashboard/v4/?session=a`.
- [ ] **Step 2:** `node tests/test_console_nav.cjs` and, in `bap-controlplane`, `go test ./internal/dashboardui/ -run ServesV4`. Expected: both FAIL.
- [ ] **Step 3:** Implement. In `server.go` add the two v4 routes the way v3's are written, serving `v4.html`.
- [ ] **Step 4:** Step 2's commands, then `node tests/test_console_calls.cjs; node tests/test_console_assurance.cjs; go test ./internal/api/ -run "V4|DashboardPages"`. Expected: PASS. Add `test_console_nav.cjs` to the `for %%t in (...)` list.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal/dashboardui tests/test_console_nav.cjs run_all_tests.bat; git commit -m "Give v4 a shell with pages by role and serve it on the dashboard port"
```

### Task 2: Host the shared v3 modules

**Files:**
- Modify: `web/v4.html`, `web/v4.js`, `web/nav.js`
- Test: `tests/test_console_hosted.cjs` (new), `tests/test_console_nav.cjs`, `run_all_tests.bat`

**Interfaces:**
- Consumes: `BapShell`, `BapNav` (Task 1); `BAPAdmin.{init,show,hide,authChanged,events}`, `BAPDiscovery.{init,show,hide,authChanged}`, `BAPLayers.{init,show,hide,authChanged}`, initialised with the same dependency objects `v3.html` passes (search `window.BAPAdmin.init`), with `isLive` always true.
- Produces: pages `policies/cedar`, `policies/layers`, `access/approvals`, `settings/platform`, `activity/events`, `agents/discovery`.

Copy the markup of v3's `viewAdmin`, `viewLayers`, `viewEvents`, `viewDiscovery` and `discoveryDrawer` into `v4.html` with the same ids, and the CSS rules those classes need. `admin.js` finds its elements by id, so keep all of `viewAdmin` inside one `#adminWorkspace` and mark each inner section `data-page="<hash>"`; the shell shows the sections of the current page only.

- [ ] **Step 1: Failing test** `tests/test_console_hosted.cjs`: collect every `$('id')`/`el('id')`/`showMessage('id'`/`status('id'` literal in `admin.js`, `layers.js` and `discovery.js`; each has `id="<id>"` in `v4.html` exactly once; `v4.html` has no duplicate id at all. Extend the nav test with this task's rows (E gets exactly `policies/layers`).
- [ ] **Step 2:** `node tests/test_console_hosted.cjs`. Expected: FAIL (ids missing).
- [ ] **Step 3:** Implement. A module's `reset()` is its `authChanged()`.
- [ ] **Step 4:** `node tests/test_console_hosted.cjs; node tests/test_console_nav.cjs; node tests/test_v3_admin.cjs; node tests/test_v3_discovery.cjs`. Expected: PASS, and `git diff --stat` lists none of the three shared modules.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal/dashboardui/web tests/test_console_hosted.cjs tests/test_console_nav.cjs run_all_tests.bat; git commit -m "Show policies, approvals, events and discovery in v4"
```

### Task 3: Host the /agents screens

**Files:**
- Modify: `api/agents_ui/app.js`, `web/v4.html`, `web/v4.js`, `web/nav.js`
- Test: `tests/test_console_registry.cjs` (new), `tests/test_console_nav.cjs`, `run_all_tests.bat`

**Interfaces:**
- Consumes: `BapShell`. `v4.html` loads `<script src="/agents/app.js">` (both servers already serve it).
- Produces: `app.js` reads `window.BapHost = { token(), page() -> VIEWS key, signedOut() }`, defined before it loads. When present it exports `window.BapRegistry = { show(), hide(), reset() }`.

With a host, `app.js`: does not start by itself; takes the token from `host.token()` and the view from `host.page()`; draws no menu; ignores `hashchange`; does not bind `login` or `signout` or write `#who`; on 401 or 403 stops its timer, resets and calls `host.signedOut()`. `hide()` stops the 1.5 s refresh. `reset()` drops `state`, `last`, the per-view UI state, and empties the table, drawer, scan list and enrollment code. Without a host it behaves as today. An answer that arrives after `hide()` or `reset()` is dropped.

`v4.html` gets the elements of `agents_ui/index.html` from `errorbar` through the `settings` panel, without `login`, `header` and `nav`, inside `#registry`, with that page's CSS scoped under `#registry`.

- [ ] **Step 1: Failing test** `tests/test_console_registry.cjs`, running `app.js` in `node:vm` with fake elements, `fetch` and timers: with a host, loading it makes no request and no timer; `show()` requests `/api/v1/admin/agents/overview` with `X-BAP-Admin-Token` equal to `host.token()`; a 403 answer calls `signedOut` once and leaves `#tbody` empty; `reset()` empties `#enrollresult` and `#tbody`; an answer resolved after `hide()` draws nothing; without a host and without a token it asks the overview as today. Extend the hosted test's id check to `app.js`, and the nav test with this task's rows.
- [ ] **Step 2:** `node tests/test_console_registry.cjs`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `node tests/test_console_registry.cjs; node tests/test_console_hosted.cjs; node tests/test_console_nav.cjs; go test ./internal/api/` (in `bap-controlplane`). Expected: PASS.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal/api/agents_ui/app.js bap-controlplane/internal/dashboardui/web tests/test_console_registry.cjs tests/test_console_hosted.cjs tests/test_console_nav.cjs run_all_tests.bat; git commit -m "Show the agent, access, role, rule and enrollment screens in v4"
```

### Task 4: Machines and record sync

**Files:**
- Create: `web/machines.js`, `tests/test_console_machines.cjs`
- Modify: `web/v4.html`, `web/v4.js`, `web/nav.js`, `run_all_tests.bat`

**Interfaces:**
- Consumes: `BapShell`; `GET /api/v1/agents`, `GET /api/v1/admin/sync/status`, `POST /api/v1/admin/sync/request`, `POST /api/v1/control/quarantine`, `POST /api/v1/agents/deregister`.
- Produces: `window.BapMachines` (and `module.exports`): `state(agent, now) -> 'online'|'offline'|'frozen'`, `rows(agents, {filter, search, admin}) -> html`, `sync(report, admin) -> html`, `act(shell, action, target) -> Promise` (`action` is `freeze`, `unfreeze` or `deregister`; on failure it calls `shell.say` and reloads).

Port `renderRegisteredAgents` and `syncRender`/`requestSync` from `v3.html`: same filters, search fields, online rule, "Reporting recovered", sync state words, request payloads and confirm texts. Action buttons exist only for `admin`. Page `agents/machines`.

- [ ] **Step 1: Failing test:** `state` for `status: 'quarantined'`, `is_online: true`, and `is_online` absent with an old and a fresh heartbeat (threshold as v3); deregistered machines are not listed; `rows` with `admin: false` has no `<button data-action`; a hostname `<img onerror=x>` is escaped; an unknown sync status is shown as received with no `ok` color; `act` with a shell whose `apiFetch` rejects calls `say` with the error and reads `/api/v1/agents` again.
- [ ] **Step 2:** `node tests/test_console_machines.cjs`. Expected: FAIL.
- [ ] **Step 3:** Implement. A failed action shows its error and reloads the list.
- [ ] **Step 4:** Same command and the nav test. Expected: PASS.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal/dashboardui/web tests/test_console_machines.cjs tests/test_console_nav.cjs run_all_tests.bat; git commit -m "Show machines and record sync in v4"
```

### Task 5: Sessions, history, review and risky actions

**Files:**
- Create: `web/sessions.js`, `tests/test_console_sessions.cjs`
- Modify: `web/v4.html`, `web/v4.js`, `web/nav.js`, `run_all_tests.bat`

**Interfaces:**
- Consumes: `BapShell`; `GET /api/v1/sessions`, `/api/activity/live`, `/api/v1/sessions/history?session_id=`, `/api/v1/admin/history/review?since=`, `/api/v1/audit/risky-events?limit=100&offset=&snapshot=`; `POST /api/v1/control/agent/kill`, `POST /api/v1/prompts/reveal`.
- Produces: `window.BapSessions` (and `module.exports`): `merge(sessions, live) -> [session]`, `coverage(list, admin) -> html`, `history(timeline, filter) -> html`, `review(report) -> html`, `risky(events) -> html`, `stop(shell, sessionId) -> Promise` (on failure it calls `shell.say` and reloads), `openHistory(shell, sessionId) -> Promise`.

Port from `v3.html`: the `sessionMap` building and PID reconciliation in `loadLive` (as `merge`), the coverage table and its rendering, the session stop handler (same confirm text and payload), `histRender` with its filters and "What this record cannot tell you", `revRender` with its "cannot see" list, and `openRiskyActions`. A history row opens with a button, not a double click. The history dialog gets a `Reveal` button that calls the reveal route and writes the text with `textContent`. Risky actions are a second list on `activity/events`.

- [ ] **Step 1: Failing test:** `merge` drops simulated sessions (`simulated: true` or id `sess-v3-`), marks an `observed-` session `reconciled` when a managed one has the same host and PID, and does not let an older activity event reopen a closed session; `coverage` has no stop button when `admin` is false; `history` and `review` show the gaps and limits lists; a command or reason `<img onerror=x>` is escaped in all four renderers; a risky event with `decision: 'audit_permitted'` reads `Flagged`, not `Blocked`; `stop` with a rejecting `apiFetch` calls `say` and reads `/api/v1/sessions` again; `openHistory` whose answer arrives after `epoch()` moved writes nothing.
- [ ] **Step 2:** `node tests/test_console_sessions.cjs`. Expected: FAIL.
- [ ] **Step 3:** Implement. Every answer is checked against `BapShell.epoch()`.
- [ ] **Step 4:** Same command and the nav test. Expected: PASS.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal/dashboardui/web tests/test_console_sessions.cjs tests/test_console_nav.cjs run_all_tests.bat; git commit -m "Show sessions, their history, the review and risky actions in v4"
```

### Task 6: Tokens

**Files:**
- Create: `web/tokens.js`, `tests/test_console_tokens.cjs`
- Modify: `web/v4.html`, `web/v4.js`, `web/nav.js`, `run_all_tests.bat`

**Interfaces:**
- Consumes: `BapShell`, `GET /api/v1/sts/inspector` (administrator only, `holdsTokens`).
- Produces: `window.BapTokens` (and `module.exports`): `page(data, now) -> html`.

Port `renderOBOExchanges` and the grant detail dialog from `v3.html`: the four counts, the token bindings, the task grants and the exchange history, on `access/tokens`. A list the answer does not include reads "not reported", not 0.

- [ ] **Step 1: Failing test:** an expired `active` token is not counted as active; a denied exchange whose reason contains `replay` counts as a replay blocked; `page({}, now)` contains `not reported`; a scope `<img onerror=x>` is escaped; no field the v3 view does not print (in particular no raw token value) appears.
- [ ] **Step 2:** `node tests/test_console_tokens.cjs`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Same command and the nav test. Expected: PASS.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal/dashboardui/web tests/test_console_tokens.cjs tests/test_console_nav.cjs run_all_tests.bat; git commit -m "Show tokens and task grants in v4"
```

### Task 7: The six steps API

**Files:**
- Create: `api/home_routes.go`, `api/home_test.go`
- Modify: `api/handlers.go` (route beside `/api/v1/calls`), `authz/grants.go`

**Interfaces:**
- Consumes: `s.recentCalls()`, `s.registry.List()`, `s.instances`, `s.inventory.Summary`, `s.policyStore.GrantRules()`, `s.auditStore.VerifyChain()`.
- Produces: `func (tm *TokenMinter) DefaultTTL() time.Duration`.
- Produces: `GET /api/v1/home` (`requireAdminViewer`) returns `{"steps": [HomeStep] (six, in order), "truncated": bool}`.

```go
type HomeCount struct {
	Label string `json:"label"`
	N     *int   `json:"n"` // null when the source could not be read
}
type HomeStep struct {
	Number  int         `json:"number"`
	Title   string      `json:"title"`
	Counts  []HomeCount `json:"counts"`
	Missing []string    `json:"missing"`
}
```

"Recent" is the events `recentCalls` reads. No field says a step passed.

| # | Title | Counts (label: source) | Missing |
|---|---|---|---|
| 1 | Find every agent and know where it runs | `machines enrolled`: registry; administrator only, `machines with a fresh scan` and `open discovery findings`: inventory summary | `Agents and MCP setups are found on enrolled machines only.` |
| 2 | Every agent gets its own identity | `agent instances running`: usable instances; `recent API calls by a known instance`; `recent commands with a session label only` | `Sessions seen only by hooks have a label, not a verified instance.` |
| 3 | Every task states its intent | none | `Not built: a task can be attested, but nothing requires it.` |
| 4 | Policy allows or denies | `recent calls allowed`, `recent calls refused`, `recent calls run in audit mode` | rules not enforced: `Grant rules are not enforced: a grant needs no rule.`; enforced: none |
| 5 | A grant follows | `recent grants issued`: grant records with `ALLOW` | `An unused grant lasts <DefaultTTL in minutes> minutes.` |
| 6 | Every call is checked and every action is logged | `recent calls recorded` | `SIEM is not connected.`; broken chain adds `The log chain is broken.` |

- [ ] **Step 1: Failing tests:** `TestHomeNeedsAnAdministratorOrViewer` (401 without a credential; 200 for a viewer, with no discovery labels); `TestAnEmptyServerClaimsNothing` (six steps, every `n` 0 or null, step 3 has no counts, step 6 says SIEM is not connected); `TestHomeCountsComeFromTheLog` (after one allowed and one refused grant made with `newGrantRun`: step 4 counts 1 and 1, step 5 counts 1); `TestAnUnreadableInventoryIsUnknownNotZero` (server without a usable inventory: the two discovery counts have `"n": null`); `TestHomeSaysWhenOlderEventsAreLeftOut` (`callReadCap = 1`); `TestABrokenChainIsSaid`.
- [ ] **Step 2:** `go test ./internal/api/ -run "Home|ClaimsNothing|Unreadable|BrokenChainIsSaid"`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Same command, then `go test ./internal/api/ ./internal/authz/`. Expected: PASS.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal/api/home_routes.go bap-controlplane/internal/api/home_test.go bap-controlplane/internal/api/handlers.go bap-controlplane/internal/authz/grants.go; git commit -m "Count the six steps from the control plane's records"
```

### Task 8: The Home page

**Files:**
- Create: `web/home.js`, `tests/test_console_home.cjs`
- Modify: `web/v4.html`, `web/v4.js`, `web/nav.js`, `api/ui_token_test.go`, `run_all_tests.bat`

**Interfaces:**
- Consumes: `GET /api/v1/home`, `/api/v1/calls?outcome=refused&limit=10`, `/api/v1/calls?outcome=audit_only&limit=10`, `/api/v1/control/revocations`, `/api/v1/escalation/requests` (admin), `/api/v1/sessions`, `/api/activity/live`; `BapCalls.row`, `BapSessions.merge` and `coverage`, `BapRegistry` with page `attention`; `POST /api/v1/control/kill-switch`.
- Produces: `window.BapHome` (and `module.exports`): `steps(report) -> html`, `refusals(refused, audit) -> html`, `freeze(revocations, admin) -> html`, `waiting(requests) -> html`, `setFreeze(shell, enabled) -> Promise` (on failure it calls `shell.say`; either way it reads the revocations again). A `null` argument means the read failed.

Order on the page: needs you, freeze state, refusals, coverage, the six steps. Needs you for `admin` is the hosted `attention` view (the registry container moves here while Home is shown) plus the number of pending inbox requests, linking to `#access/approvals`; for `viewer` it reads `Approvals are visible to administrators only.` Audit-mode calls are listed apart from refusals under `Ran in audit mode: not stopped`. Freeze and unfreeze keep v3's behaviour (`openFreeze`: type `FREEZE`; unfreeze confirm text), with the reason `from console v4`; the state shown is re-read from the server afterwards. Home becomes the default page.

- [ ] **Step 1: Failing test:** `steps` shows `not known` for `n: null` and contains no `badge ok`; `steps(null)`, `refusals(null, null)`, `waiting(null)` and `freeze(null, true)` each say `could not be read`, and `freeze(null, true)` does not say the fleet is not frozen; `freeze` has no button for a viewer; `refusals([], [])` reads `No recent refusals.`; hostile text is escaped; `setFreeze` with a rejecting `apiFetch` calls `say` and reads `/api/v1/control/revocations` again. Nav test: `home` first for A and V, default `home`. `ui_token_test.go`: add `"/dashboard/home.js": "BapHome"` and the other new scripts to the served map.
- [ ] **Step 2:** `node tests/test_console_home.cjs`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `node tests/test_console_home.cjs; node tests/test_console_nav.cjs; go test ./internal/api/ -run V4` . Expected: PASS.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal/dashboardui/web bap-controlplane/internal/api/ui_token_test.go tests/test_console_home.cjs tests/test_console_nav.cjs run_all_tests.bat; git commit -m "Add Home to v4"
```

### Task 9: Nothing dropped by accident, roles enforced

**Files:**
- Create: `tests/test_console_parity.cjs`, `api/console_roles_test.go`
- Modify: `run_all_tests.bat`, `docs/superpowers/plans/2026-12-29-console-call-story.md` (phase 0 table)

- [ ] **Step 1: Parity test.** Collect every `/api/...` literal (path without query) from `v3.html`, `admin.js`, `layers.js`, `discovery.js` and `agents_ui/app.js`. Each must appear in a script v4 loads, or in a `DROPPED` map with a reason. Start with an empty map. An entry's reason must be one from "Decisions" 1, "replaced by" a named v4 route, or "placeholder text, not a call" (`/api/v1/financial-records` in the grant rule form).
- [ ] **Step 2: Role test** `TestTheServerRefusesWhatV4Hides`, using the signed-in cookies of `roles_test.go`: a viewer gets 401 or 403 on every `POST` v4 sends (kill switch, quarantine, deregister, sync request, agent kill, instance and grant revoke, policy settings) and on `/api/v1/sts/inspector` and `/api/v1/admin/agents/overview`; an enclave role gets 401 or 403 on `/api/v1/home`, `/api/v1/calls`, `/api/v1/assurance`, `/api/v1/sessions` and `/api/v1/agents`, and 200 on `/api/v1/tenancy`.
- [ ] **Step 3:** `node tests/test_console_parity.cjs` and, in `bap-controlplane`, `go test ./internal/api/ -run V4Hides`. Expected: PASS. A failure here is a missing screen or a guard gap: fix the screen; report a guard gap to the owner before changing any guard.
- [ ] **Step 4:** Add to the phase 0 table a line per v3 or `/agents` screen it does not name (kill switch and freeze, record sync, history review, session history, risky actions, passkeys, showcase), with its v4 place or "dropped" and why.
- [ ] **Step 5:** `cmd /c run_all_tests.bat`, and `go test ./...` in `bap-controlplane`. Expected: PASS.
- [ ] **Step 6: Look at it.** Start a control plane and open `/dashboard/v4/` with the admin token; visit every page in the table above, then sign out on one and confirm no data remains. Open the same on a `bapdashboard` port. Record what was seen and what was not (viewer and enclave sign-in need an identity provider).
- [ ] **Step 7: Commit**

```powershell
git add tests/test_console_parity.cjs bap-controlplane/internal/api/console_roles_test.go run_all_tests.bat docs/superpowers/plans/2026-12-29-console-call-story.md; git commit -m "Check v4 has every screen and the server still enforces roles"
```

## Not in this plan

SIEM delivery, phases 5 and 6, the separate designs, removing v3, `/agents` or `v2.html`, and new filters, trust provider settings or policy version history, which no screen has today.
