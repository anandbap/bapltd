# Console v4: Security Assurance (phase 3) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Security Assurance page in v4 that shows each of R1 to R14 with its state and evidence, filled by a repeatable script of positive and negative checks.

**Architecture:** A version-controlled requirement file names the checks; `scripts/scorecard_demo.py` runs them and posts its results; the control plane records each run in the hash-chained audit log and decides every state when the page is read, confirming cited evidence against its own log. Delegation is limited to 3 hops and revoking an agent is recorded.

**Tech Stack:** Go (`bap-controlplane`), Python 3.9+ with `cryptography` (the script), plain HTML and JavaScript (`internal/dashboardui/web`), Node for page tests. No new dependencies.

**Spec:** [docs/superpowers/specs/2026-12-29-console-story-design.md](../specs/2026-12-29-console-story-design.md). Earlier phases: [call story plan](2026-12-29-console-call-story.md).

## Global Constraints

- A requirement with no evidence reads as not verified or missing, never as passed. "Marking a requirement met because a file says so, or because one event succeeded" is a non-goal.
- A requirement is "verified" only when **all** its checks passed here. Otherwise it says which checks are failing or missing.
- "Each result carries its date and release, and goes stale after an upgrade."
- The requirement set is a configuration file, so another customer's list needs no code change.
- "Intent is never authority"; autonomous agents never use a human identity. No decision added here reads an intent or a person.
- Claim nothing about a refused action's effect beyond what the test resource saw.
- The new console is v4. `v3.html` and `v2.html` are not edited.
- Out of scope: SIEM delivery, Home, Resources, and the separate designs at the end of the spec's "Order of work".
- Per CLAUDE.md, a person runs git, interpreters (`python`, `node`) and any test run BAP refuses. Commit blocks are PowerShell from the repository root. Another session may share this folder: add only the files each step names.

## Where the requirements stand (read from code on 2026-12-30, nothing run)

Changes from the spec's table: **R3** grants now default to 5 minutes (`authz/grants.go`), though the workstation credential still lasts 365 days. **R8** a revoked instance's grants are revoked but no revocation event is recorded for them (`handleRevokeInstance`). **R9** the gateway already sends `X-BAP-Verified-Grant` to the backend; the missing part is a resource that logs it. **R13** `MaxDepth` is still 8; a child's expiry is capped to its parent's and its uses count against every ancestor. The other rows read as the spec says.

## Decisions made here (check these)

1. **"Here" is decided by the control plane, not claimed.** A run counts as run on this deployment only if evidence it cites is in this control plane's log. Posted to another control plane, the same passes read "passed in a test".
2. **Known gaps are checks with no runner.** They keep a requirement from reading verified. With this list only R13 can reach "verified". Beyond the spec's four states, the page also shows "Failing" and "Missing".
3. **The script drives agent instances directly** (the helpers in `tests/_instance.py`), not Codex or `bapedge`: copying and replaying a grant needs the raw token. So it does not test the identity service, and R1 lists that as a gap.
4. **BAP does not read the resource's log.** The test API records the grant ID it received and the script compares. The call panel keeps "resource log: not checked".

## Review Focus

1. The log chain is broken: nothing reads verified or passed (Task 4).
2. The script reports a pass the log does not show: "not confirmed", never passed (Task 4).
3. A later failing run replaces an earlier pass; a result from another release is stale (Task 3).
4. A refusal for the wrong reason counted as a pass, such as a broken gateway refusing everything or a grant rule refusing what delegation should refuse (Task 6).
5. The script stops halfway: checks it did not reach are not submitted, and read "not run" (Task 6).

## Interfaces shared by the tasks

States of a check: `verified`, `test_passed`, `failed`, `unconfirmed`, `stale`, `not_run`, `not_covered`.

States of a requirement, with the page's words:

| State | Words | When (first rule that matches) |
|---|---|---|
| `missing` | Missing | its capability is `no` or not listed |
| `not_covered` | Not covered | every check is a gap |
| `failing` | Failing | any check `failed` or `unconfirmed` |
| `not_verified` | In source, not verified | no check is `verified` or `test_passed` |
| `verified` | Verified on this deployment | every check is `verified` |
| `test_passed` | Passed in a test | every check is `verified` or `test_passed` |
| `partly_verified` | Partly verified | every passed check is `verified` |
| `partly_tested` | Partly passed in a test | otherwise |

---

### Task 1: Delegation stops at 3 hops

**Files:**
- Modify: `bap-controlplane/internal/instances/registry.go:35`
- Test: `bap-controlplane/internal/instances/depth_test.go` (new)

**Interfaces:**
- Produces: `instances.MaxDepth == 3`. A root is depth 0, so registering a fourth subagent below it fails with `subagent nesting is too deep`.

- [ ] **Step 1: Failing test** `TestDelegationStopsAtThreeHops`: register a root and three nested children (distinct `JKT` and `PublicKey`, same `Host`); each succeeds with `Depth` 1, 2, 3. A fourth returns an error containing `too deep`.
- [ ] **Step 2:** `go test ./internal/instances/ -run ThreeHops` in `bap-controlplane`. Expected: FAIL (the fourth registers).
- [ ] **Step 3:** Set `MaxDepth = 3`. Delegation needs a registered child of the delegating instance, so this bounds grants too.
- [ ] **Step 4:** `go test ./internal/instances/ ./internal/api/ ./internal/policy/`. Expected: PASS. Then search `docs/` for a stated nesting limit of 8 and correct it.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal/instances; git commit -m "Limit delegation to 3 hops"
```

### Task 2: Revoking an agent is recorded

**Files:**
- Modify: `bap-controlplane/internal/api/instances.go` (`handleRevokeInstance`)
- Test: `bap-controlplane/internal/api/instance_revocation_test.go` (new)

**Interfaces:**
- Consumes: `func (s *Server) recordRevocation(r *http.Request, grantIDs []string, reason string)` (`grant_record.go`).
- Produces: every grant revoked by `POST /api/v1/instances/revoke` has a `grant.revoke` event, so its call view has `RevokedBy` set.

- [ ] **Step 1: Failing test** `TestRevokingAnAgentRecordsItsGrants`: with `newGrantRun`, exchange a grant, POST the revoke route as admin with `{"instance_id": g.inst.ID}`; `GET /api/v1/calls/g-<grant id>` has `call.revoked_by == "admin token"`.
- [ ] **Step 2:** `go test ./internal/api/ -run RevokingAnAgentRecords`. Expected: FAIL (`revoked_by` empty).
- [ ] **Step 3:** After the revocation loop, call `s.recordRevocation(r, revokedGrants, reason)` when `revokedGrants` is not empty.
- [ ] **Step 4:** Same command, then `go test ./internal/api/`. Expected: PASS.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal/api/instances.go bap-controlplane/internal/api/instance_revocation_test.go; git commit -m "Record the grants revoked with an agent"
```

### Task 3: The requirement set and how a state is decided

**Files:**
- Create (under `bap-controlplane/internal/assurance/`): `assurance.go`, `requirements.json`, `capabilities.json`, `assurance_test.go`

**Interfaces:**
- Produces:

```go
type Check struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Expect string `json:"expect,omitempty"` // how the log confirms it; "report" when it cannot
	Gap    string `json:"gap,omitempty"`    // why nothing checks it; exactly one of Expect and Gap
}
type Requirement struct {
	ID         string  `json:"id"`
	Title      string  `json:"title"`
	Capability string  `json:"capability"`
	Checks     []Check `json:"checks"`
}
type Evidence struct {
	GrantID    string `json:"grant_id,omitempty"`
	InstanceID string `json:"instance_id,omitempty"`
	Action     string `json:"action,omitempty"`
	Resource   string `json:"resource,omitempty"`
}
type Result struct {
	Check    string     `json:"check"`
	Passed   bool       `json:"passed"`
	Detail   string     `json:"detail,omitempty"`
	Ms       int64      `json:"ms,omitempty"`
	Evidence []Evidence `json:"evidence,omitempty"`
}
type Run struct {
	Script  string   `json:"script"`
	Release string   `json:"release"` // the release of the control plane the checks ran against
	Rig     string   `json:"rig"`     // what they ran against, in words
	Results []Result `json:"results"`
	Time    string   `json:"time,omitempty"` // set by the server
	By      string   `json:"by,omitempty"`   // set by the server
}
type CheckStatus struct {
	Check
	State  string     `json:"state"`
	Detail string     `json:"detail,omitempty"`
	Ms     int64      `json:"ms,omitempty"`
	Time    string     `json:"time,omitempty"`
	Release string     `json:"release,omitempty"`
	Rig     string     `json:"rig,omitempty"`
	Evidence []Evidence `json:"evidence,omitempty"`
}
type Status struct {
	ID     string        `json:"id"`
	Title  string        `json:"title"`
	State  string        `json:"state"`
	Checks []CheckStatus `json:"checks"`
}
// Confirmer is what the control plane's own log says about a run.
type Confirmer interface {
	Here(run Run) bool                       // some evidence the run cites is in this log
	Confirms(expect string, r Result) bool   // the log shows what r claims
	Intact() bool                            // the log chain verifies
}
func Load(path string) ([]Requirement, error) // "" is the embedded list
func Evaluate(reqs []Requirement, runs []Run /* oldest first */, release string, c Confirmer) []Status
```

`capabilities.json` is embedded only: a map of capability name to `yes`, `partly` or `no`.

A check's state: `Gap` set gives `not_covered`; else the latest result for its ID across runs; none gives `not_run`; `run.Release != release` gives `stale`; `!Passed` gives `failed`; a broken chain gives `unconfirmed`; not `Here(run)` gives `test_passed`; `Expect != "report" && !Confirms(...)` gives `unconfirmed`; else `verified`.

`requirements.json` holds exactly these. `gap:` entries have the text as their `Gap`.

| Req (capability: value) | Check ID → expect, or gap |
|---|---|
| R1 Own identity per agent (`agent-identity`: partly) | `agent-distinct-identity` → grant_issued · `hook-session-identity` gap: hook-only sessions have no verified instance · `identity-process-binding` gap: this script does not use the identity service |
| R2 No standing access (`grants`: partly) | `no-grant-without-rule` → grant_refused · `grant-single-use` → use_refused · `grant-task-binding` gap: grants are not tied to a task or schedule |
| R3 Short-lived credentials (`grants`: partly) | `grant-expires-within-5m` → grant_short · `host-credential-lifetime` gap: the workstation credential lasts a year |
| R4 Stolen tokens useless (`key-bound-grants`: partly) | `copied-grant-refused` → report · `replayed-grant-refused` → use_refused · `agent-key-isolation` gap: the same OS user can reach the key |
| R5 Per record, every call, live facts (`gateway`: partly) | `grant-for-one-record` → use_refused · `live-facts` gap: request bodies and backend data are not judged |
| R6 Human approval of the exact action, once (`approval`: partly) | `api-call-approval` gap: API calls have no approval step · `command-approval-once` gap: passkey approval of commands is not run by this script |
| R7 No bypass (`gateway`: partly) | `direct-call-refused` → report · `no-grant-refused` → report · `real-resource-paths` gap: direct paths to your own resources are not tested |
| R8 Fast revocation, measured (`revocation`: partly) | `revoke-stops-issued-grant` → revoked_then_refused · `revoke-stops-new-grants` → grant_refused · `revoke-stops-subagents` → revoked_then_refused · `open-session-cutoff` gap: open database and streaming sessions are not measured · `offline-gateway-delay` gap: a gateway without central consumption learns of revocation up to 30 seconds late |
| R9 One ID in both logs (`grant-id-forwarding`: partly) | `resource-receives-grant-id` → grant_used · `forged-grant-header-replaced` → grant_used · `resource-logging` gap: your resources must log the ID themselves |
| R10 No stored secrets in agents (`credential-injection`: partly) | `call-without-api-secret` → grant_used · `other-secrets` gap: other secrets on the machine and the model key are not covered |
| R11 Same controls on every runtime (`one-policy`: partly) | `one-policy-all-runtimes` gap: rules, Cedar and permission policy are separate |
| R12 LLM gateway accepts the agent token (`llm-gateway`: no) | `llm-gateway-agent-token` gap: only a stand-in model gateway exists |
| R13 Delegation narrows, at most 3 hops (`delegation`: yes) | `three-hops-allowed` → delegated_used · `fourth-hop-refused` → report · `child-cannot-widen-action` → grant_refused · `child-cannot-widen-resource` → grant_refused · `child-expiry-not-later` → expiry_narrowed · `child-shares-use-budget` → use_refused |
| R14 RAG respects the user's access (`rag-user-access`: no) | `rag-user-access` gap: the person is not passed to retrieval |

- [ ] **Step 1: Failing tests** with literal requirements and a fake `Confirmer`:
  - `TestNoRunIsNeverPassed`: embedded list, no runs. No status is `verified`, `test_passed`, `partly_verified` or `partly_tested`; R12 and R14 are `missing`; R6 and R11 are `not_covered`; R3 is `not_verified`.
  - `TestAGapStopsVerified`: all runnable checks confirmed; a requirement with one gap is `partly_verified`, one with none is `verified`.
  - `TestALaterFailureReplacesAPass`, `TestAnotherReleaseIsStale` (state `stale`, requirement `not_verified`), `TestARunElsewhereIsOnlyATestPass`, `TestAnUnconfirmedPassFails`, `TestABrokenChainVerifiesNothing`.
  - `TestTheEmbeddedListIsWellFormed`: unique check IDs, each with exactly one of `Expect` and `Gap`, each capability listed.
  - `TestABadRequirementFileIsRefused`: duplicate ID, both or neither of `Expect`/`Gap`, unknown `Expect`, zero checks each return an error.
- [ ] **Step 2:** `go test ./internal/assurance/`. Expected: FAIL (no package).
- [ ] **Step 3:** Implement. Known `Expect` values: `report`, `grant_issued`, `grant_refused`, `grant_used`, `use_refused`, `grant_short`, `delegated_used`, `expiry_narrowed`, `revoked_then_refused`.
- [ ] **Step 4:** Same command. Expected: PASS.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal/assurance; git commit -m "Add the requirement set and how its states are decided"
```

### Task 4: Record runs and serve the assurance report

**Files:**
- Create: `bap-controlplane/internal/api/assurance_routes.go`, `assurance_confirm.go`, `assurance_test.go`
- Modify: `bap-controlplane/internal/api/handlers.go` (routes beside `/api/v1/calls`; `Server` field), `internal/audit/store.go` (`coveredByV9`), `bap-controlplane/cmd/server/main.go`

**Interfaces:**
- Consumes: `internal/assurance` (Task 3), `buildCallViews`, `s.auditStore.List(0)`, `s.auditStore.VerifyChain()`.
- Produces: `POST /api/v1/assurance/runs` (`requireAdminAuth`), body `assurance.Run`, at most 256 KiB and 200 results, `detail` cut to 300 characters. 400 for an unknown check ID, a gap check, or an empty `release` or `results`. 201 with `{"recorded": n}`.
- Produces: the run is stored as one audit event `{Source: "controlplane-assurance", Executable: "verification.run", FullCommand: "verification run: <passed>/<total> passed", Decision: "recorded", Reason: <the Run as JSON, with server Time and By>}`. `coveredByV9` includes that source, so `Reason` is chained. `By` is `admin token` or the signed-in email, as `recordRevocation` does.
- Produces: `GET /api/v1/assurance` (`requireAdminViewer`) returns `{"release": string, "log_chain": "intact"|"broken", "requirements": [assurance.Status], "runs": [{"time","by","script","rig","release","passed","total"}]}`, runs newest first, at most 10.
- Produces: `func releaseID() string`: `version.Version + " " + commit`, where `commit` is `version.GitCommit`, or when that is `dev`, the first 12 characters of `vcs.revision` from `debug.ReadBuildInfo` with `+modified` when `vcs.modified` is true.
- Produces: `func (s *Server) SetRequirements(path string) error`, called from `main.go` with `os.Getenv("BAP_REQUIREMENTS_FILE")`; an error stops startup.

How `Confirms` reads the log. `record(id)` is the `GRANT`/`ALLOW` record for a grant ID; a "refused use" is a deny event with that grant ID from `resource_authorization` or `bap-gateway-pep`. Every evidence item must satisfy the rule, and no evidence never confirms.

| Expect | The log shows |
|---|---|
| `grant_issued` | `record(grant_id)` with `InstanceID == instance_id` |
| `grant_refused` | a `GRANT`/`DENY` record with that instance, action and resource |
| `grant_used` | the call `g-<grant_id>` is `allowed` |
| `use_refused` | a refused use |
| `grant_short` | `record` whose expiry minus timestamp is at most 5m2s |
| `delegated_used` | the call is `allowed` and `record.Lineage` has 4 or more IDs |
| `expiry_narrowed` | two items, child then parent, both recorded, child expiry not later |
| `revoked_then_refused` | a `grant.revoke` event, a refused use after it, and no admitted use |

`Here(run)`: any cited `grant_id` or `instance_id` appears in a grant record of this log.

- [ ] **Step 1: Failing tests**, using `newGrantRun`, `ingest` and `serveAsAdmin`:
  - `TestPostingARunNeedsAnAdministrator` (401 without a credential) and `TestAViewerCanReadAssurance`.
  - `TestARunIsRecordedAndChained`: after a 201, altering the stored event's `Reason` makes `VerifyChain` fail.
  - `TestAPassTheLogShowsIsVerified`: exchange a grant, post `grant-expires-within-5m` citing it; the check is `verified`.
  - `TestAPassTheLogDoesNotShowIsNotConfirmed`: one run citing a real grant and, for `replayed-grant-refused`, a grant that was never refused: that check is `unconfirmed`, R4 `failing`.
  - `TestEachExpectationNeedsItsEvidence`: a table over every expect row above with literal events: one satisfying set and one near miss (wrong instance, 30-minute expiry, lineage of 3, revoke after the refusal), and empty evidence.
  - `TestARunCitingNothingHereIsATestPass`, `TestABrokenLogVerifiesNothing`, `TestAnUnknownCheckIsRefused`.
  - `TestAnAssuranceRunIsNotACall` (`GET /api/v1/calls` is empty after posting) and `TestAWorkstationCannotRecordARun` (ingest with a workstation credential and that source is stored as `workstation-claimed-controlplane-assurance` and changes no state).
- [ ] **Step 2:** `go test ./internal/api/ -run "Assurance|ARun|APass|Expectation|BrokenLog|UnknownCheck|PostingARun|ViewerCanRead|WorkstationCannotRecord"`. Expected: FAIL.
- [ ] **Step 3:** Implement. Read the log once per request with `List(0)` and index it by grant ID.
- [ ] **Step 4:** Same command, then `go test ./...` in `bap-controlplane`. Expected: PASS.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal bap-controlplane/cmd/server/main.go; git commit -m "Record verification runs and serve the assurance report"
```

### Task 5: The Security Assurance page

**Files:**
- Create: `bap-controlplane/internal/dashboardui/web/assurance.js`, `tests/test_console_assurance.cjs`
- Modify: `bap-controlplane/internal/dashboardui/web/v4.html`, `bap-controlplane/internal/api/ui_token_test.go`, `run_all_tests.bat` (add the new test to the `for %%t in (...)` list)

**Interfaces:**
- Consumes: `GET /api/v1/assurance`; the sign-in and `open(id)` already in `v4.html`.
- Produces: `window.BapAssurance = { page(report) -> html, stateText(state) -> string }`, also `module.exports`, following `calls.js` (escape every value).

v4 gets two views, `Security Assurance` and `Activity`, chosen by the URL hash (`#assurance`; anything else is Activity). The heading and title follow the view. Each requirement is a `<details>`: ID, title and state words in the summary; each check with its title, state, the gap text or the result's detail, date, release, rig, `measured by the script: N ms` when present, and an `Open call` button (`data-call="g-<grant id>"`) for each evidence grant. Above the list: counts per state, the log chain, and the latest runs. With no runs it says `No verification run has been recorded. Run scripts/scorecard_demo.py.`

Check words: `Passed here`, `Passed in a test`, `Failed`, `Not confirmed by the log`, `Out of date (another release)`, `Not run`, `No check`. An unknown state of either kind reads `Not verified` and gets no success color.

- [ ] **Step 1: Failing Node test:** `stateText` returns the words for every state above and `Not verified` for `something_new`; `page` of a report with no runs contains the sentence above and no `badge ok`; a `partly_verified` requirement lists its gap text; a check title `<img onerror=x>` is escaped; a test-passed requirement has no `badge ok`. Add `"/dashboard/assurance.js": "BapAssurance"` to the map in `ui_token_test.go`.
- [ ] **Step 2:** `node tests/test_console_assurance.cjs; go test ./internal/api/ -run V4` (the Go test in `bap-controlplane`). Expected: FAIL.
- [ ] **Step 3:** Implement. Only `verified` uses the `ok` color; `failing` and `missing` use `bad`; the partial states use `warn`.
- [ ] **Step 4:** `node tests/test_console_assurance.cjs; node tests/test_console_calls.cjs; node tests/test_v3_roles.cjs; go test ./internal/api/ ./internal/dashboardui/`. Expected: PASS, and `git diff --stat` shows no change to `v3.html` or `v2.html`.
- [ ] **Step 5: Commit**

```powershell
git add bap-controlplane/internal tests/test_console_assurance.cjs run_all_tests.bat; git commit -m "Add the Security Assurance page to v4"
```

### Task 6: The verification script

**Files:**
- Create: `scripts/scorecard_demo.py`, `tests/test_scorecard_demo.py`

**Interfaces:**
- Consumes: from `grant_demo`: `build_binaries`, `free_port`, `wait_healthy`, `call`, the tokens; from `codex_api_demo`: `OrdersAPI`, `BACKEND_TOKEN`, `APIS["apis"][0]`; from `tests/_instance.py`: `register`, `register_child`; from `tests/_presenter.py`: `dpop_proof`, `presenter_headers`, `new_presenter_key`, `token_claims`; the two routes of Task 4.
- Produces: `CHECKS`, a dict of check ID to function, and `run_checks(rig) -> list[result dict]` shaped as `assurance.Result`.
- Produces: `python scripts/scorecard_demo.py [--keep-open] [--publish URL]`. Exit 0 only if every check ran and passed. `--publish` also posts the run to another control plane, with the admin token from `BAP_ADMIN_TOKEN`.

Setup, as `codex_api_demo.main` does it: build into `.grant-demo/bin`, start the orders API, a control plane and a gateway with `-consume=true -apis`, the same `BAP_TELEMETRY_TOKEN` on both, only the gateway holding `ORDERS_API_TOKEN`; enroll one host with `permitted_scopes` `["orders.*", "/orders*"]`; set `_instance.ADMIN_TOKEN`; enforce grant rules allowing `orders-agent` `orders.read` on `/orders/*`, and `orders-subagent` `orders.read` and `orders.refund` on `/orders/*`. The test API is a subclass of `OrdersAPI` that also records the `X-BAP-Verified-Grant` it received (reassign `do_GET`, `do_POST`, `do_DELETE`).

What each check must do to pass. "Refused" means HTTP 401 or 403 **and** the test API did not receive the request.

| Check | Steps and pass condition |
|---|---|
| `agent-distinct-identity` | two `orders-agent` instances each get a grant; instance IDs differ |
| `no-grant-without-rule` | `orders-agent` asks `orders.refund`: 403 |
| `grant-single-use`, `replayed-grant-refused` | a grant succeeds once (200), then the same token is refused with fresh proofs |
| `grant-expires-within-5m` | `exp - iat <= 300` in the token |
| `copied-grant-refused` | the token signed with another key is refused, **then the owner's same token succeeds** |
| `grant-for-one-record` | a grant for `/orders/1001` is refused at `/orders/1002`, then succeeds at `/orders/1001` |
| `direct-call-refused` | the orders API called without its secret: 401 |
| `no-grant-refused` | the gateway called with no token: refused |
| `revoke-stops-issued-grant` | an issued, unused grant; revoke the instance; the first use after the revoke answer is refused. `ms` is from sending the revoke to that refusal |
| `revoke-stops-new-grants` | the revoked instance asks again: 403 |
| `revoke-stops-subagents` | a subagent's unused grant, issued before its parent was revoked, is refused |
| `resource-receives-grant-id` | an allowed call; the test API's recorded ID equals the grant ID |
| `forged-grant-header-replaced` | the call also sends `X-BAP-Verified-Grant: forged`; the API records the real ID |
| `call-without-api-secret` | the request sent by the agent contains no `BACKEND_TOKEN`, and the call returns 200 |
| `three-hops-allowed` | root grant delegated three times, each child a registered subagent proving its own key; the third child's grant succeeds |
| `fourth-hop-refused` | registering a fourth subagent fails with `too deep` |
| `child-cannot-widen-action` | delegate asking `orders.refund` from a read grant: 403 with `error == "PrivilegeEscalationBlocked"` |
| `child-cannot-widen-resource` | the same asking `/orders/*` from a `/orders/1001` grant |
| `child-expiry-not-later` | a delegation with `ttl_mins: 60`: child `exp` not later than parent `exp`; evidence is child then parent |
| `child-shares-use-budget` | after the child uses its grant, the parent's own unused grant is refused |

Each result's `evidence` names the grant IDs (or instance, action, resource for a refused request) that Task 4's table needs. A check that raises is recorded `passed: false` with the error; checks not reached are not sent. The run's `release` is read from `GET /api/v1/assurance`, and `rig` is `test orders API, gateway and control plane started by scorecard_demo.py`. The report goes to `localonly-scorecard-report.txt`. With `--keep-open`, print `<cp>/dashboard/v4/#assurance` and the demo admin token, and wait for Enter.

- [ ] **Step 1: Failing test** `tests/test_scorecard_demo.py`: `set(scorecard_demo.CHECKS)` equals the IDs of checks without `gap` in `bap-controlplane/internal/assurance/requirements.json`; `run_checks` with one check patched to raise returns it `passed: False` and still runs the next.
- [ ] **Step 2:** `python -m pytest tests/test_scorecard_demo.py -q`. Expected: FAIL (no module).
- [ ] **Step 3:** Implement. Delegation calls `POST /api/v1/grants/delegate` as `_instance.delegate` does, but keeps each child's key for the next hop.
- [ ] **Step 4:** Same command. Expected: PASS. Then `python scripts/scorecard_demo.py --keep-open`. Expected: 21/21 checks passed; on the page R13 reads `Verified on this deployment`; R1 to R5 and R7 to R10 `Partly verified`; R6 and R11 `Not covered`; R12 and R14 `Missing`; no check reads `Not confirmed by the log`. Gateway events are sent in the background, so reload once if one does. Record what was seen.
- [ ] **Step 5: Negative control.** Add `"-ttl", "30"` to the control plane's arguments, run again, then remove it. Expected: `grant-expires-within-5m` fails and R3 reads `Failing`.
- [ ] **Step 6: Commit**

```powershell
git add scripts/scorecard_demo.py tests/test_scorecard_demo.py; git commit -m "Add the verification script that fills Security Assurance"
```

## Not in this plan

SIEM delivery, the rest of v4 and Home, Resources, and the separate designs. Also left out: reading a resource's own log into the call panel, running checks against your own resources, and scheduling runs.
