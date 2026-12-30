# Operational Health and Audit Export Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An operator sees whether BAP's records are being kept and delivered, and can download the audit log and check it without the server.

**Architecture:** The export reads the hash-chained audit log (memory plus SQLite), leaves out prompt text, which the chain does not cover, and starts with a manifest line. A small command re-computes the chain from the file. A health API lists separate checks, each with its own evidence, and gives no overall "healthy".

**Tech Stack:** Go (control plane), plain HTML/JS (console v4), Node `.cjs` tests.

**Spec:** `docs/superpowers/specs/2026-12-29-console-story-design.md`, phase 6 of "Order of work". The spec gives only the title, so the decisions below are this plan's.

## Global Constraints

- A requirement with no evidence never reads as passed. A check with no data is `not_reported`, never `ok`.
- "SIEM records what happened; it does not enforce. Its delivery health is shown separately." SIEM is shown as `not_connected`. **SIEM delivery is not built here.**
- No sensitive content in the export beyond what the chain needs: `user_prompt` and `agent_response` are removed. Commands, resources and emails stay.
- BAP is not live: no backward compatibility.
- Do not edit `v3.html` or `v2.html`.
- A person runs `go`, `node`, `git` and deletions. Each "Run" and "Commit" step is handed over, so a test is not seen to fail before the code is written.

## Decisions to check

| Decision | Why | Alternative |
|---|---|---|
| Remove `/api/v1/audit/worm/export`, `/worm/manifests`, `/notarize`, `/notarizations` and `internal/notary` | The WORM export reports a `LOCKED` S3 archive with a legal hold and writes nothing. The "RFC 3161 / KMS" receipt is an HMAC with the server's own key, kept in memory | Keep them and relabel as simulations |
| Replace `/api/v1/audit/export/siem` with `/api/v1/audit/export?format=jsonl\|cef` | The old endpoint always returns nothing: its buffer is never written | Feed the old buffer |
| Export needs the admin role, not prompt-reader | Prompt text is not in it | Also require prompt-reader |
| The offline check proves internal consistency only | Someone who can rewrite the database can rebuild the chain. An operator detects that only by keeping a head hash elsewhere and passing it to `-expect` | An external anchor (separate design) |

## Review Focus

- Older events cannot be read from SQLite: the export is refused, not shortened.
- A command containing a newline or `=` must not forge a second CEF line or field.
- A server with no database that has evicted events: the manifest says the first sequence held, not 1.
- A file with its last lines cut off: the check fails.
- A workstation that stopped checking in shows `warning`, and no workstations at all shows `not_reported`.

---

### Task 1: Read and verify the whole log

**Files:**
- Create: `bap-controlplane/internal/audit/export.go`, `export_test.go`

**Interfaces:**
- Produces:
  - `func (s *Store) Export(after int) (events []Event, first int, err error)`: events with sequence greater than `after`; `first` is the sequence of `events[0]`.
  - `type ExportManifest struct { Format int "bap_audit_export"; FirstSequence int "first_sequence"; LastSequence int "last_sequence"; PreviousHash string "previous_hash"; HeadHash string "head_hash"; Count int "count"; ExportedAt string "exported_at"; Prompts string "prompts" }` (quoted names are the JSON tags)
  - `func WriteExport(w io.Writer, events []Event, first int, now time.Time) error`: manifest line, then one event per line, prompt text removed, `Format` 1, `Prompts` "omitted".
  - `func VerifyExport(r io.Reader, expect string) (ExportManifest, error)`

- [ ] **Step 1: Write the tests** (ingest with `Ingest`; evict with `SetMaxInMemory`)
  - `TestExportVerifies`: 3 events with prompts → `WriteExport` output contains neither prompt, `VerifyExport` returns `Count` 3.
  - `TestExportReadsEvictedEventsFromTheDatabase`: limit 1 with `AttachDB` → 3 events, `first` 1.
  - `TestExportRefusesWhenOlderEventsCannotBeRead`: delete a row from `authority_audit` → error.
  - `TestExportWithoutADatabaseSaysWhereItStarts`: limit 1, no database → `first` 3, and the file still verifies.
  - `TestVerifyExportRejects`: changed `full_command`; removed middle line; removed last line; `expect` hash that is no event's `event_hash` → error each.
  - `TestExportAfter`: `Export(2)` of 3 → one event, `first` 3.
- [ ] **Step 2: Implement** in `export.go`. `Export` counts the rows it reads against the range asked for and returns an error on any scan, decode or count mismatch (`List` skips these silently, so do not use it). `VerifyExport` checks each `event_hash` with `computeEventHash`, `previous_hash` continuity from the manifest, `count` and `head_hash`.
- [ ] **Step 3: Run** (in `bap-controlplane`): `go test ./internal/audit/` → `ok`.
- [ ] **Step 4: Commit** `Add a verifiable audit export`.

### Task 2: Export endpoint

**Files:**
- Create: `bap-controlplane/internal/api/audit_export.go`, `audit_export_test.go`
- Modify: `handlers.go` (route; remove the SIEM route, handler and `siemExporter`), `prompt_privacy.go` (`keepsPrompts`), `auth_surface_test.go`, `prompt_reveal_test.go`
- Modify: `internal/audit/siem_exporter.go` and its test: keep `SIEMEvent` and `FormatCEF`, remove `SIEMExporter`

**Interfaces:**
- Consumes: `Export`, `WriteExport`.
- Produces: `GET /api/v1/audit/export?format=jsonl|cef&after=N`, behind `requireAdminAuth`. `func CEFFromEvent(ev audit.Event) audit.SIEMEvent`.

- [ ] **Step 1: Write the tests**
  - `TestAuditExportDownloads`: admin → 200, `Content-Disposition` names `bap-audit-<first>-<last>.jsonl`, body verifies with `audit.VerifyExport`.
  - `TestAuditExportIsForAdministrators`: none, viewer and enclave credentials → refused.
  - `TestAuditExportIsOnTheRecord`: afterwards the log holds an event with executable `audit.export` and the admin's name; if it cannot be recorded, 503 and no body.
  - `TestAuditExportRefusesBadInput`: `format=xml`, `after=-1`, `after=x` → 400; POST → 405.
  - `TestCEFCannotBeForged`: a command `a\nCEF:0|x outcome=ALLOW` gives one line per event, with `\n` and `\=` escaped.
  - `/api/v1/audit/export/siem` → 404.
- [ ] **Step 2: Implement.** Record the export before writing, as `recordReveal` does. Add the path to `keepsPrompts`: the prompt filter accepts one JSON document and would reject JSON lines. In `FormatCEF`, escape `\` and `|` in header fields, and `\`, `=`, CR and LF in extension values. An `after` beyond the log gives an empty export with count 0.
- [ ] **Step 3: Run** `go test ./internal/api/ ./internal/audit/` → `ok`.
- [ ] **Step 4: Commit** `Export the audit log from the control plane`.

### Task 3: Check a file without the server

**Files:**
- Create: `bap-controlplane/cmd/bap-verify-audit/main.go`, `main_test.go`

**Interfaces:**
- Consumes: `audit.VerifyExport`.
- Produces: `bap-verify-audit [-expect <hash>] <file>`; `func run(args []string, out io.Writer) int`: 0 verified, 1 not verified, 2 usage or unreadable file.

- [ ] **Step 1: Write the tests** `TestRunVerifies` (exit 0, output has the count, the sequence range, the head hash, and "consistent with itself; this does not show it is the log BAP wrote"), `TestRunRejectsATamperedFile` (1), `TestRunUsage` (2).
- [ ] **Step 2: Implement.**
- [ ] **Step 3: Run** `go test ./cmd/bap-verify-audit/` → `ok`.
- [ ] **Step 4: Commit** `Add an offline audit check`.

### Task 4: Remove the simulated archive and notarization

**Files:**
- Delete: `bap-controlplane/internal/notary/`, `tests/test_kms_audit_notarization.py`
- Modify: `handlers.go` (four routes, four handlers, `notaryStore`), `prompt_privacy.go`, `security_test.go`, `auth_surface_test.go`, `prompt_reveal_test.go`, `tests/test_e2e_full_lifecycle.py`, `tests/test_e2e_adversarial_hardening.py`, `run_all_tests.bat` (if it names the deleted test)
- Modify: any line in `README.md` or `docs/*.md` that says BAP notarizes or writes WORM archives

- [ ] **Step 1: Write the test** `TestSimulatedArchiveRoutesAreGone`: the four paths → 404 for an admin.
- [ ] **Step 2: Remove the code and the references.** In the Python tests, replace those steps with a call to `/api/v1/audit/export`. The person deletes the files.
- [ ] **Step 3: Run** `go build ./... ; go test ./...` → `ok`; a search for `worm|notariz` in `bap-controlplane` finds only the new test.
- [ ] **Step 4: Commit** `Remove the simulated WORM archive and notarization`.

### Task 5: Health API

**Files:**
- Create: `bap-controlplane/internal/api/health_routes.go`, `health_routes_test.go`
- Modify: `handlers.go` (route), `console_roles_test.go` (enclave refusal list)

**Interfaces:**
- Produces: `GET /api/v1/admin/health` behind `requireAdminViewer` → `{"checks":[{"id","name","state","detail"}], "version", "events": N}`. States: `ok`, `warning`, `failing`, `not_reported`, `not_connected`.

| id | State |
|---|---|
| `log_chain` | `ok` if `chainReport()` is valid, else `failing` with its error; `not_reported` for an empty log |
| `durable_storage` | `ok` if `s.durable != nil`, else `warning`: "A restart loses records." |
| `workstations` | From `s.auditSync.Snapshot`: `not_reported` if empty; `warning` if any row is not `in_sync` or has `Refused > 0`, with the counts; else `ok` |
| `gateways` | From the gateway reports: `not_reported` if none; `warning` if any is stale, naming it; else `ok` |
| `gateway_refusals` | `ok` if the control plane has a telemetry token, else `warning`: "Gateway refusals do not appear in the console." |
| `siem` | always `not_connected` |
| `outside_copy` | always `not_connected`: "Nothing outside BAP holds the head of the log." |

The answer has no overall state.

- [ ] **Step 1: Write the tests** one per row state above (`TestHealthLogChain`, `...DurableStorage`, `...Workstations`, `...Gateways`, `...GatewayRefusals`), `TestHealthNeverClaimsSIEM`, `TestHealthRoles` (admin and viewer 200; enclave and none refused).
- [ ] **Step 2: Implement.** Use the same cached chain result as `handleVerifyChain`'s anonymous path, so a refreshing page does not stall audit writes. When a durable commit has failed, the server refuses every request, including this one; do not add a state for it.
- [ ] **Step 3: Run** `go test ./internal/api/` → `ok`.
- [ ] **Step 4: Commit** `Report operational health`.

### Task 6: Health page and download

**Files:**
- Create: `bap-controlplane/internal/dashboardui/web/health.js`, `tests/test_console_health.cjs`
- Modify: `web/nav.js` (`['settings/health', 'Settings', 'Health', 'AV']`, first Settings page), `web/v4.html` (container `healthBody`, `data-view="settings/health"`, script tag), `web/v4.js` (mount list), `tests/test_console_nav.cjs`, `bap-controlplane/internal/api/ui_token_test.go`, `run_all_tests.bat`

**Interfaces:**
- Consumes: both APIs; `shell.apiFetch`, `shell.role()`.
- Produces: `BapHealth { health(data, admin) → string, mount(shell) }`.

- [ ] **Step 1: Write the tests:** every string from the server is escaped; state words are "OK", "Warning", "Failing", "Not reported", "Not connected", and an unknown state reads "Not reported"; missing `checks` reads "not reported"; "Download audit log" and "Download as CEF" appear for admin only; the page shows "To check a download: `bap-verify-audit <file>`".
- [ ] **Step 2: Implement.** Download with `shell.apiFetch` then `blob()` and an object URL: a plain link would not carry the token, and `getJSON` stops after 5 seconds. Show a refused or failed download with `shell.say`.
- [ ] **Step 3: Run** `node tests\test_console_health.cjs` and `node tests\test_console_nav.cjs` → no output; `go test ./internal/api/ ./internal/dashboardui/` → `ok`.
- [ ] **Step 4: Commit** `Add the health page to console v4`.

## Not in this plan

- SIEM delivery (retry, acknowledgment, buffering, deduplication): its own plan.
- An external anchor for the log head.
- Streaming very large exports: the durability layer holds each response in memory, so `after` is how a large log is fetched in parts.
