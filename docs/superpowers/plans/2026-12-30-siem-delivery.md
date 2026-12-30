# SIEM Delivery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The control plane delivers its audit log to a SIEM, loses nothing across restarts and outages, and shows when delivery is not working.

**Architecture:** The committed audit log (`authority_audit`) is the buffer. A sender reads it in batches from a saved position, removes sensitive content, sends, and moves the position only after the receiver has taken the batch. Position and delivery status are one database row, so health, restart and several nodes read the same thing.

**Tech Stack:** Go standard library (`net/http`, `crypto/tls`), the existing SQLite/PostgreSQL pool, console v4 JS.

**Spec:** `docs/superpowers/specs/2026-12-29-console-story-design.md`, section "SIEM".

## Global Constraints

- "delivery with acknowledgment where the receiver supports it, retry, buffering, deduplication, visible failures, and no sensitive content."
- "SIEM records what happened; it does not enforce. Its delivery health is shown separately." A delivery failure never refuses or delays a request.
- A requirement with no evidence never reads as passed. No attempt yet is `not_reported`; no acknowledgment is never `ok`.
- Intent is never authority. No intent field is sent.
- BAP is not live: no backward compatibility.
- Do not edit `v2.html` or `v3.html`.
- A person runs `go`, `node` and `git`. Each "Run" and "Commit" step is handed over, so a test is not seen to fail before the code is written.

## Receiver protocols

| `BAP_SIEM_URL` | Protocol | What BAP learns |
|---|---|---|
| `https://host:8088` | Splunk HTTP Event Collector (also accepted by Cribl and others) | **indexed** when the token has indexer acknowledgment on; otherwise **accepted** (HTTP 200, code 0) |
| `syslog+tls://host:6514` | Syslog over TLS (RFC 5425 framing, CEF message) | **nothing**. A write to the connection is not receipt, and data can be lost when a connection drops |

Other settings, environment only: `BAP_SIEM_TOKEN` (required for HEC, refused for syslog), `BAP_SIEM_CA_FILE` (optional PEM). `http://` is allowed for a loopback host only. A URL with user info is refused.

## How the requirements are met

| Requirement | How |
|---|---|
| Position survives restart | Table `siem_delivery`, keyed by destination URL: last acknowledged sequence and its event hash. Written only after the acknowledgment |
| Buffering | The log itself, on disk. No second queue, no size limit, no drop |
| Retry | Same batch again: 1 s, doubling to 5 min, for ever. A batch is never skipped |
| Deduplication | Delivery is at least once. Every record carries `event_id`, `sequence` and `event_hash`; the receiver deduplicates on `event_id` (Splunk and syslog receivers do not do this by themselves: it is a search or pipeline rule on their side). BAP sends each committed event once unless an acknowledgment was lost |
| Visible failures | Health check `siem`, call panel, Home step 6, server log on each change of state |
| No sensitive content | Allowlist of fields (Task 1) |

## Decisions (approved 2026-12-30)

The owner approved the plan with what the "Plan does" column says.

| # | Decision | Plan does | Alternative |
|---|---|---|---|
| 1 | Which protocols | HEC and syslog over TLS | HEC only (drop Task 3); or another one your SIEM needs, such as Microsoft Sentinel's ingestion API (not covered) |
| 2 | What leaves BAP | No command text, arguments, prompts, replies, errors or free-text reasons | Send commands with secrets masked (masking by pattern misses secrets); or send the reason for grant refusals |
| 3 | Person's email | Sent: a SOC needs to know who | Send the user ID only |
| 4 | A new or changed destination | Gets the whole log from the first event | Only events from now on |
| 5 | A batch the receiver keeps rejecting | Delivery stops there and shows failing | Skip it and record the gap |
| 6 | Syslog health state | New state "Not confirmed" | Show "OK" (it would read as verified) |
| 7 | Where it is configured | Environment variables only | A Settings > SIEM screen (stores a token in BAP) |
| 8 | Without durable storage | The server refuses to start with `BAP_SIEM_URL` | Deliver from memory and lose events on restart |

## Review Focus

- A receiver answers 302, or 200 with a login page: not an acknowledgment.
- A secret in a command, a URL query or a reason: it appears in no record.
- The process dies after the acknowledgment and before the position is saved: the same `event_id` is sent again; nothing is skipped.
- The receiver is down for days: nothing is lost, memory stays flat, health says failing and how many events wait.
- The log no longer follows the saved position (rows edited or replaced): nothing is sent and health says failing.

---

### Task 1: The record that leaves BAP

**Files:**
- Create: `bap-controlplane/internal/siem/record.go`, `record_test.go`
- Create: `bap-controlplane/internal/audit/delivery.go`

**Interfaces:**
- Produces:
  - `func audit.Follows(previousHash string, ev audit.Event) bool`: `ev.PreviousHash` equals `previousHash` (empty means `genesisHash`) and `computeEventHash(ev) == ev.EventHash`.
  - `type siem.Record` with JSON tags, all `omitempty` except the first three: `sequence, event_id, event_hash, time, source, reporting_layer, evidence_grade, executable, action, resource, decision, policy_decision, approval, agent_id, instance_id, session_id, user_id, user_email, spiffe_id, grant_id, policy_version, exit_code` (`ExitCode int`).
  - `func siem.NewRecord(sequence int, ev audit.Event) Record`

`action` is `CanonicalAction`, `resource` is `CanonicalResource`, and only for events the control plane or a gateway wrote (changed after review: a workstation builds resources from command arguments, which can hold secrets). Nothing falls back to `FullCommand`. A resource loses user info, query and fragment; if it cannot be parsed it is `[unrecordable resource]`. `executable` is cut at the first `?`. Every string is cut at 512 bytes plus `[truncated]`.

- [ ] **Step 1: Write the tests**
  - `TestRecordCarriesNoSensitiveContent`: an event with `SECRET` inside `FullCommand`, `Arguments`, `UserPrompt`, `AgentResponse`, `ErrorMessage`, `Reason`, `ApprovalDetail`, `PrimaryIntent`, `SecondaryIntents`, `LineageTree`, `ProcessTree`, `CallerBinary`, `CanonicalResource: "https://u:SECRET@h/a?k=SECRET#SECRET"` and `Executable: "GET /a?k=SECRET"` → `json.Marshal(NewRecord(1, ev))` does not contain `SECRET`.
  - `TestRecordKeepsIdentity`: `sequence`, `event_id`, `event_hash`, `user_email`, `grant_id`, `decision` are carried; a 600-byte `agent_id` is cut.
  - `TestFollows`: the first event of a new store follows `""`; the second follows the first's hash; a changed `FullCommand` does not.
- [ ] **Step 2: Implement** `record.go` and `delivery.go`.
- [ ] **Step 3: Run** (in `bap-controlplane`): `go test ./internal/siem/ ./internal/audit/` → `ok`.
- [ ] **Step 4: Commit** `Define the record sent to a SIEM`.

### Task 2: Splunk HEC sender and settings

**Files:**
- Create: `bap-controlplane/internal/siem/config.go`, `hec.go`, `hec_test.go`

**Interfaces:**
- Consumes: `Record`.
- Produces:
  - `type Sender interface { Send(ctx context.Context, records []Record) (Confirmation, error) }`
  - `type Confirmation string`: `"indexed"`, `"accepted"`, `"none"`.
  - `type Config struct { Destination string; Sender Sender }`
  - `func FromEnv(getenv func(string) string) (*Config, error)`: `nil, nil` without `BAP_SIEM_URL`; `Destination` is the URL with a trailing `/` removed. Rules as under "Receiver protocols". A token or CA file without a URL is an error. A scheme not yet implemented is an error.

**HEC protocol**
- `POST <url>/services/collector/event`, `Authorization: Splunk <token>`, `X-Splunk-Request-Channel: <random UUIDv4, one per process>`. Body: one JSON object per record, concatenated: `{"time": <unix seconds>, "source": "bap-controlplane", "sourcetype": "bap:audit", "event": <Record>}`.
- Taken only if the status is 200 and the body is JSON with `"code": 0`.
- If the body has `ackId`: `POST <url>/services/collector/ack?channel=<uuid>` with `{"acks":[<ackId>]}` every 1 s until `{"acks":{"<ackId>":true}}` → `indexed`. After 30 s: error. Without `ackId`: `accepted`.
- Client: 10 s timeout, redirects not followed (`CheckRedirect` returns `http.ErrUseLastResponse`), transport through `tlsutil.Hybrid`, CA file as `RootCAs`.
- Errors name the status and the receiver's `text` (cut at 200 bytes), never the token.

- [ ] **Step 1: Write the tests** (`httptest` server)
  - `TestHECAccepted`: path, both headers, two records give two concatenated objects; result `accepted`.
  - `TestHECWaitsForIndexing`: `ackId` 7, the ack endpoint says false then true → `indexed`. Always false → error.
  - `TestHECRefusesAFalseAcknowledgment`: 302 to another handler; 200 with `<html>`; 200 with `"code":6`; 503 → error each, the redirect target is never called, no error contains the token.
  - `TestFromEnv`: unset → `nil, nil`; `http://siem.example` , `https://u:p@h`, HEC without a token, `ftp://h`, token without URL → error; `http://127.0.0.1:1` with a token → a config.
- [ ] **Step 2: Implement.** A field for the poll interval and limit lets the test run fast.
- [ ] **Step 3: Run** `go test ./internal/siem/` → `ok`.
- [ ] **Step 4: Commit** `Send audit records to a Splunk HEC`.

### Task 3: Syslog over TLS sender

**Files:**
- Create: `bap-controlplane/internal/siem/syslog.go`, `syslog_test.go`
- Modify: `internal/siem/config.go` (`syslog+tls`), `internal/audit/siem_exporter.go` and its test (delete `FormatSyslogRFC5424`: unused, and it escapes nothing)

**Interfaces:**
- Consumes: `Sender`, `Record`, `audit.CEFFromEvent`, `audit.FormatCEF`.
- Produces: a `Sender` that returns `none`.

Each record is one frame `<length> <message>`, message `<PRI>1 <RFC3339 time> <hostname> bap-controlplane - audit - <CEF> cn1=<sequence> cn1Label=Sequence cs4=<event_hash> cs4Label=EventHash`. PRI is 131 when the CEF severity is HIGH, else 134. The CEF comes from `CEFFromEvent` of an `audit.Event` filled from the `Record` only, so no command can reach it. One TLS connection, kept open, dialled again after any error; 10 s deadline per batch; TLS settings through `tlsutil.ApplyTransport`.

- [ ] **Step 1: Write the tests** (a local TLS listener with `tlsutil.GenerateSelfSignedCert`)
  - `TestSyslogFrames`: two records → two frames whose lengths match, containing `cn1=1` and `cn1=2`; result `none`.
  - `TestSyslogCannotBeForged`: an `agent_id` with a newline and `outcome=ALLOW` stays inside one frame, escaped.
  - `TestSyslogReconnects`: the listener closes the connection; a later `Send` returns an error or arrives on a new connection, and after one error the next call succeeds.
  - `TestSyslogRefusesAnUnknownCertificate` → error.
- [ ] **Step 2: Implement.**
- [ ] **Step 3: Run** `go test ./internal/siem/ ./internal/audit/` → `ok`.
- [ ] **Step 4: Commit** `Send audit records over syslog TLS`.

### Task 4: Delivery, position and retry

**Files:**
- Create: `bap-controlplane/internal/siem/delivery.go`, `delivery_test.go`

**Interfaces:**
- Consumes: `Config`, `Sender`, `NewRecord`, `audit.Follows`.
- Produces:
  - `func New(db *sql.DB, cfg Config, lock Lock) (*Delivery, error)`: creates the table and the row.
  - `type Lock func(ctx context.Context) (release func(), ok bool, err error)`; `nil` means this is the only node.
  - `func (d *Delivery) Step(ctx context.Context) (sent int, err error)`: one batch.
  - `func (d *Delivery) Run(ctx context.Context)`
  - `type Status struct { Sequence int; Confirmation Confirmation; LastSuccess, FailingSince, BehindSince time.Time; LastError string }`
  - `func (d *Delivery) Status(ctx context.Context) (Status, error)`
  - `func (d *Delivery) Covers(ctx context.Context, eventIDs []string) (bool, error)`: every ID is in `authority_audit` at or below `Sequence`; false for an empty list.

```sql
CREATE TABLE IF NOT EXISTS siem_delivery (destination TEXT PRIMARY KEY,
  sequence INTEGER NOT NULL DEFAULT 0, event_hash TEXT NOT NULL DEFAULT '',
  confirmation TEXT NOT NULL DEFAULT '', last_success INTEGER NOT NULL DEFAULT 0,
  failing_since INTEGER NOT NULL DEFAULT 0, behind_since INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '')
```

`Step`: take the lock; read the row; `SELECT sequence, payload FROM authority_audit WHERE sequence > ? ORDER BY sequence LIMIT 100`; **close the rows before sending** (the SQLite pool has one connection); require sequence `+1` and `audit.Follows` for each, starting from the saved hash, else record the failure "the log does not follow what was delivered" and send nothing; send; save sequence, hash, confirmation and `last_success`, clear the failure. On any error keep the position and set `last_error` (cut at 300 bytes) and, if zero, `failing_since`. `behind_since` is set while a full batch of 100 was read and cleared otherwise.

`Run`: call `Step`; after a full batch at once, after any other success in 2 s, after an error in 1 s doubling to 5 min. Log once when delivery starts failing and once when it recovers.

- [ ] **Step 1: Write the tests** (temporary SQLite file, events from `audit.NewStore().IngestAccepted`, a fake `Sender`)
  - `TestDeliveryResumesAfterRestart`: deliver 3, make a new `Delivery` on the same file, add 2 → the sender gets sequences 4 and 5 only.
  - `TestDeliveryKeepsThePositionUntilAcknowledged`: sender fails → `Sequence` 0, `FailingSince` set; then succeeds → the same `event_id`s again, failure cleared.
  - `TestDeliveryAfterALostSave`: set the row back to the earlier sequence and hash → the same IDs are sent again, none missing.
  - `TestDeliveryBatches`: 250 events → 100, 100, 50; `BehindSince` set after the first and zero after the last.
  - `TestDeliveryStopsWhenTheLogChanged`: change one stored payload; replace the log with a different chain → sender not called, failing.
  - `TestDeliveryNewDestinationStartsAtTheBeginning`.
  - `TestDeliveryLockHeldElsewhere`: `ok=false` → no send, no status change.
  - `TestCovers`: before and after delivery; an unknown ID → false.
- [ ] **Step 2: Implement.**
- [ ] **Step 3: Run** `go test ./internal/siem/` → `ok`.
- [ ] **Step 4: Commit** `Deliver the audit log with a saved position and retry`.

### Task 5: Start it and show it in health

**Files:**
- Modify: `bap-controlplane/cmd/server/main.go`, `internal/api/health_routes.go`, `health_routes_test.go`, `handlers.go` (field), `internal/dashboardui/web/health.js`, `tests/test_console_health.cjs`
- Create: `bap-controlplane/internal/api/siem.go`

**Interfaces:**
- Consumes: `siem.FromEnv`, `siem.New`, `Delivery.Run/Status/Covers`.
- Produces:
  - `type siemDelivery interface { Status(context.Context) (siem.Status, error); Covers(context.Context, []string) (bool, error) }`
  - `func (s *Server) SetSIEM(d siemDelivery)`, field `s.siem`
  - `healthUnconfirmed = "unconfirmed"`, console word "Not confirmed"

**Start** (after `EnableDurability`): `BAP_SIEM_URL` without durable storage is fatal. SQLite: `siem.New(sessionStore.PersistenceDB(), *cfg, nil)`. PostgreSQL: a pool of its own from `pgdb.Open`, and a `Lock` that takes a connection from it and runs `SELECT pg_try_advisory_lock(?)` with key `0x42415053`; release unlocks and closes. Then `SetSIEM` and `go Run`.

**Health check `siem`**, first matching row:

| Condition | State | Detail |
|---|---|---|
| no SIEM configured | `not_connected` | "No SIEM receives these events." |
| status cannot be read | `not_reported` | "The delivery record cannot be read." |
| `FailingSince` set | `failing` | since when, last error, events waiting |
| `LastSuccess` zero | `not_reported` | "Nothing has been delivered yet." |
| `BehindSince` more than 5 min ago | `warning` | events waiting |
| confirmation `none` | `unconfirmed` | "Sent up to event N. Syslog does not confirm receipt." |
| else | `ok` | "Delivered up to event N; the receiver indexed it." or "…accepted it; indexing is not confirmed.", and when |

"Events waiting" is `max(auditStore.TotalCount() - Sequence, 0)`.

`outside_copy`: when a delivery has succeeded with `indexed` or `accepted`, state `unconfirmed`, detail "The SIEM received event hashes up to event N. BAP does not check them against the log." Otherwise as today.

- [ ] **Step 1: Write the tests** `TestHealthSIEM` with a fake `siemDelivery`, one case per row; `TestHealthOutsideCopy`; `TestHealthNeverClaimsSIEM` stays unchanged. In `test_console_health.cjs`: `unconfirmed` reads "Not confirmed".
- [ ] **Step 2: Implement.**
- [ ] **Step 3: Run** `go test ./internal/api/ ./cmd/server/` → `ok`; `node tests\test_console_health.cjs` → no output.
- [ ] **Step 4: Commit** `Run SIEM delivery and report its health`.

### Task 6: Call panel, Home and documentation

**Files:**
- Modify: `internal/api/call_routes.go`, `call_routes_test.go`, `home_routes.go`, `home_test.go`, `internal/api/siem.go`
- Modify: `docs/REQUIREMENTS_FROM_CODE.md` (the "No delivery to a SIEM" line), `docs/CLI_REFERENCE.md` (the three variables, both protocols, what is not sent, that the receiver deduplicates on `event_id`)

**Interfaces:**
- Consumes: `s.siem`.
- Produces: `func (s *Server) siemForCall(ctx context.Context, eventIDs []string) string`; `homeFacts.siem string` holding the health state.

Call panel `evidence.siem`, over the IDs of all events of the call: `not connected` without a SIEM; `unknown` if it cannot be read; `waiting` if not covered; `sent, not confirmed` if covered and confirmation is `none`; `delivered` otherwise. `calls.js` already shows the value.

Home step 6 `missing` by health state: `not_connected` "SIEM is not connected." (as today); `failing` "SIEM delivery is failing."; `warning` "SIEM delivery is behind."; `unconfirmed` "The SIEM does not confirm what it receives."; `not_reported` "No delivery to the SIEM has been seen yet."; `ok` nothing.

- [ ] **Step 1: Write the tests** `TestCallDetailSIEM` (five values), `TestHomeSIEM` (six states). The existing assertions for an unconfigured server stay.
- [ ] **Step 2: Implement** both, sharing one function with health for the state, and update the two documents.
- [ ] **Step 3: Run** `go build ./... ; go test ./...` → `ok`.
- [ ] **Step 4: Commit** `Show SIEM delivery on calls and Home`.

## Not verified by this plan

The tests use stand-in receivers. A run against a real Splunk (with and without indexer acknowledgment) and a real syslog receiver is needed before saying delivery works with them.

## Not in this plan

- Other protocols (Sentinel ingestion API, Kafka, object storage), more than one destination at a time.
- A Settings > SIEM screen, or a button to resend from a sequence number.
- Checking the SIEM's copy of the hashes against the log.
