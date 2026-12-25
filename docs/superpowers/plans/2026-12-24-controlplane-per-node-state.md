# Control Plane Per-Node State Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Any control-plane node can answer any request, whichever node saw the earlier ones.

**Architecture:** (1) Short-lived flows carry their own state, signed with a key every node derives from the shared secret. (2) Small, rarely changed state joins the existing checkpoint, as `device_sign_ins` did. (3) Single-use marks and lists that grow go in database tables. No new service, no sticky sessions, no new dependency.

**Tech Stack:** Go, PostgreSQL through `pgdb.Rewrite` (SQLite dialect in source), `perf/cluster` tests on the GitHub runner.

**Spec:** this session's request: "plan the fix for state still held on only one node".

## Global Constraints

- Every SQL statement must run on both SQLite and PostgreSQL after `pgdb.Rewrite`.
- A write made **under the authority lock** goes through `s.batchDB()`. A route served by `serveUnlocked` must never use it.
- New tables are created where the other shared tables are created, so nodes starting together do not race.
- Each new checkpoint store is added to `addedStores`, or old checkpoints stop loading.
- Upgrading a running cluster means stopping every node first.
- Nothing new on the token, spend or check-in path. The figures from run 51718674066 must hold.
- Key derivation uses the existing `tm.DeriveKey(label)` (`authz/shared.go:143`).

## What is held on one node today

| State | What goes wrong with three nodes | Task |
|:---|:---|:---|
| Single-use marks in the token exchange (`burnedGrants`) | **Security:** a single-use token can be exchanged once on each node. A restart also forgets it, on one node too | 1 |
| Approver sign-in in progress, approver cookie key | Sign-in fails on another node; a signed-in approver is rejected | 2 |
| Stream tickets | The live dashboard stream is refused | 2 |
| Shadow-IT scan request and reports | Only one node's heartbeats ask for a scan; reports missing elsewhere | 3 |
| Watch-mode counts | Nodes overwrite each other's counts | 4 |
| Activity feed, machine events, recent agent calls, custom categories | The dashboard differs per node | 5 |
| SaaS token bindings, their use counts and revocations | Not found elsewhere; a use limit of 1 becomes 1 per node | 6 |
| Step-up challenges, endpoint reports | Verify fails on another node | 6 |

The token exchange (`/api/v1/sts/token`) is the only writer of SaaS bindings found in the server. No caller of the SaaS or step-up routes was found in `bap-edge`, so task 6 is last.

Already shared: grants, instances, sessions (their grant-record cache is cleared on every catch-up), policy settings, escalations, write approvals, intents, device sign-ins, audit chain, managed workload records.

## Left per node on purpose

- **Failed admin-login limit.** Three nodes allow three times the guesses. Sharing it means a database write on unauthenticated requests. **Your decision.**
- **Notary receipts and WORM archive list.** Already lost on restart with one node; a durability feature of its own.
- **Attestation record throttle, 5 s audit-chain cache, demo actions, sandbox probe.** Harmless per node.

## Must be identical on every node (deploy note, task 5)

The signing secret, startup flags (OIDC, federation bundles), the pilot roster file, any `BAP_*_KEY` that is set, and the `BAP_DB_CA_DIR` contents.

## Testing

Local tests use two stores over one SQLite database: shared mode needs PostgreSQL locks, and there is no local PostgreSQL. Real cross-node checks go in `perf/cluster/flows_test.go`.

## Review Focus

1. The same single-use token sent to two nodes at once: exactly one succeeds.
2. The database failing while a ticket or token is consumed: refuse, never allow.
3. A node restarted in the middle of a sign-in: it still completes.
4. An old checkpoint without the new stores: loads; the scan number is never lowered.
5. A new table growing without limit: each has an expiry or cap, enforced on insert.

---

## Push 1: what breaks for users

### Task 1: Single-use marks in the token exchange (DONE 2026-12-24)

Built on the existing `authority_proof` table instead of a new `burned_token` table; kept 30 days.
Follow-up, not in this plan: the check runs only for `max_uses=1` or a `grant-` token.

**Files:** Create `internal/authz/burned.go`, `internal/authz/burned_test.go`; modify `internal/authz/saas_tokens.go`, `internal/api/sts.go`, the durability setup.

**Interfaces:** Produces table `burned_token(hash TEXT PRIMARY KEY, expires BIGINT)`; `BurnGrantOnce` keeps its signature and takes an optional store `func(hash string, expires time.Time) (first bool, err error)`.

Stored as a SHA-256 hash, never the token. Insert with `ON CONFLICT DO NOTHING`; succeed only if a row was inserted. Kept until the subject token expires, or 30 days when it carries no expiry. Also applies to a single node with a database.

- [ ] Write `TestASingleUseTokenIsBurnedForEveryNodeAndAfterARestart`; see it fail; implement; see it pass.
- [ ] Cluster test: the same token to nodes 1 and 2 together: one 200, one 401.

### Task 2: Approver sign-in and stream tickets — DONE

**Files:** modify `internal/api/write_approval_routes.go`, `internal/api/stream_ticket.go`, `internal/api/handlers.go`; create `internal/api/flows_test.go`.

Sign-in: `state` = random ID, issue time and a MAC over both. PKCE verifier and nonce are `HMAC(DeriveKey("bap/approver-signin/v1"), "verifier"|state)` and `"nonce"|state`; `approverStates` is deleted. The state cookie still ties it to the browser. The cookie key is `BAP_APPROVER_SESSION_KEY` if set, else derived.

Tickets, shared mode: table `stream_ticket(hash TEXT PRIMARY KEY, expires BIGINT)`. Issue writes through `batchDB()`. Consume is its own autocommitted `DELETE` on the ordinary handle and succeeds only if one row went.

- [ ] Write `TestApproverSignInFinishesOnAnotherNode` (fake identity provider; a changed or 10-minute-old state is refused before the provider is called) and `TestAStreamTicketWorksOnce` (two stores, one database). See them fail; implement; see them pass.
- [ ] Cluster test: ticket from node 1 opens the stream on node 2, then works nowhere.

### Task 3: Shadow-IT discovery — DONE

Open: an admin read still rereads every asset; a page cursor works across nodes because the revision is
computed from the data, not stored.

**Files:** modify `internal/discovery/inventory.go`, `internal/api/discovery_api.go`, `internal/api/durability.go`; test `internal/discovery/inventory_test.go`.

The scan request (epoch, scope, instances) becomes a checkpoint store, so heartbeats on every node see it through the normal catch-up. Restore never lowers the epoch, and keeps the table's value when the checkpoint has none. Report ingest reads only that workstation's rows and checks the size limits with a count. Admin reads reload everything, only if a stored revision changed.

- [ ] Write `TestTwoInventoriesOnOneDatabaseAgree`; see it fail; implement; see it pass.
- [ ] Cluster test: trigger on node 1; a heartbeat on node 2 carries the new epoch.

### Task 4: Watch-mode counts — DONE

**Files:** modify `internal/api/agent_activity.go`; test `internal/api/flows_test.go`.

Upsert inserts 1 and on conflict does `seen = agent_observations.seen + 1`. The snapshot reads counts from the table.

- [ ] Write `TestObservationsFromTwoNodesAddUp` (3 on A plus 2 on B reads 5 on both); see it fail; implement; see it pass.
- [ ] Run the Cluster Test with `agents=50 duration=10s`.

## Push 2: dashboard and unused routes

### Task 5: What the dashboard shows — DONE

**Files:** create `internal/api/node_events.go` and its test; modify `activity.go`, `machine_events.go`, `agent_activity.go`, the deploy doc.

**Interfaces:** Produces table `node_event(seq BIGINT PRIMARY KEY, node TEXT, kind TEXT, body TEXT)`.

Requests keep writing to memory only. One loop per node, once a second: insert this node's new events in one statement, trim each kind to its cap (1000 activities, 500 machine events per kind, the current recent-call cap), read other nodes' new rows into the same lists, and send them to open streams. `seq` is assigned under its own advisory lock, not the authority lock, so a reader cannot skip a late commit. Custom categories join the checkpoint.

Trade-off: other nodes show an event about a second late, and a crash can lose the last second.

- [ ] Write `TestNodeEventsReachTheOtherNodeAndAreCapped`; see it fail; implement; see it pass.
- [ ] Cluster test (polling): an activity ingested on node 1 is listed by node 2 and reaches node 3's stream.

### Task 6: SaaS bindings and step-up challenges — DONE

Endpoint reports are not shared: nothing reads them back. The token exchange history stays per node
because it holds the submitted tokens.

**Files:** create `internal/authz/saas_checkpoint.go`, `internal/endpoint/checkpoint.go`; modify `durability.go`, `handlers.go`.

**Interfaces:** `MarshalCheckpoint() ([]byte, error)` and `RestoreCheckpoint([]byte) error` on both, like the other stores. Expired entries are dropped. Use counts are kept, since they enforce the limit. The step-up signing key is `BAP_ENDPOINT_SIGNING_KEY` if set, else derived.

- [ ] Write `TestCheckpointKeepsSaaSBindings` and `TestCheckpointKeepsStepUpChallenges`; see them fail; implement; see them pass.
- [ ] Cluster tests: a use limit of 1 holds across nodes; a challenge from node 1 verifies on node 2.
- [ ] Run the Cluster Test again. Expected: all pass, no load failures.
