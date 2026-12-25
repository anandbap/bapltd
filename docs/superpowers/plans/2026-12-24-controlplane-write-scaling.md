# Control plane write scaling

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** three control-plane nodes handle clearly more write traffic than one, without weakening "a single-use grant works once" or "answered means committed".

**Amends:** [the HA design](../specs/2026-12-24-controlplane-ha-design.md). Its phases 2a-2c (every store in database rows) stay the end state, but are only taken up if the cheaper steps here fall short.

## Where we are

Cluster Test run 51697156758, 50 agents, nonstop unless said:

| Measure | One node | Three nodes |
|---|---|---|
| Workflows/s, 1 agent | 102 | 73 |
| Workflows/s, 50 agents | 174 | 166 |
| Get grant p50, 1 agent | 4.5 ms | 7.8 ms |

Adding nodes adds no throughput and makes each request slower.

## Why (read from the code, not yet measured)

1. **One exclusive lock** (`pgdb.AuthorityLock`) covers every request in `shared` mode, reads included (`api/durability.go`, `serveDurably`).
2. **Any POST moves the generation**, even if nothing changed (`mutated` in `drainDurableBatches`).
3. **A moved generation reloads everything** on the next node (`api/cluster.go`, `syncShared`): the whole checkpoint is read and every store restored, without comparing the digest, then all instances and all sync state are re-read. This grows with the fleet, so the load test's tiny fleet understates it.
4. **Every new grant rewrites the checkpoint**, because the status list counter is inside it (`authz/checkpoint.go`, `NextStatusIdx`).
5. **Every proof is its own database commit**, made while the lock is held (`cluster.go`, the `Share` callback).

## Options

| Option | Gain | Risk | Verdict |
|---|---|---|---|
| A. Do less under the lock (causes 2-5) | Faster per request; still one writer | Low | Do first |
| B. A, then hot requests share the lock | Nodes work in parallel | Medium: spending and the audit chain need their own locks | Recommended if A is not enough |
| C. All state in rows | Best | A rewrite | Only if B falls short |

## Global constraints

- A single-use grant works exactly once across all nodes; a parent's budget holds across its children.
- A revoke or freeze that was answered is seen by every later request on every node.
- No response is sent before its change is committed.
- SQLite single-node behaviour does not change.
- No new dependency.

## Review focus

- A node reloads partially and keeps a stale revocation. Test: revoke on A, refused on B at once.
- A rolled-back batch leaves memory ahead of the database. Test: force a commit failure, then the next request sees database state.
- One grant spent on three nodes in the same instant: exactly one success.
- Two children of one parent spent on different nodes: the parent limit holds.
- A status list index handed out twice: indexes are unique across nodes.

## Phase 1: measure

- [ ] Add to `api/cluster.go`: `type authorityStats struct{ Batches, Requests, Reloads, BlobWrites, BlobBytes int64; LockWait, Reload, Handlers, Commit time.Duration }`, updated in `withAuthority`, and served at `GET /api/v1/admin/authority/stats` (admin only).
- [ ] `perf/loadgen`: read it from each node before and after each workflow stage and add an "Authority lock" table to the report.
- [ ] Test (`api`): after one POST through a shared-mode server `Requests` is 1. PostgreSQL only, so it lives in `perf/cluster/cluster_test.go`.
- **Gate:** a Cluster Test report that shows where lock time goes, for one and three nodes.

## Phase 2: do less under the lock

One commit per step, each followed by a Cluster Test run.

- [ ] **Skip unchanged state.** In `syncShared`, when the stored digest equals `d.lastDigest` and the node is not `stale`, apply only new audit events and grant rows; restore no store. The session store must still receive the new events (`ReplaceFromCheckpoint` takes them today).
- [ ] **Reload instances and sync state only when changed:** a `version` column or counter per table, bumped on write.
- [ ] **Status index from the database:** `authority_status_idx` sequence; `TokenMinter.Share` takes `nextIndex func() (int, error)`. Remove `NextStatusIdx` from the shared checkpoint. A failure fails the batch, as proofs do.
- [ ] **Proofs in the batch transaction.** Routes outside the lock keep their own connection.
- [ ] **Public key endpoints without the lock:** an explicit list (`/.well-known/jwks.json`, `/.well-known/spiffe-bundle.json`), after checking each reads only keys derived from the shared secret. The status list stays locked.
- [ ] **No generation bump for a request that changed nothing.** First list every handler that writes its own table (`instances`, `syncstate`, others); each must report the change.
- **Gate:** all correctness and failover tests pass; no load failures; per-request latency on three nodes no worse than on one, within 20%.

## Phase 3: hot requests share the lock (needs a yes after phase 2's numbers)

Hot requests (token, introspect, SVID, check-in, instance register) take `pg_advisory_xact_lock_shared`; everything else keeps the exclusive lock. `d.mu` stays, so each node still runs one batch at a time.

Before any code, add the three spend tests from "Review focus" plus a gapless-audit-chain test across nodes.

- [ ] Confirm from the code which stores each hot request changes. One that changes the checkpoint stays exclusive.
- [ ] Spending: lock the grant, parent and root rows in ascending ID order and re-read their use counts before deciding.
- [ ] Audit chain: a second, short lock just before commit; add other nodes' events (`Store.Rebase`), then append. Audit ingest stays exclusive, since its answer includes the chain state.
- [ ] Generations: one for the checkpoint, one for grants and audit, the latter bumped under the short lock. Not a plain sequence: a reader can skip a row that commits late.
- [ ] Upgrade: all nodes stop and start together; old and new must not share a database.
- **Gate:** three nodes beat one by the factor agreed after phase 1.

**Main risk:** phase 3 removes the ordering that makes spending safe today. A mistake there lets a grant be used twice.

## Limits of this evidence

One free runner shares a few cores between database, nodes, gateway and load generator. Mark a run invalid if the database or load generator is saturated. The figures show relative scaling, not production capacity.
