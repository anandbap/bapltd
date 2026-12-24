# Stateless, highly available control plane: assessment and plan

Date: 2026-12-24. Status: for review. No code has been changed.

## Answer

Yes, it can be done. It is a rewrite of the storage layer, not a configuration change.

Today a second node cannot work:

1. **One writer only.** Every `/api/` request takes one process-wide lock and saves a single JSON blob holding eight stores (`internal/api/durability.go`). A second writer hits "authority writer generation conflict", and that node then refuses all requests until restarted.
2. **Grants are tied to one process.** `authorityEpoch` is random at start-up (`internal/authz/grants.go`), so a grant issued by node A is refused by node B.
3. **Edges react to the node identity.** `serverEpoch` is random per process and sent on every response. `bapedge` treats a change as "the control plane restarted" and replays its archive (`bap-edge/internal/audit/recovery_archive.go`, `cmd/discovery_worker.go`). Behind a load balancer this would flip on almost every request.

## Scope

- **Goal:** N identical control-plane nodes, all state in PostgreSQL, proven by tests on free GitHub-hosted runners.
- **Not in scope:** running it in production, hosting, database provider, budget, multi-region, Redis, gateway replicas.
- **Unchanged:** the Render demo keeps its current in-memory/ephemeral setup.
- **SQLite:** stays for local single-node use, as a second implementation of the same repository interfaces: one connection in place of row locks and advisory locks, in-process notification in place of `LISTEN/NOTIFY`, never more than one node. This doubles some storage code and is included in the phase sizes.
- **CI:** this repo has no GitLab configuration; its performance test is a GitHub Actions workflow, so the plan targets GitHub Actions.
- **Existing decision kept:** `docs/LEADERSHIP_PILOT_PLAN.md` (P3) already chose one PostgreSQL database behind repository interfaces.

## Approaches

| Option | What you get | Cost | Verdict |
|---|---|---|---|
| **A. PostgreSQL, row-level state, identical nodes** | Scale and failover | Largest: every store changes | **Recommended.** The only one that meets all three goals |
| B. Active/standby: today's design plus a leader lock in PostgreSQL | Failover only, no scale | Small | Useful fallback, but does not meet "highly scalable" |
| C. Replicated SQLite (rqlite, LiteFS and the like) | Failover, read copies | Medium | Still one writer, and the global lock remains |

Redis is left out. Add it only if load tests show PostgreSQL reads are the limit.

## State inventory

Every item can move to the database or to shared configuration.

### A. In the single checkpoint blob

| State | Package | Target |
|---|---|---|
| Agent registry | `registry` | Tables `agents`, `instances` |
| Sessions, revoked users, principals, prompts, intent counts | `session` | Row per item; counters updated in SQL |
| Policy, settings, asset overrides, approvals of effects | `policy` | Versioned row; nodes reload when the version changes |
| Grant revocations, workstation logins | `authz` | Tables |
| One-time enrolment codes | `otc` | Table; redeem with a conditional update |
| Governance proposals | `governance` | Table |
| Escalations | `hitl` | Table |
| Write approvals | `writeapproval` | Table |
| Restoration receipts | `api` | Table |
| Audit chain (`authority_audit`, separate table) | `audit` | Table with a locked chain-head row |

### B. Has a table already, but each node keeps its own copy in memory

| State | Problem with two nodes |
|---|---|
| Agent instances, audit sync state, discovery inventory, agent activity | Loaded at start-up; other nodes' writes are never seen |
| ZSP task grants | Read from memory first; saves overwrite `remaining_uses`, so two nodes could spend the same use |
| Workload issuer (`wl_*` tables) | Already in the database, but relies on an in-process mutex and one connection; needs row locks or unique constraints |
| `sessions`, `revoked_users`, `intent_stats`, `prompt_history` | Parallel copies of checkpoint data; one must become the only source |

### C. Memory only, affects correctness or security (lost on restart today)

| State | Target |
|---|---|
| Grant use counts, parent/child lineage, expiry, status-list index | Tables; consume all budgets in one transaction, in a fixed lock order; status index from a sequence |
| DPoP proof replay cache | Table with unique key and expiry (see "Replay cache" below) |
| SaaS token bindings and burned grants | Tables |
| Intent attestations, step-up challenges | Tables |
| OIDC device-login sessions, approver sign-in state, stream tickets | Tables with expiry, single use |
| Federated trust bundles | Table |
| Admin failed-login throttle | Table. It also keys on the connection address, so behind a load balancer all clients share one bucket; use the trusted-proxy rule |

### D. Memory only, affects what operators see

Activity feed and its live stream, machine event log, custom categories, last demo action, scanner findings, notary receipts, SIEM buffer, endpoint compliance reports, SaaS token exchange records, eBPF probe data, attestation de-duplication (`attestationRecorded`), workload rejection counter, chain-verification cache. Move to tables with retention limits. The live stream uses PostgreSQL `LISTEN/NOTIFY` so a browser on node A sees events from node B.

**Status list:** the signed list is cached and invalidated by an in-process revocation counter, so node B could serve a stale list for up to 30 s after a revoke on A. The counter moves to the database.

### Replay cache

`bapedge` attaches a host proof to every authenticated request, and the server records it before doing anything else (`internal/api/host_proof.go`). In PostgreSQL that is one extra insert and commit per authenticated request, including every policy sync, and probably the largest write load. Plan: a small time-partitioned table holding only the proof window, with old partitions dropped. If measurement shows it is too slow, make it `UNLOGGED` and refuse proofs issued before the last database recovery.

### E. Keys and per-process random values

| Value | Today | Target |
|---|---|---|
| Grant, workstation and SVID keys | Derived from `BAP_SECRET_KEY` | Already shared |
| Policy signing key and rotation chain | Env seed, or files | Require env seed; chain in the database; no rotation by writing local files |
| Workload issuer key | Env, else random | Required |
| Approver cookie, notary, endpoint keys | Env, else random | Required when clustered |
| Escalation and intent keys | Always random | Derive from the shared secret |
| `authorityEpoch` | Random per process | One value in the database (see ordering rule) |
| `serverEpoch` | Random per process | One value in the database; changes only when the database is replaced or restored |
| Database CA (`BAP_DB_CA_DIR`) | Local files | Same secret mounted on every node; no self-creation when clustered |
| TLS certificate | Local files, or self-signed | Terminate at the load balancer, or mount the same files |
| Admin token | Env, else local file | Required from env |

### F. Local files and timers

- Cedar policy and schema files: read at start-up only to initialise. After that the database copy wins, so nodes on different images during a rolling deploy serve the same policy.
- Pilot roster file: load into the database once, or reject a node whose roster revision differs.
- `.bap-revoked`: the server writes it to its working directory for local edges. Disable when clustered.
- `policy-settings.json`: replaced by the database. PID files: unaffected.
- Background loops (session purge, grant and code cleanup, orphan reconcile): make each safe to run twice, or run under a PostgreSQL advisory lock.

## Design rules

1. **Order matters.** The epoch changing on restart is what makes lost grant-use data fail safe. Share it only after use counts, revocations, lineage and status indexes are in the database.
2. **Keep "answered means committed".** One transaction per request covers state and audit. Never hold it open while calling an identity provider.
3. **Revocation is checked in the database** by the control plane. Gateways that rely on the signed status list can lag by its lifetime (`ttl` 30 s), as today.
4. **Database down means fail closed.** Separate liveness from readiness; drain on shutdown.
5. **Heartbeats must not be writes every time.** Update last-seen only when it is older than about 30 s.
6. **The audit chain serialises writes.** Each request locks the chain-head row last, just before commit. Measure it. Fallback if too slow: an outbox with a single sequencer, which changes the edge contract because `bapedge` checks `chain_valid` in the acknowledgement.
7. **A restore rotates both epochs.** A restored backup holds the old values, so edges would not replay lost events and grants whose use records were lost could be spent again. After any restore, or a database failover that can lose commits, set new `authorityEpoch` and `serverEpoch` before serving.
8. **Schema changes are versioned and backward compatible**, so nodes can be replaced one at a time.

## Phases

Each phase is a separate pull request (phase 2 is several) and ends with the existing tests green on SQLite.

| Phase | Work | Exit gate | Size |
|---|---|---|---|
| 0 | Cluster test harness and workflow; baseline on today's single node; two-node tests written and marked expected-to-fail | Harness runs on a free runner; baseline report saved | M |
| 1 | PostgreSQL support and migrations; checkpoint and audit stored in PostgreSQL; still one node | Full test suite passes on SQLite and PostgreSQL; kill and restart loses nothing acknowledged | M |
| 2a | Grant use, revocation, lineage, ZSP grants, replay cache | Two store instances on one PostgreSQL cannot overspend a grant | L |
| 2b | Audit chain, sessions, counters | Two store instances produce one gapless chain | L |
| 2c | Registry, policy, codes, instances, sync state, discovery, workload issuer | A write by one store instance is read by the other | L |
| 2d | Approvals, login flows, remaining memory-only state | A flow started in one store instance finishes in the other | M |
| 3 | Shared keys and epochs; remove the global lock and the blob | No state kept only in a process; two full nodes pass the correctness tests | M |
| 4 | Turn on 3 nodes; readiness; rolling restart | All cluster tests pass with 3 nodes | M |

While stores move in phase 2, moved tables and the remaining blob commit in the same transaction. A second full node cannot run until the blob and the per-process epoch are gone (phase 3), so phase 2 is gated by store-level tests.

## Testing on free GitHub runners

New workflow `.github/workflows/cluster-test.yml`. Unlike `perf.yml`, which tests published PyPI wheels with no checkout, it **builds from the branch**, so unreleased code is tested.

One runner, Docker Compose: PostgreSQL, `cp1`, `cp2`, `cp3`, a round-robin load balancer with no sticky sessions, the gateway with its fake backend, and the load generator (`perf/loadgen`, pointed at the load balancer).

**Correctness** (every pull request; talks to named nodes so results are repeatable). Proofs are checked against the request's `Host`, so the load balancer must preserve it.
- A grant used in parallel across nodes succeeds exactly `max_uses` times.
- Revoke on A is refused by B's own checks at once, and appears in B's status list without waiting for the cache.
- Enrolment code, device login and approval started on A complete on B.
- The same audit events sent to two nodes are counted once; the chain verifies with no gaps.
- A grant issued by A passes gateway checks through B.
- An edge sees one server epoch across all nodes and does not replay.

**Failover** (every pull request, short load)
- `kill -9` one node under load: others keep serving.
- Rolling restart of all three: no acknowledged event or grant use is lost.
- Restart PostgreSQL: requests are refused while it is down, then recover without restarting nodes.
- Reconcile: everything a client was told succeeded must be in the database. The reverse need not hold, since a killed node can commit and lose the response.

Database replica failover (primary to standby) is **not** covered; that belongs to whoever runs the database.

**Load** (run by hand, like the existing test)
- Same stages with 1, 2 and 3 nodes, each node capped at a fixed CPU share so added nodes add capacity.
- CPU caps for nodes, database, gateway and load generator must add up to no more than the runner's cores. A run where the load generator or database is saturated is marked invalid.
- Report throughput, p50/p95/p99, errors, database CPU and lock waits.
- No pass/fail on absolute numbers. A free runner shares a few cores between the database, the nodes and the load generator, so results show relative scaling and contention, not production capacity. The 2,000-laptop figure of about 2,500 req/s (`docs/PRODUCTION_DEPLOYMENT_2K.md`) cannot be validated there.

## Risks

- `internal/api/handlers.go` is about 6,800 lines and calls the in-memory stores directly; phase 2 is the bulk of the work.
- Removing the global lock exposes races it currently hides. The concurrency tests must exist before each store moves.
- A PostgreSQL Go driver is a new dependency (`pgx` proposed); it must come through the approved package mirror.
- Existing SQLite data: an import tool is only needed if a deployment must be carried over. Not planned, since this is test only.

## Not verified

- Nothing was built or run; findings are from reading the code.
- Only this checkout's `main` was searched.
- The inventory covers the control plane server, not the gateway, dashboard or `dbproxy` binaries.
