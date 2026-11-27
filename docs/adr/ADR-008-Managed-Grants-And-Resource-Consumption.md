# ADR-008: Managed grants and consumption at the resource

Date: November 27, 2026

Status: **Proposed.** Implemented as Go libraries with portable tests. No API,
gateway, launcher or deployment uses them. Tickets: BAP-1502, 1504, 1505, 1506.
Builds on [ADR-007](ADR-007-Workload-Identity-And-Managed-Launch.md), which also
awaits approval.

## Components

| Component | Source |
|---|---|
| Signed messages | [pkg/workloadproto](../../bap-controlplane/pkg/workloadproto/proto.go) |
| Issuer: identity, delegation, decisions, approvals, grants, revocation | [internal/workload](../../bap-controlplane/internal/workload/issuer.go) |
| Intent decision | [internal/authority](../../bap-controlplane/internal/authority/authority.go) |
| Resource enforcement | [internal/resourceguard](../../bap-controlplane/internal/resourceguard/guard.go) |
| Reconciliation | [internal/evidence](../../bap-controlplane/internal/evidence/reconcile.go) |

## Decisions

1. **Tokens** are signed JSON. The signature covers the message kind. The
   verification key fixes the algorithm. The issuer signs with Ed25519. Host,
   instance and resource keys may be Ed25519 or P-256; P-256 allows
   hardware-held keys.
2. **Proof of possession.** Issuer calls carry a single-use proof over purpose and
   body. A resource write carries a proof over the grant, audience, operation,
   resource, idempotency key and body digest.
3. **One audience.** A grant names one resource server, and **that resource owns
   consumption**. There is no separate remote burn that could disagree with the
   effect.
4. **Atomic effect.** Use count, idempotency record, business mutation, signed
   receipt and outbox event commit in one transaction of the resource database. A
   mutation must have no effects outside that transaction.
5. **Idempotency** is scoped to instance and key. An identical retry with a valid
   proof returns the recorded receipt, even after expiry or revocation, because it
   causes nothing. A different request under the same key is denied. A rolled-back
   attempt spends no use.
6. **Freshness.** A new effect needs a signed revocation status no older than 30
   seconds. Without one the write is denied.
7. **Admission is not a result.** The resource records admission before the
   mutation. Admission without a commit or failure reconciles as unknown. Only a
   verified resource receipt reconciles as committed.
8. **No legacy fallback.** The guard accepts only managed grants. Bearer grants
   from `/api/v1/grants/acquire` do not parse.
9. **Policy version** is a digest of audience, agent ceiling, delegation and
   resource rules. An approval binds to the exact scope including that version and
   yields one grant.

## Not established

These must be closed before the path protects anything real.

- **Management calls are unauthenticated.** Definition approval, host enrollment,
  delegation, resource policy, approval and revocation trust their caller. The
  delegator and approver are strings the caller supplies.
- **No transport.** There is no HTTP API, so there is no rate limit. Rejected calls
  and denied writes append events without bound, and proof nonces and revocation
  lists are never pruned.
- **No network boundary.** Nothing here stops a backend from being written
  directly. Deployment must make the guard the only route.
- **Key custody** is assumed. Tests hold instance keys in memory; any process that
  can use a key is that instance.
- **Revocation race.** Status is checked before the commit transaction. A
  revocation or ageing status while a write waits for the database is not
  rechecked.
- **Evidence trust.** Receipts are signed; issuer and other resource events are
  not. The report does not link an approver or a revocation to a grant's chain,
  and there is no dashboard or export command.
- **Single process.** Each service assumes one database connection. Multiple
  replicas, key rotation, backup and restore are untested.
- **Unrelated paths** keep their old behavior and make none of these claims.
