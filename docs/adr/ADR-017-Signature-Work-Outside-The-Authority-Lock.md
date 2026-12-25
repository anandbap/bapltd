# ADR-017: Signature work outside the authority lock

Date: December 25, 2026

Status: **Proposed.** Built: step 1, as a bounded memory of verified token signatures in the issuer
(so a grant checked when issued is not checked again when used on the same node), and step 4a. Their
effect has not been measured. Steps 2, 3 and 4b are not built. The table and counts below describe
the code before steps 1 and 4a.

## Context

In shared (PostgreSQL) mode every request that issues or uses a grant runs under one lock, one batch
at a time. The target is 500 workflows a second (one grant issued and used once), so about 1 ms of
lock time per request. Cluster Test run 51833521033, one node, 50 agents nonstop, 227 workflows/s,
spent per request:

| Part | Time |
|---|---|
| Database statements in handlers | 0.78 ms |
| Other handler work | 0.79 ms |
| Commit | 0.55 ms |
| Lock wait and catch-up | 0.07 ms |

These come from a shared test runner; the same run's three-node database time was 0.31 ms. The
database figure also counts the little that runs outside the lock. Signature cost has **not** been
timed. It is inferred from the calls in the code:

| Request | Signature work under the lock |
|---|---|
| `POST /oauth2/token` | 1 signature, up to 6 verifications: the subject token twice, two DPoP proofs, the new grant twice |
| `POST /oauth2/introspect` with use | 4 verifications: the grant three times, one DPoP proof (one more when degraded writes are enforced) |

## Decision

Move work that depends only on the request bytes and fixed keys out of the lock. Keep every decision
that depends on state inside it. Ship in this order, measuring with the "Inside the lock" report
after each step.

1. **Check each token signature once.** The issuer remembers the hash of each token that verified
   and which key signed it, up to 20,000 across requests. The key is looked up again each time, and
   state checks still run wherever they run today. No concurrency change.
2. **Check signatures before queueing.** In `serveDurably`, after the body is read and before the
   request joins `d.pending`, run the token parse and DPoP proof verification and attach the results
   to the request. The handler decides, under the lock, what they mean.
3. **Sign after commit.** The handler builds the claims under the lock and records the grant. The
   request's own goroutine signs once the batch has committed.
4. **Fewer database round trips.**
   - **4a. Multi-row inserts at commit** for audit and grant rows, which are inserted one statement at
     a time today. Commit took 0.92 ms for a batch of 1 and 13.51 ms for a batch of 24.6, so it grows
     with the batch. No security decision changes, and it can ship at any point.
   - **4b. Proof records and status list indexes.** Needs its own design, because each handler needs
     its replay answer before it goes on. Proofs stay recorded only for callers that passed
     authentication, so strangers cannot fill the table.

### Rules

- Only pure functions move: token parsing and `jose.VerifyDPoP`. `Verify` and `checkHostProof` stay.
  `checkHostProof` accepts a request when `Verify` fails, so it must see the synced state.
- Under the lock: expiry, epoch, revocation, fleet freeze, agent and instance status, grant rules,
  proof replay, use count, audit, and the DPoP `iat` window again (time passes in the queue).
- A failed pre-check never answers early. Refusals write audit evidence, and a subject token that
  does not parse may be a federated SVID.
- Pre-lock work runs before authentication: cap how much runs at once, and skip bodies over the
  handlers' 1 MB limit. At the cap a request skips the pre-check and is checked inline.
- A handler called without a pre-check or an after-commit hook does the work inline. This covers
  SQLite mode, tests, and the other issuers: the instance grant route, federated exchange and
  delegation.
- In shared mode, no token leaves the node for a grant that was not committed.

## Expected result

Steps 1 to 3 can remove at most the 0.79 ms of other handler work, not all of which is signature
work: about 355 workflows a second on these figures, more only if database time also drops. With 4a
as well, the best case is roughly 0.9 ms a request. That reaches 500 only if nearly all the other
handler work is signatures, so 4b is the margin. On three nodes, catching up on other nodes' changes
cost about 0.55 ms more per request, and nothing here reduces it.

## Consequences

- `issueGrant` can no longer return a finished token. It reads the minted token back today; it must
  use the claims instead.
- If signing fails after commit, the caller gets an error and the recorded grant expires unused.
- Proofs that will fail now cost CPU on several cores before they are refused. The cap bounds it.

## Tests that must pass

- Revocation or fleet freeze between pre-check and lock: refused.
- A proof that goes stale while queued: refused.
- Commit fails: no token is returned.
- Signing fails after commit: an error and no token.
- The cluster checks for double use, replay and wrong key, unchanged.

## Not covered

`agentForCredential` and `activeGrantClaims` scan every registered agent under the lock. The load
test's small registry does not show what that costs with 3,000 workstations.
