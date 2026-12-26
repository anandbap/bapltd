# Time-limited, approved access (story 3)

Status: built; Go tests pass. Request, approval, grant and revocation checked live on 2026-12-25. Added while building: a subagent cannot ask for what the agent that started it could not use; the request is refused and that agent must ask.

## Why

Today an agent that a grant rule does not allow has one way forward: an administrator adds a rule. A
rule applies to every agent of that type and lasts at least a month. There is no way to give one
running agent one thing for an hour, with a reason and a second person's yes.

## Scope

It covers grants the control plane issues (gateway and database). It does not cover local shell
commands, which keep handoff and `bapedge zsp approve`.

## Approaches

| Approach | Trade-off |
|---|---|
| **A small store of temporary exceptions (chosen)** | Narrow: one instance, one action, one resource, until a time. New store and screen. |
| Stretch `internal/writeapproval` | Already has approve and expiry, but it is single-use, tied to one request digest and capped at 15 minutes. Loosening it weakens degraded-write approval. |
| Add short-lived grant rules | Little code, but a rule reaches every agent of the type, not one instance. |

`internal/governance` is not used: the approver's name arrives in the request body, vouched for by the
admin credential, so "someone else" cannot be checked.

## Design

**What an access is.** A temporary exception to the grant rules for one agent instance, one action
and one exact resource (no wildcards), with a purpose, a requester, an approver and an end time.

**It only fills a missing permit.** It applies when the grant rules refuse because no rule matched. It
never overrides the kill switch, role trust, host permitted scopes, an admin `forbid`, a policy error,
the unnamed-action check or the `..` check. When rules are not enforced there is nothing to request.
`GrantDecider` must say which kind of refusal it made: Cedar gives no reasons for "nothing matched"
and names the policy for a `forbid`.

**Subagents.** An access held by an instance covers it and everything it starts. Each level of the
lineage that no rule covers may be satisfied by an access held at that level or above. A `forbid` at
any level still wins. A parent gains nothing from a child's access.

**Asking.** The instance asks, proving its key: `bapedge access request --action --resource --for
--why`. The requesting person is taken from the host record, never from the request. Requests are
explicit; a refusal files nothing, but its message names the command. A request that scopes or a
`forbid` would block anyway is refused at once. Purpose is at most 500 characters and escaped wherever
shown. A pending request lapses after 24 hours, and an instance may have 5 pending.

**Approving.** A signed-in administrator, on the dashboard. The admin token alone names nobody, so it
can list and revoke but not approve. The existing approver setting applies: `other_person` (default)
refuses self-approval, and refuses when the requester is unknown; `requester_after_sign_in` lets a
solo developer approve after signing in again. The approver may shorten the time, not change what is
asked.

**Ending.** Default 1 hour, at most 8. It also ends when the instance is ended or revoked, or an
administrator revokes it. A grant issued under it expires no later than the access does, so minting
takes an explicit expiry. Revoking the access revokes those grants; open database sessions close at
their next recheck.

**Where it sits.** `permissionRefusal`, at the grant rule layer, returns the access that allowed the
request along with the usual result. Every path that uses the function gets the same behaviour.

**Storage.** A new store, checkpointed like `write_approvals`. Where nothing is checkpointed, a
restart drops all accesses, which refuses rather than allows.

**Visibility.** Audit records the request, the decision, the revocation and each grant issued under an
access, all with its ID. The dashboard lists pending, active and ended ones.

## Not included

Requests by a person on behalf of an agent type, wildcard resources, extending an access (ask again),
and notifications.

## Tests

- A `forbid`, a blocked role and a missing host scope each still refuse.
- Expiry and revocation both stop a grant already issued.
- A subagent is covered; a parent and a sibling are not.
- Self-approval is refused under `other_person`.
- A revoked access stays revoked after a restore.

## Build order

1. The store and the rule-layer exception, with its tests.
2. Request, approve and revoke endpoints.
3. The `bapedge access request` command and the refusal message.
4. The dashboard list.
