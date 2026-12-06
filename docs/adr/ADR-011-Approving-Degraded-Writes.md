# ADR-011: Approving writes from degraded sessions

Date: November 27, 2026

Status: **Implemented (Steps 1–6), enforcement off by default.** Approver OIDC sign-in,
the review screen (`/write-approvals`), the `enforce` organization setting, its dashboard
control and an end-to-end test exist. See [implementation](#implementation).
Related: [ADR-010](ADR-010-Windows-Containment-Provider.md#proposed-degraded-mode),
items 3 and 4.

The sections from "What exists" to "Routes that disclose data" record what was found at
the time. Where they differ from [implementation](#implementation), that section is
current.

## Implementation

Updated November 28, 2026.

| Part | Behavior |
|---|---|
| [Sign-in](../../bap-controlplane/internal/api/write_approval_routes.go) | Code flow with PKCE, bound to the browser that started it. The ID token's signature, issuer, audience, nonce, expiry and sign-in time are checked |
| Who qualifies | Must hold `BAP_OIDC_APPROVER_ROLE`, without which nobody can approve; `amr` must contain `mfa` unless `BAP_OIDC_APPROVER_REQUIRE_MFA=false`; an unverified email or disallowed domain is refused |
| `other_person` | The approver's email must differ from the requester's. A request naming no requester cannot be approved. An alias of the same person is not detected |
| Matching | A grant without an instance is matched on its agent; one without a session holds only for that grant |
| Enforcement | At grant consumption, when `enforce` or `BAP_ENFORCE_DEGRADED_WRITE_APPROVAL=true`. The Envoy route refuses degraded writes |
| Grant consumption | Needs the administrator or `BAP_GATEWAY_TOKEN` |
| Resources | A registration's resource restrictions bind its grants and their children |
| Offline gateway | Accepts each grant once per process; cannot see revocation or budgets |
| Revocation list | Answers without a credential, leaving out email addresses |

Still open:

- An approval is spent before the grant is consumed, so a refused consumption loses it.
- Resources are limited only for registrations that name resource scopes.
- A step-up request may supply the key for an agent that has none registered.
- Any Google or GitHub account can sign in outside production mode when no allowed
  domain is configured.
- The audit notary, endpoint step-up and JWS signing keys are random for each run unless
  `BAP_NOTARY_SIGNING_KEY`, `BAP_ENDPOINT_SIGNING_KEY` and `BAP_JWS_SIGNING_KEY` are set,
  so earlier signatures do not verify after a restart.
- The decisions below still need the owner.

## Question

A session the control plane cannot verify as contained (`containment: none`, today
every session) should write to a protected resource only when a person approves
that exact write. How is it approved so that software on the developer's machine
cannot approve for them?

Until this works, degraded writes stay allowed as they are today. Owner decision,
November 27, 2026: do not refuse them yet.

## What exists

Read in source on this date, not tested, before build step 1 changed the inbox.

| Part | State |
|---|---|
| [Escalation routes](../../bap-controlplane/internal/api/handlers.go) | Creating a request and reading one by ID need no authentication. The read returns the grant created on approval |
| Resolving an escalation | Needs the administrator token. The reviewer's email comes from the request body, so it is not verified |
| [Escalation manager](../../bap-controlplane/internal/hitl/escalation.go) | Started with a built-in signing secret. Nothing was found that accepts the grant it creates. It throttles repeated requests |
| Administrator authentication | One static bearer token, loopback only unless remote administration is enabled |
| [Gateway](../../bap-gateway/main.go) | Derives action and resource from the method and path. With grant consumption on, the control plane decides each use |
| [Authority library](../../bap-controlplane/internal/authority/authority.go) | Approvals bound to an exact scope digest. Not wired into the product |

So the existing inbox cannot serve as the approval for protected writes.

## Requirements

1. The approver is a person signed in to the control plane. Their identity comes
   from that sign-in, never from the request.
2. Nothing stored on the developer's machine is enough to approve.
3. The approver sees the action, resource, a digest of the request body, the
   requesting person and session, and the expiry.
4. One approval allows one write that matches all of those, for a short time.
5. The check is made where the grant is consumed. A gateway verifying grants
   offline cannot authorize a degraded write.
6. Denial, expiry or an unreachable control plane refuses the write.
7. Who asked, who approved and what ran are recorded.

## Proposed flow

1. The agent sends its write to the gateway with a grant, as today.
2. The gateway asks the control plane to consume the grant, adding a digest of the
   method, path and body. The gateway computes it, so the client cannot describe a
   different operation.
3. For a degraded session and a write with no matching approval, the control plane
   records a pending request and answers "approval required" with its ID. **The
   grant is not used up.**
4. The approver signs in, reviews and approves or denies.
5. The agent repeats the same request. The control plane matches the approval and
   uses up approval and grant together.

## Approver sign-in

| Option | Verdict |
|---|---|
| Identity provider sign-in at the control plane, with a recent authentication time, multi-factor and an approver role | **Proposed** |
| The existing administrator token | Rejected. It is a static value, and on a local control plane any process of the developer could use it |
| Approval pushed to a second device | Possible later |

A deployment that allows degraded writes therefore needs a control plane the
developer's processes cannot administer, not one running on their machine.

## Build order

1. Fix the escalation inbox, which is worth doing whatever is decided here.
   Done:
   - Creating and reading need the administrator token or an enrolled workstation
     credential. A workstation reads only its own requests, so only it and the
     administrator receive a grant.
   - The requester's workstation, application, email and agent ID come from its
     credential, and a session it names must be registered to it.
   - The decision records that the administrator token was used. That token names
     no person, so the reviewer's email stays unverified until step 4, and is
     labeled that way.
   - The built-in signing secret is replaced by a random key made at each start,
     which needs no configuration.
2. Send the operation digest from the gateway at consumption. Done:
   - The [gateway](../../bap-gateway/operation_digest.go) digests the method, path,
     query, content type, content encoding and body, and for egress the target it
     acts on. Other headers are not covered. A body over 1 MiB gets no digest and
     is forwarded as before. A body that cannot be read is refused and the grant is
     not used.
   - The [control plane](../../bap-controlplane/internal/api/request_digest.go)
     records the digest with the grant in the audit log, without URL credentials,
     query or fragment. Nothing compares or enforces it.
   - Not covered: the Envoy authorization route, gateways verifying grants offline
     and the token exchange route send no digest, so step 5 must refuse degraded
     writes on them.
3. Store pending requests and approvals so they survive a restart. Done:
   - The [store](../../bap-controlplane/internal/writeapproval/store.go) matches a
     write on subject, workstation, session, user, action, resource and request
     digest. An approval is used once, within at most 15 minutes. Asking again
     returns the same request, and a denial stands for 15 minutes. At most 20
     requests may wait per workstation.
   - It is part of the [durable checkpoint](../../bap-controlplane/internal/api/durability.go);
     an older checkpoint without it still loads. Without durability enabled it
     lasts as long as the process.
   - No route uses it yet. Steps 4 and 5 must authenticate who asks and who
     approves, remove secrets from the resource and write the audit records.
4. Add approver sign-in and the review screen.
5. Refuse unapproved degraded writes, behind an organization setting that is turned
   on once steps 1 to 4 work.
6. End-to-end test: an unapproved write is refused; an approved one runs once; a
   changed body is refused; hooks disabled changes nothing.

## Found while building step 2

Read in source. The open findings are untested and must be fixed before step 5 can
be relied on.

| Finding | Effect | State |
|---|---|---|
| The consume route does not authenticate its caller | Anyone holding a grant can consume it and report any digest. The recorded digest is only as trustworthy as that caller | Open |
| When the egress guard's first check failed, it retried with no action and no resource | A grant bound to one action or resource was accepted for any egress target that passed the tenant check | Fixed: the [guard](../../bap-gateway/main.go) checks once |
| Client headers such as `X-GitHub-Org` and `X-Tenant-ID` overrode the tenant read from the target, and chose which service a host was | A caller could name an approved tenant while targeting another one | Fixed: see [egress tenants](#egress-tenants) |
| Offline verification compared only a grant's bound action and resource, not its scopes | A grant bound to neither was accepted for anything offline | Fixed: it [checks scopes](../../bap-gateway/scopes.go) as consumption does |

Since the egress fix, a grant consumed centrally must cover both the action
`HTTP:<METHOD>` and the resource the gateway derives, for example
`github://corp-org/repos/corp-org/repo/pulls`. A grant bound to neither needs
scopes that cover both. A grant that names the target as a web address, or an S3
bucket without the account suffix the gateway adds, is now refused.

## Token exchange

Found by reading source: the exchange route verified nothing. Any non-empty string
not used before received a downstream credential. Fixed:

- The [gateway](../../bap-gateway/main.go) now verifies the grant as its other
  routes do, for the action `credential.exchange` and the resource
  `credential://<service>/<environment>`, both derived from the request. It sends a
  request digest when consuming.
- An unlisted service or a missing or malformed environment is refused before the
  grant is used.
- The response identifies the grant by a fingerprint instead of repeating it.
- The built-in signing secret is replaced by a random key when none is configured.

Open:

- Any agent whose scopes cover `credential.exchange` can acquire a grant for every
  listed service and environment, because [grant issuing](#grant-issuing) does not
  check resources.
- Offline verification cannot see revocation or earlier use at the control plane.
- Nothing was found that accepts the brokered credential.
- The unused `ExchangeRFC8693Token` function takes the authorized scopes from the
  request. No route calls it.

## Grant issuing

Found by reading source: the caller named a grant's action and resource, only an
unbounded value was refused, and consumption trusted those names over the scopes. An
agent registered for one narrow scope could acquire a grant for any other action.

Owner decision: enforce actions. The
[control plane](../../bap-controlplane/internal/authz/bounds.go) now refuses a named
action that the agent's registered scopes do not cover, with the matching rules used
at consumption. A delegated grant is held to the scopes the child receives when the
parent names no action.

- Scopes must spell actions: `billing:reconcile` does not cover
  `billing.reconcile`.
- Signed-in workstations hold `cli:exec` and `mcp:access` unless given more, so they
  can no longer acquire grants for API actions.
- The Python SDK's automatic grants name `http:<method>`, which `api:read` and
  `api:write` do not cover. The SDK then sends the request without a grant.
- Resources are not checked. An agent allowed an action may name any bounded
  resource for it.

## Egress tenants

Owner decision: refuse what the target does not prove, keeping S3. The
[gateway](../../bap-gateway/internal/egress/tenant.go) takes the service from the
host and accepts only absolute `http` or `https` targets with an ASCII host and no
`.` or `..` path segments.

| Service | Tenant comes from | Refused |
|---|---|---|
| GitHub | `/repos/` or `/orgs/` on the API and upload hosts; the first path segment on `github.com` | Addresses naming no owner, such as `/user/repos` or `/graphql`; other GitHub hosts; a header naming someone else |
| S3 | One `x-amz-expected-bucket-owner` header on an S3 API host | No owner header; website and other S3 endpoints |
| Slack | An incoming webhook address | Everything else, including the Slack API |
| Google | Nothing | Everything |
| Other hosts | None. A tenant header can only get the request refused and is not reported as verified | An unapproved claimed tenant |

Limits:

- The S3 rule holds only if whatever sends the request passes the owner header to
  S3 unchanged. The gateway's proxy route forwards nothing, so it cannot ensure
  that. That S3 rejects a wrong owner is AWS behavior not tested here.
- A host that serves one of these services under another name is treated as an
  ordinary host and is limited only by the grant.
- Both guards now remove `X-BAP-Verified-` headers sent by the client.

The gateway's logs and audit events [record a target](../../bap-gateway/target_record.go)
without credentials or query. The path is kept for a recognized GitHub owner or S3
bucket owner, and a Slack webhook is recorded without its secret. Every other target
is recorded as scheme and host, and a grant refusal as its kind only; the caller
still receives the full message. The control plane is still sent the resource it
matches grants against, which for other hosts includes the path, and its record of a
consumed grant keeps that path.

## Who may approve

Owner decision: an administrator setting for the whole organization, sent on its own
to `POST /api/v1/admin/policy/settings`:

```json
{"write_approval": {"approver": "other_person", "sign_in_max_age_seconds": 300}}
```

| Value | Choices | Default |
|---|---|---|
| `approver` | `other_person`, or `requester_after_sign_in`, which also lets the requester approve | `other_person` |
| `sign_in_max_age_seconds` | 60 to 3600: how recent the approver's sign-in must be | 300 |

Changes are saved with the other
[policy settings](../../bap-controlplane/internal/policy/write_approval.go) and
recorded with the earlier value. Nothing reads the setting until steps 4 and 5. It
is only as strong as the administrator sign-in, today one static token, so it does
not remove the need for a control plane the developer's processes cannot
administer. The dashboard has no control for it.

## Sign-in verification

Owner decision: approvers sign in through the control plane's configured identity
provider. Checked in source before building step 4, not tested: **that setting does
not verify any sign-in today.**

| Finding | Effect |
|---|---|
| The [device verification route](../../bap-controlplane/internal/api/handlers.go) (`POST /api/v1/auth/oidc/device-verify`) needs no authentication, also in production mode | Anyone who can send the control plane a request can start a device code, approve it with any email and groups, and receive a workstation credential permitted `*`. Only a configured domain list limits the claimed email |
| No code was found that verifies an identity token: no signature, issuer, audience, nonce or sign-in time | Entra and Okta sign-in is the control plane's own device flow, approved through that route |
| Google and GitHub callbacks look up the account with the provider, but nothing states how recent the sign-in was | Not enough for an approver. Outside production mode an unverified sign-in gets a placeholder identity |

The first finding undid the [grant issuing](#grant-issuing) limit, since `*` covers
every action. Owner decision: close the open routes, keeping a secure way to
automate. Fixed:

- Device approval, the typed-email Google and GitHub routes and the development code
  request need the administrator, in every mode. Device approval needs an email and
  is recorded.
- The Google and GitHub callbacks refuse an identity the provider did not confirm, in
  every mode. The sign-in page no longer offers a typed email.
- `login --verify-now` and `register --dev` send the administrator token from the
  environment or a file, only to this machine or over verified HTTPS, following no
  redirect. A rejected workstation no longer re-enrolls by itself.

Open, found in the same reading:

- Entra and Okta have no sign-in that works without an administrator until step 4.
- A workstation approved with the administrator token is still permitted `*`.
- Any Google or GitHub account can sign in if no allowed domain is configured.
- A person who is sent a sign-in link for someone else's code and completes it
  enrolls that other machine under their own identity.

## Token service routes

The [token service](../../bap-controlplane/internal/api/sts.go) (`/api/v1/sts/token`,
`/api/v1/oauth/token`, `/oauth/token`) accepted a session ID, or any string with a
session ID beside it, from anyone, and SaaS token binding and verification needed no
authentication. Fixed:

- All of them need the administrator or an enrolled workstation.
- The session must be registered, neither revoked nor closed, and belong to the
  calling workstation. Its user and application are recorded, whatever the request
  says. The administrator may verify against any session that is not revoked, but
  issues and binds only for registered ones.
- A workstation's binding carries its own agent ID and email.
- A SaaS token ID can be bound once, so a revoked or spent binding cannot be
  replaced, and a binding lasts at most 15 minutes.

Open:

- A workstation may still obtain any scope the audience list allows, and bind a token
  with any scope. Neither checks the agent's permitted scopes.

Step 4 therefore needs a real sign-in for approvers: the authorization code flow
with PKCE against the configured issuer, verification of the identity token's
signature, issuer, audience, expiry and nonce, a sign-in time no older than the
setting allows, and an approver role taken from a verified claim.

## Sweep and intent routes

`/api/v1/control/sweep` ended any session for anyone, and ended every session idle
longer than a limit the caller chose. `/api/v1/intent/attest` signed a task intent for
anyone, with a key built into the source, and let a later call replace it. Fixed:

- All of them need the administrator or an enrolled workstation.
- A workstation's sweep ends only the session it names, if that session is its own.
  The fleet-wide sweep needs the administrator, so `bapedge`'s clean sweep reports
  zero swept sessions and grants when it runs with a workstation credential.
- A task intent needs a session the caller may use, records the workstation's own
  user, and cannot be replaced.
- A workstation can read and verify only the intents of its own sessions.
- The signing key is random for each run.

Session ownership, which these routes and the token service routes rely on, could be
taken over through grant delegation (below).

## Routes that change state

Reading every route the control plane registers found these. Fixed:

- `/api/v1/grants/delegate` let a grant holder name any registered agent as the child,
  and rewrote any existing session that was not revoked. The child must now be an
  active agent of the parent's workstation, or an unregistered name placed on it. The
  session must be new or a live session of that workstation, an existing session keeps
  its record, and a blocked agent cannot delegate.
- `/api/v1/zsp/grants/sync` needs the administrator or a workstation. A workstation
  writes records only for its own sessions, under its own user, and cannot move a
  record to another session. The rest are counted as rejected, which includes records
  of sessions the control plane does not know.
- Governance proposals: submitting needs the administrator or a workstation, which
  proposes as its own agent and user. Approval, transition, remediation and all reads
  need the administrator. The approver and actor names still come from the request,
  now only from the administrator.
- `/api/v1/endpoint/compliance` needs a credential, and a workstation reports only for
  its own agent.
- `/api/v1/endpoint/stepup/challenge` and `verify` need the administrator. The
  biometric signature is still not checked.

### Delegated uses

Each child grant counted only its own uses, and a spent grant could still delegate, so
the holder of a single-use grant could mint further single-use grants until it expired.
Fixed:

- A grant and everything delegated from it share one use budget. A use counts against
  the grant presented and every ancestor, and is refused if any of them has none left.
- A grant with no uses left cannot delegate.
- An orchestrator that hands work to several subagents needs a grant with enough uses
  for all of them.

The control plane counts uses when it consumes a grant. A gateway run with
`--consume=false` checks grants itself and does not share this budget.

## Routes that disclose data

Found in the same reading, these answered anyone. Fixed:

- The session transcript, a session and its principal, and the grant records need the
  administrator or the workstation that owns the session. A workstation lists only its
  own grant records.
- The list of quarantined agents needs the administrator.
- `/api/v1/agents/verify` and `/api/v1/control/verify` still say whether an enrollment
  is good. The agent's name, email, host, sign-in mode and instance ID are shown only
  to its own workstation and the administrator.
- `/api/v1/control/revocations` still answers anyone, without email addresses, so that
  installed hooks and edge clients keep seeing revocations and the fleet freeze. An
  enrolled workstation, blocked or not, and the administrator get the full lists.
  Updated clients send their credential where it is safe to.

Open:

- Without a credential the revocation list still names session, agent and instance
  IDs, and revoked users that are not email addresses.
- A client that is not updated misses revocations of users named by email address.
- `/api/v1/grants/consume` accepts anyone who holds the grant token. (Resolved by
  ADR-012: that endpoint is removed; `/oauth2/introspect` needs the gateway or
  administrator token, and a use needs a DPoP proof by the grant's key.)
- Audit notarization and endpoint step-up tokens are signed with keys built into the
  source.

Open and low in value: health and signing keys, the policy bundle and current Cedar
policy, policy sync outside production, Cedar validation, prompt analysis, audit chain
verification, governance simulation, the gateway status and simulation routes, the
endpoint layer, profile and offline classification routes, the dashboard configuration,
and `/api/v1/financial-records`, which serves sample data and echoes identity headers
it does not verify. Enrollment and the device and provider sign-in routes are open by
design and check their own codes.

## Decisions needed from the owner

1. Will every deployment that allows degraded writes have a control plane off the
   developer's machine?
