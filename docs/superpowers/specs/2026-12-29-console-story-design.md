# One console that tells the BAP story

Date: 2026-12-29. Status: for review. No code has been changed.

Lines marked **(my call)** were not decided by the owner. Check those.

## Intent

A security lead opens BAP, picks any governed agent action, and understands within 30 seconds who performed it,
what authorized it, where it was enforced, what happened, and whether the evidence can be trusted. The console is
for daily operation, not only for showing a scorecard.

## The story

### Six steps: how BAP works

Shown on Home, each with a count and what is missing.

| # | Step | BAP today (from code, not run) |
|---|---|---|
| 1 | Find every agent and know where it runs | Partly: finds agents and MCP setups on enrolled machines only, and says so |
| 2 | Every agent gets its own identity | Partly: agents started through BAP do; hook-only sessions have a label |
| 3 | Every task states its intent | Not built: a task can be attested, but nothing requires it |
| 4 | Policy allows or denies | Partly: default deny is on for new production installs, off for existing and development ones |
| 5 | A grant follows | Built: key-bound, single use. Default lifetime is 30 minutes if unused |
| 6 | Every call is checked, and every action is logged to SIEM | Partly: the gateway checks API calls and the runtime broker checks commands. **SIEM is not connected** |

SIEM records what happened; it does not enforce. Its delivery health is shown separately. Local permits,
delegated API requests and autonomous agents pass through these steps differently, and the console shows each
flow as it is.

### Six questions: what happened on one call

| Question | What answers it |
|---|---|
| Who acted? | Person, agent definition, running instance and assurance level (today at most `process`) |
| On whose behalf? | A delegating person, an autonomous mandate, or "unknown" |
| What was it allowed to do? | Action, resource, constraints, policy version, grant lifetime and uses |
| Who authorized it? | Three separate lines: the policy decision, who wrote the rule, and the human approver if any |
| What did it actually do? | Requested action, enforcement decision, and the resource's answer |
| Can we prove it and stop it? | Log integrity, matching record at the resource, SIEM delivery, **Revoke** |

A question with no evidence says so. An approval is not proof the action ran. A status code seen by the gateway
is the resource's answer, not independent verification.

### Two rules

- **Intent is never authority.** A stated intent can narrow or explain a request, never permit it. It is shown
  as "stated by the agent". Today no grant decision reads it.
- **An autonomous agent never uses a human identity.** It has its own identity and a named accountable owner.
  Not met today: there is no autonomous identity, and machines are enrolled under a person. Needs its own design.

## Goals

- Every call opens into one panel that answers the six questions.
- A Security Assurance page shows requirements, verification runs and evidence.
- One row per call, with every underlying event kept and readable: issue, refusal, use, replay, revocation,
  including events that never reached a resource.
- Home shows what needs a person, refusals, coverage and the six steps.
- One console, **v4** at `/dashboard/v4/`, built apart from v3. v3 stays unchanged and stays the default until v4
  has its screens; removing v3 and `/agents` is decided then. The retired v1 name is not reused.
- One identifier for each resource, used by rules, grants, gateway and log, from the first step.
- Prompts and sensitive content are redacted by default. Revealing them needs its own permission, is enforced by
  the API, and is recorded.
- **Revoke** says what it stops: this grant, this running agent and its children, or every instance of an agent
  definition.

## Not in scope

A CIO productivity dashboard, a trust graph, a visual policy editor and tenants. New enforcement (required
intent, autonomous identity, approval for API calls, LLM gateway, document-level access) gets its own designs.

## Not goals

- Marking a requirement met because a file says so, or because one event succeeded.
- Claiming that a refused action had no effect. BAP does not verify that.

## Approaches

| Option | What you get | Cost | Verdict |
|---|---|---|---|
| Fix the existing pages only | Quick | Two consoles and overlapping menus remain | Rejected |
| **One console, built around the call and its evidence** | The story is visible; reuses the APIs | A new page beside v3 until it is complete | **Chosen** |
| Three-product console | Matches product names | About 18 menu items; several screens without data | Rejected |

Identity, Grant and Runtime stay as product boundaries, not menu items.

## Navigation

```
Home                 needs you, refusals, coverage, the six steps
Security Assurance   requirements, verification runs, evidence
Activity             calls (default), sessions, security and admin events
Agents               registry, instances, machines, discovery
Resources            APIs, databases, MCP servers, credential providers
Access               grants, delegation, requests, approvals, revocation
Policies             rules, roles, simulation, versions
Settings             enrollment, trust providers, passkeys, SIEM, platform
```

## Screens

### Activity

A call is a command or tool use on a workstation, or an API request through the gateway.

```
14:02:11  orders-agent i-7f3  GET /orders/1001          Allowed
14:02:40  orders-agent i-7f3  POST /orders/1001/refund  Refused: no rule
14:03:05  claude (developer)  git push                  Approved by passkey
```

Filters: outcome, agent, person, resource, session.

### Call detail

```
POST /orders/1001/refund                          REFUSED
 Who acted       orders agent · instance i-7f3 · assurance: process
 On behalf of    developer, delegated through orchestrator i-2aa
 Allowed to      nothing: no rule allows orders.refund
 Authorized by   policy: deny · rule: none · approver: none
 Did             refused at grant request; not sent to the resource
 Prove / stop    log chain checked · SIEM: not connected · [Revoke agent]
 Intent          "refund order 1001" (stated by the agent, not authority)
 Prompt          hidden [Reveal]
```

A hook-only session shows "session label only" under "Who acted".

### Security Assurance

The scorecard is one view. A requirement set is a configuration file, so another customer's list needs no code
change. Each requirement has named checks, and three things come from three places:

| What | Source |
|---|---|
| Definition and its checks | Version-controlled file |
| Implemented | Capability list shipped with the release |
| Verified | Results of verification runs and the events they produced |

States shown: **in source**, **test passed**, **verified on this deployment**, **not covered**. A requirement is
"verified" only when all its checks passed here; otherwise "partly verified" with the failing or missing checks.
Each result carries its date and release, and goes stale after an upgrade **(my call)**.

## Where BAP stands

From reading code and documents. Nothing was run, so nothing is verified.

| # | Requirement | State | Gap |
|---|---|---|---|
| R1 | Own identity per agent | Partial | Hook-only sessions have no verified instance |
| R2 | No standing access | Partial | A standing rule makes an agent eligible; access is a grant. Grants are not tied to a task or schedule |
| R3 | Short-lived credentials | Partial | Single use, but the default lifetime is 30 minutes |
| R4 | Stolen tokens useless | Partial | Key-bound and single use; the same OS user can reach the key |
| R5 | Per record, every call, live facts | Partial | A URL can name a record; bodies and backend data are not judged |
| R6 | Human approval of the exact action, once | Partial | Passkey code covers workstation commands, not API calls |
| R7 | No bypass | Unverified | Direct paths to each resource have not been tested |
| R8 | Fast revocation, measured | Partial | No timing; outstanding grants and open sessions not measured |
| R9 | One ID in both logs | Partial | Gateway sends the grant ID; the resource must log it. It links records, it does not prove execution |
| R10 | No stored secrets in agents | Partial | Gateway holds API tokens; other secrets on the machine and the model key are not covered |
| R11 | Same controls on every runtime | Partial | Rules, Cedar and permission policy are separate |
| R12 | LLM gateway accepts the agent token | Missing | Only a stand-in model gateway |
| R13 | Delegation narrows, at most 3 hops | Partial | Nesting limit fixed at 8; check expiry and use budget narrow too |
| R14 | RAG respects the user's access | Missing | The person is not passed on, and retrieval must enforce it |

Evidence: [ADR-013](../../adr/ADR-013-Agent-Instance-Identity.md), [AGENT_API_ACCESS](../../AGENT_API_ACCESS.md),
[identity and grant status](../../qualification/identity-grant-status.md), `bap-gateway/main.go` (verified headers),
`bap-controlplane/internal/instances/registry.go` (`MaxDepth`), `bap-controlplane/cmd/server/main.go` (`-ttl`).

## Verification runs

A new script, `scripts/scorecard_demo.py` **(my call)**, built on `scripts/codex_api_demo.py`, runs a control
plane, gateway, test API and agents, and performs positive and negative checks: allowed call, refused call,
copied grant without the key, replayed grant, direct call to the API, delegated call, revocation with timing.
It records each result. A person runs it.

## SIEM

The export endpoint returns nothing today, because nothing feeds it. Connecting it means delivery with
acknowledgment where the receiver supports it, retry, buffering, deduplication, visible failures, and no
sensitive content.

## Order of work

| Phase | Deliverable | Done when |
|---|---|---|
| 0 | List of today's screens and APIs, each with its new place | Nothing useful is dropped by accident |
| 1 | One call record: identity, grant, policy, resource and enforcement events linked by stable IDs | A call can be read from one query |
| 2 | Activity and call detail | Six questions answered from real events, unknowns shown; reveal is permitted and recorded |
| 3 | Security Assurance and verification runs, with the 3-hop limit, resource-side grant ID and revocation timing | Repeatable checks fill the page |
| 4 | The rest of v4 and Home | v4 has every useful screen, today's roles still enforced |
| 5 | Resources, grant and delegation views | Credential custody and grant life are visible |
| 6 | Operational health and audit export | |

SIEM runs alongside, starting once phase 1 fixes the event shape. Grant lifetime (R3) is a setting and can change
at any time. Separate designs: required task intent with task-bound access, autonomous identity, approval for API
calls, LLM gateway, document-level access.

## Left to the builder

Which call fields already exist and which the APIs must add; layout and styling; how filters are encoded.
