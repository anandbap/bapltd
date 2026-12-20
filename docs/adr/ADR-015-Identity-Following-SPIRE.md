# ADR-015: Identity following SPIRE's rules

Date: December 20, 2026

Status: **Proposed.** Phases 1 and 2 are implemented. Phases 3 to 6 need sign-off.
The table below records BAP as it was before those two phases.

Amends [ADR-013](ADR-013-Agent-Instance-Identity.md) (how callers are identified, how
definitions and hosts are named). Keeps [ADR-014](ADR-014-SPIRE-As-Upstream-Attestor.md):
SPIRE is evidence for fleet workloads and does not run on developer laptops.

## What SPIRE does

| Rule | Mechanism |
|---|---|
| The caller never names itself | The server holds registration entries: SPIFFE ID, parent ID, selectors. The workload sends no credential and no name |
| A node is proven, then named from the proof | A node attestor verifies evidence (TPM, cloud document, join token, certificate) and builds the agent ID. `x509pop` and `tpm_devid` use the certificate's fingerprint |
| A process is identified by the kernel | Unix socket peer credentials, or the named pipe client PID |
| A PID is pinned, not remembered | Linux: `SO_PEERPIDFD`, else an open `/proc/<pid>` plus start time. Windows: an open process handle. Rechecked with the owner before use |
| Credentials are short lived | SVIDs are issued and rotated automatically |
| Delegation is total trust | The Delegated Identity API lets a listed delegate obtain identities for others, and can impersonate any of them |
| IDs are stable names | Many processes may hold the same SPIFFE ID. Paths are `[a-zA-Z0-9.-_]`, with no percent-encoding |

SPIRE has no notion of an agent, a session or a subagent, and its Unix and Windows
attestors select on user, path and binary hash. BAP's script fingerprint and process
containment are more than that. So adopt the rules, not the software.

## BAP against those rules

| Rule | BAP today | Gap |
|---|---|---|
| Caller never names itself | `definition` comes from whoever runs `identity run`. Admin approval of a fingerprint exists but is **off by default** | Grant rules key on a self-chosen type |
| Node named from proof | Local: hash of hostname and the `USERNAME` variable. Server: hash of hostname and email | Two names, both guessable; any process can set `USERNAME` |
| PID pinned | Was a bare number | **Fixed in phase 1** |
| Kernel identifies caller | Loopback TCP by default; unix socket only for boxed agents | Weaker than a socket peer credential. On Linux, a shared socket is now refused (phase 1) |
| Short-lived credentials | SVIDs live 5 minutes | Instance records have no expiry. Only administrator actions end one; an agent exiting does not |
| Selector registration | `--workload` rules give every process matching a binary one cached instance | It looks like a single run (`i-<random>`, one key, the first caller's PID) but is shared, with no liveness check. A rule on an interpreter matches every script |
| Stable, valid IDs | Segments are percent-encoded; control-plane principals contain `:` | Not valid SPIFFE IDs |
| Hook sessions | Key derived from a local secret and a caller-supplied session ID | A label, as ADR-013 says, but receipts show it in SPIFFE form |

## Identity by entity, as it should be

| Entity | Identity | Stable | Proof |
|---|---|---|---|
| Machine and user | `spiffe://<td>/host/<key fingerprint>` | Across restarts, renames and logins | Enrolled key, TPM-held when available |
| Agent definition | Name in an admin's registration entry | Yes | Selectors: program or script hash, user, container |
| Running agent | `…/host/<h>/agent/<d>/i-<random>` with its own key | One launch | Pinned process plus containment |
| Spawned subagent | Child instance with its own key | One launch | Parent's proof |
| In-process subagent | **None.** An attribute on the parent's records | | It shares the parent's process, so nothing can attest it |
| Child process | None | | Refused |
| Hook session | An attribution label, not an identity | One session | None |

One deliberate difference from SPIRE: the running instance stays in the ID. BAP revokes and
audits single runs, which a shared workload ID cannot express.

## Phases

1. **Pin processes (done).** The service records each agent's start time and rechecks it
   when attributing, so a reused PID ends the instance. A unix-socket connection is pinned
   when it opens, and the caller is rechecked after attribution. On Windows a "parent"
   younger than its child is refused. On Linux a connection held by two processes is
   refused. Run and tested on Windows only; Linux and macOS were compiled and vetted, and
   the macOS start-time read has never run.
2. **Close the shared-identity hole (done).** `--workload` rules refuse interpreters and give
   each process its own instance. When an agent exits, the service ends its instance on the
   control plane (`/api/v1/instances/end`, proven with the instance's key) and its grants
   are revoked; a parent waits for a running subagent. No expiry was added: the key lives
   only in the service, and every control-plane route that acts for an instance requires a
   proof from that key, so a record it never ends cannot be used. Run on Windows only.
3. **Server-assigned definitions.** Turn the approval list into registration entries
   (selectors to definition) and require them by default. `identity run` asks for no name,
   or its name must match the entry.
4. **One node identity.** Derive it from the enrolled key. Keep old workstation IDs as
   aliases so audit history still joins.
5. **Sockets everywhere.** Move local callers from loopback TCP to unix sockets on all three
   systems, holding a pidfd or process handle per connection. On macOS, evaluate the peer
   audit token.
6. **Honest names.** Stop printing hook-session principals as SPIFFE IDs, restrict segments
   to the SPIFFE character set, and record the harness's subagent ID as an attribute.

Phases 3, 4 and 6 change IDs or what operators must configure.

## Subagent IDs from harnesses (for phase 6)

| Harness | In hook input | Confidence |
|---|---|---|
| Claude Code | `agent_id`, `agent_type` inside a subagent | Documented |
| GitHub Copilot CLI | `agentId`/`agent_id`, `agentType`, `parentAgentId` in subagent hooks | Documented generally, not for `preToolUse` by name |
| Codex CLI | None on `PreToolUse`; subagents use the parent's session ID | Documented |

These are the harness's own claim, so they label audit records and never widen access. A
policy that restricts by subagent would fail open when the field is missing.

## Known limits after phase 1

- macOS start times are whole seconds, and reading one runs `ps` once per live instance on
  each request.
- On Linux, a connection briefly shared while a program forks is refused and must be retried.
- Processes of one user can read each other's memory. The ceiling stays `process` until
  agents are boxed away from the service's key.

## Sources

SPIRE concepts and registration pages on spiffe.io; the SPIFFE-ID, X509-SVID and Workload
API standards; SPIRE's `unix`, `windows`, `tpm_devid` and `x509pop` plugin references,
`spire_agent.md`, and `pkg/common/peertracker` (Linux and Windows trackers). The
join-token page was not found, and the Delegated Identity section was read only as a
summary.
