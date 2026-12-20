# ADR-013: Agent instance identity

Date: December 15, 2026

Status: **Accepted and implemented.** This records a decision that was built between
December 5 and December 6, 2026 without its own ADR. It supersedes the identity
parts of [ADR-005](ADR-005-Unified-Workstation-Registration-And-Session-SVIDs.md) and
[ADR-007](ADR-007-Workload-Identity-And-Managed-Launch.md).

## Context

A SPIFFE ID is a string. Early BAP built that string from a workstation ID and a
session ID, which names an agent but proves nothing: any process that knows the string
can write it. Grants were bound to the workstation key, so every agent on a laptop
shared one proof key.

## Decision

The unit of identity is an **instance**: one running agent process tree. An instance ID
is issued by the control plane and is bound to a key that only that instance can use.

1. **The control plane mints the ID.**
   `spiffe://<trust-domain>/host/<host>/agent/<definition>/i-<random>`, in
   `bap-controlplane/internal/instances/registry.go`. A caller cannot choose it.
2. **Registration needs two proofs**: the enrolled host credential, and a DPoP proof
   signed by the new instance key. A subagent also needs a proof from its parent's key.
3. **The private key stays in the identity service** (`bapedge identity serve`,
   `bap-edge/internal/identityd`). The service identifies its caller from the OS
   (loopback socket owner, then process tree) and serves only callers running as its
   own user.
   **Children do not share the identity.** The service answers only the instance's first
   process, or `bapedge` started directly by it. A script or shell the agent launches is
   still attributed to the instance, but is refused.
4. **Grants are bound to the instance.** `cnf.jkt` is the instance key and
   `urn:bap:claims` carries the instance ID, parent and assurance. The workstation key
   no longer mints or presents grants, and the gateway refuses a grant that names no
   instance (`bap-gateway/grantverify.go`).
5. **Database login certificates carry the instance ID as their X.509 URI SAN**, and
   `dbproxy` reads the instance from that SAN.
6. **Revocation is by subtree.** Revoking an instance revokes its descendants.
7. **Assurance is assigned, not claimed.** The control plane caps what a registration
   can claim (`instances.Cap`). Today the ceiling is `process`.
8. **One trust domain per deployment**, set with `BAP_TRUST_DOMAIN`.

## What is identity and what is still a label

| String | Proves anything? |
|---|---|
| `spiffe://<td>/host/<h>/agent/<d>/i-<id>` in a verified grant or DB certificate | Yes: issued by the control plane and bound to a key |
| `spiffe://<td>/workstation/<id>/session/<sid>` (ADR-005) | No. A session name |
| `spiffe://<td>/workstation/<id>/principal/...` on local broker receipts | No. Local attribution for a permit, which never leaves the machine |
| `spiffe://bap.local/agent/<client>` | No. A type label used when nothing better is known |

## Scope

- The current assurance level is `process`.
- These are SPIFFE-format IDs from BAP's own issuer. Interoperating with stock SPIFFE
  tooling is covered by [ADR-014](ADR-014-SPIRE-As-Upstream-Attestor.md).

## Keeping an instance's processes together

Attribution is only as good as the answer to "which instance is this process part of", so
`identity run` does three things on each supported platform:

| | Windows | Linux |
|---|---|---|
| The agent executes nothing until it is registered | Root process created suspended | Root process is `bapedge` waiting on a pipe; it execs the agent in the same PID on release |
| A descendant that orphans itself stays in the instance | Job object | `bapedge identity run` is a child subreaper, so orphans re-parent to it; it is recorded by PID and start time |
| The end of the agent | Processes left behind are attributed to the ended instance and refused | `identity run` stops processes left behind before it exits |

On Linux kernels that support it, the agent is also placed in a Landlock domain. Linux 6.12 or
later is recommended.

cgroups were considered for Linux and not used: an unprivileged user often has no delegated
cgroup (WSL, containers, CI), and registration fails closed, so agents would not start there.

## Direction: MCP as the interface, the sandbox as the enforcement

`bapedge identity mcp` gives an agent BAP-mediated API calls without per-agent hooks. The same
shape extends to escalated commands (a `bap_exec` tool). Offering a tool does not restrict
anything by itself: this is an enforcement point only when the agent's native shell and network
access are restricted by the OS or by the agent's own sandbox. `bap_exec` is not implemented.

## Evidence

- `scripts/identity_linux_check.py` (Linux, real processes, runs in CI)
- `scripts/codex_api_demo.py` (agent to protected API, end to end)
- `scripts/identity_demo.py`
- Go tests in `bap-controlplane/internal/instances`, `bap-controlplane/internal/api`,
  `bap-edge/internal/identityd` and `bap-gateway`
