# Execution and containment model

Reviewed against the working tree on 2026-11-14. [Architecture](../ARCHITECTURE.md) defines the current scope and evidence labels. This document describes separate execution paths; it does not promise that the broker is the sole executor on a workstation.

## Path contracts

| Path | Decision | Executor | Boundary |
|---|---|---|---|
| Decision-only native hook | BAP returns a verdict in the supported client envelope | Agent host executes its original tool | Client must invoke/honor the hook; no execution containment is established by the verdict |
| Supported command rewrite | Adapter changes the host command to invoke BAP | Broker executes the rewritten command | Depends on the client's actual rewrite contract and configuration |
| `bap exec` | Local command classification, task-grant and policy checks | Legacy sandbox child | Parser limits and OS-specific containment apply |
| `bapsh` / `bap exec --shell bapsh` | AST-level interception, invariant checks, ZSP grant evaluation | In-process pure Go AST interpreter (`mvdan.cc/sh/v3`) | Shell-independent in-memory interpreter; blocks credential and BAP authority access before process dispatch |
| `bap run` | Profile/provider validation | Native provider launches executable and argv | Independent provider path; not an alias for the legacy shell broker |
| MCP | Each BAP tool checks its supported operation | That tool's implementation | Do not assume every file tool traverses the same shell sandbox |
| SDK/shim | Wrapper forwards supported operations | The invoked broker/tool | Only forwarded calls are covered |
| Gateway | Derives protected action/resource and verifies bounded grant | Configured backend | Independent resource-side enforcement, not local process containment |

Encoded command handoff reduces quoting loss; it does not eliminate shell interpretation or prove exactly-once execution. A correct rewrite should avoid executing both the original and replacement command, but each supported native client needs that acceptance test. A preflight denial cannot establish that no other operation on the machine had side effects.

## Legacy broker

Relevant source: [exec command](../bap-edge/cmd/exec.go), [authorization](../bap-edge/internal/authz/), [sandbox](../bap-edge/internal/sandbox/).

The broker classifies commands/effects and applies local policy and applicable grant checks before launch. Signed read exemptions and approved effects can remove the task-grant requirement for specified operations. Audit/shadow mode is not enforcement acceptance; see below.

### Shadow (audit) mode

A person turns it on with `bapedge config set --mode audit` (or `shadow`). The aim is to observe agents working exactly as they would under enforcement:

- Each operation takes the same route. A grant is requested and consumed as usual, the policy decision is made, and the hook wraps commands for the broker as it does when enforcing.
- What enforcement would stop is recorded as `shadow_deny` with its verdict (denied by policy, held for human approval with the requested actions and resources, or refused), and then runs.
- No approval request is raised. The would-be request is in the audit record, not the approval inbox.
- Neither the agent nor the person using it is told. Session instructions are those of enforcement, and each answer is an ordinary allow with no warning, mode or audit result.

`bapsh`, the native tool checks, the plugin adapter, the MCP broker and the Claude hook follow the same mode. The gateway and control plane keep enforcing: the mode is a workstation setting.

#### Playing back the decisions

The session review (`bap review`, or `review_session.ps1`) shows two columns for each action: **POLICY**, what was decided (`ALLOW` or `DENY`), and **FINAL**, what happened. An operation audit mode let run reads `DENY` then `ALLOW`, with the verdict as its reason, and the session is marked `[AUDIT]`. The summary counts them as `denied_but_allowed_count`. The control plane's session call summary reports the same `policy_decision`.

Nothing is refused. Audit mode only observes: the final verdict on the workstation is always allow. That includes what enforcement always refuses, which is recorded as `shadow_deny` and then runs:

- credential access and canary tokens
- changes to BAP policy, configuration, hooks, binaries and authority state
- human-only `bap` commands, switching the mode and stopping BAP processes
- searches or changes reaching the filesystem root
- revoked sessions, the kill switch and quarantined egress (the hook neither blocks the session nor terminates the agent)
- policy that cannot be bootstrapped, loaded or evaluated

Under enforcement every item above is still refused, and agents cannot switch the mode.

A locked managed config fixes the mode: environment variables, project files and `--mode` do not change it.

Audit mode exists in every build by default. Build with `-tags unlinkaudit` (`update_binaries.ps1 -UnlinkAudit`) to compile it out of `bapedge` and the hook: such a binary treats `audit` and `shadow` as `enforce`. `bapedge version --json` reports `audit_mode`. A workstation in audit mode has no local enforcement, so use a linked build only where that is acceptable.

Windows uses restricted-token and Job Object mechanisms. These reduce privileges and manage child lifetime, but do not establish a comprehensive filesystem allowlist or host-wide network denial. Linux configures namespaces; it does not thereby mount a workspace-only filesystem. The macOS legacy path configures a process group rather than a file/network sandbox.

Command classification remains a security-sensitive implementation with false-positive and evasion risks. Native file callbacks are separate from shell effects. Setting PATH, installing a plugin or following an instruction file does not globally force every operation through the broker.

## Native runner

Relevant source: [runner](../bap-edge/cmd/boundary.go), [capability providers](../bap-edge/internal/capability/providers.go), [AppContainer](../bap-edge/internal/appcontainer/).

The native path selects Windows AppContainer, Linux bubblewrap or macOS `sandbox-exec`. Missing selected providers cause refusal rather than an intentional unsandboxed fallback. Provider availability and host configuration still matter.

On Windows the contained process and its descendants share a Job Object and are terminated when the first process exits, when an optional `--timeout` passes, or when the runner closes. Windows boundary tests exercise workspace writes, refusal of an outside file and network restrictions with proxy/relay access. That evidence does not establish every developer tool, complete credential isolation inside a writable workspace, or an entire agent session under containment. ACL changes on the workspace require lifecycle handling.

Linux provider rendering and relay plumbing are implemented; native escape acceptance remains pending. Seatbelt (native execution unverified) profiles exist for macOS; rendering or cross-compilation is not a native execution result. Landlock (not implemented) is not a fallback on hardened Linux hosts.

## Capability authority

[The capability converter](../bap-edge/internal/capability/grants.go) accepts an already verified TaskGrant and produces effect-level capabilities. It does not verify every signature/session binding itself, consume a use or install OS permissions.

The converter's Set and the runner's Profile intentionally remain distinct. The Profile can grant workspace read/write access; automatically translating a read-only Set into it would widen authority. Active Set-to-runner binding, comprehensive credential masking and broker-side credential injection remain incomplete. See [CAPABILITY_MODEL.md](CAPABILITY_MODEL.md).

## Managed launch (proposed)

None of the paths above establishes the identity of a running agent instance. [ADR-007](adr/ADR-007-Workload-Identity-And-Managed-Launch.md) proposes a separate managed path and a [provider contract](../bap-edge/internal/managed/contract.go) that fails closed on unqualified capabilities. No provider implements it. The [issuer and resource libraries](adr/ADR-008-Managed-Grants-And-Resource-Consumption.md) that such a launch would use are not connected to any path above.

## Revocation, process lifetime and evidence

A cached kill switch blocks subsequent protected decisions. Ending or freezing an already-running workload needs the appropriate running watcher/provider and a process association. Do not equate policy receipt with universal process termination.

A broker exit status is evidence for that brokered process. A gateway authorization is evidence of admission at the gateway. Neither alone proves a business operation completed or all resulting effects were observed. Unknown results require reconciliation rather than an assumed success.

Hook/MCP callbacks, temporary human approval delivery, sandbox profiles, canonical operation identity and remote grant consumption have different scopes. Do not close one story merely because another path passed a unit test.
