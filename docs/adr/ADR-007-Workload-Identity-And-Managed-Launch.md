# ADR-007: Workload identity and managed launch

Date: November 27, 2026

Status: **Partly superseded by [ADR-013](ADR-013-Agent-Instance-Identity.md)**, which implements per-instance identity at `process` assurance with a same-user identity service. Still proposed and not implemented from this ADR: the launcher service under its own account, per-instance AppContainer SID, hardware-held keys and signed launch Facts. The Context section describes the code as of November 27, 2026 and is no longer current. Ticket: BAP-1501.

## Context

BAP enrolls workstations and issues bounded grants, but cannot show that a specific running agent exercised one. Reviewed in source on this date:

- Remote grants are HMAC-signed bearer tokens ([grants.go](../../bap-controlplane/internal/authz/grants.go)). No key is bound to them.
- The control plane accepts a reported binary hash and session ID. Neither proves which process is calling.
- `IssueSVID` returned a placeholder certificate string with no key pair (removed December 15, 2026).
- The [AppContainer runner](../../bap-edge/cmd/boundary_appcontainer.go) names its profile after the workspace, so two runs in one workspace share a SID.
- The [AppContainer launch](../../bap-edge/internal/appcontainer/appcontainer_windows.go) used no Job Object and terminated only the direct process on timeout. This was fixed after the spike below.

## Identities

Each is distinct and none implies another.

| Identity | Meaning | Established by |
|---|---|---|
| Delegator | Human or service on whose behalf work runs | Verified identity provider login or service credential |
| Agent definition | Approved agent, version and executable hashes | Registry entry with an approver |
| Host | Enrolled machine | Existing enrollment. Reporting purpose only |
| Instance | One launched process tree | Launcher attestation over a fresh issuer nonce, plus a per-instance key |
| Resource | Protected backend and operation | Backend trust configuration naming the gateway and issuer |

## Decisions

1. **Issuer.** The control plane is the only issuer of workload credentials. It signs them with an asymmetric key, so verifiers hold no signing secret. The shared HMAC secret is not used on the managed path.
2. **Key custody.** A launcher service running under its own service account creates and holds each instance key, TPM-backed where available. Keys held under the agent's user account are not acceptable: another process of that user could use them even if they cannot be exported.
3. **Key use.** The service signs only for a caller it identifies as a member of that instance: a per-instance AppContainer SID together with membership of the instance's Job Object. The workspace-derived profile name must be replaced.
4. **Launch order.** Create the instance suspended, apply containment and the Job Object, attest, obtain the credential, then resume. Any failure terminates the instance.
5. **Roots and rotation.** Issuer public keys and the launcher service key are pinned at enrollment. Rotation publishes the new key alongside the old for one maximum credential lifetime.
6. **Lifetimes.** Proposed: attestation nonce 60 seconds and single use; workload credential 5 minutes; revocation status no older than 30 seconds for a protected write. BAP-1508 measures and confirms these.
7. **Revocation.** Stopping, expiring or revoking an instance blocks new grants and renewal. A terminated instance ID is never reused.
8. **Portability.** Platforms implement the [provider contract](../../bap-edge/internal/managed/contract.go). `CheckProfile` refuses the managed path unless every required capability has a qualification record.

## What the launcher presents

The launcher sends `Facts` (instance, host, definition and version, executable hash, containment profile digest, instance public key, issuer nonce, observation time) signed with the launcher service key. The issuer accepts them only if all of these hold:

- the signature verifies against the key pinned for that host;
- the nonce was issued to that host, is unused and is unexpired;
- the definition, version and executable hash are approved;
- the profile digest matches one qualified for the requested operations;
- the host, definition and delegator are active.

## Failures

| Failure | Effect |
|---|---|
| Capability missing or unqualified | No managed launch |
| Containment profile cannot be applied in full | No managed launch |
| Key creation or attestation fails | Instance terminated |
| Nonce stale or reused, hash or profile unapproved | No credential |
| Identity revoked, expired or terminated | No new grant, no renewal |
| Issuer unreachable | No new credential or grant; existing ones expire |
| Revocation status older than the limit | No protected write |

## Threat model

| Threat | Intended control | Qualified by |
|---|---|---|
| Separate unprivileged process, same Windows user, requests a credential | Service identifies caller membership | BAP-1507 E2E-02 |
| Same process asks the service to sign for another instance | Per-instance SID and Job Object check on every signing call | E2E-02 |
| Copied session label or workstation credential | Neither confers managed authority | E2E-02 |
| Copied grant | Proof of possession at the resource | E2E-03 |
| Stale or revoked identity | Short lifetimes and freshness limit | E2E-06 |
| Agent bypasses the gateway | Backend accepts writes only from the enforcement path | E2E-05 |

**Boundary.** An administrator, SYSTEM, a kernel driver or a compromised issuer can defeat these controls. This design makes no claim against them. Resisting a privileged host needs separate qualification, for example hardware attestation or remote execution.

**Not covered.** An agent may misuse authority it legitimately holds. Intent narrowing limits the effect; it cannot show the action was wise.

## Product entry points today

None provides the assurance above.

| Entry point | Current role |
|---|---|
| Native hooks, plugins, instruction files | Local policy decisions the client must invoke and honor; reporting |
| `bapedge exec`, `bapsh` | Local enforcement for commands routed through them |
| `bap run` | Contained execution of one command; no instance identity |
| MCP, SDK | Covers only calls made through them |
| Gateway | Verifies bearer grants at the resource; no instance proof |

Managed launch will be a new, explicit path. Adding it must not change what the paths above are said to guarantee.

## Open questions

1. May the pilot require a service installed with administrator rights? Current containment needs none; decision 2 does.
2. Which identity provider verifies delegators for the pilot?
3. Which Windows builds are in the first matrix, and is a TPM required?
4. Can the first agent run a session inside an AppContainer? Partly answered, see
   below.

Owner direction on November 27, 2026: assume no administrator rights, so the
answer to question 1 is no on those machines. Bash is also required, which the
current container cannot run. See
[ADR-010](ADR-010-Windows-Containment-Provider.md#owner-direction-november-27-2026).

## Containment spike

Run on November 27, 2026, Windows build 26300, with
[the probe](../../scripts/spikes/appcontainer_agent_probe.ps1) and an installed
`bapedge` built from commit `b0abcffd`. Copies of each launched program ran from
a temporary folder.

| Observed inside `bap run` | Result |
|---|---|
| Claude Code 2.1.330 `--version` and `--help` | Ran |
| Command shell, and reading a workspace file | Ran |
| Reading a file in a temporary folder outside the workspace | Access denied |
| `git --version` and PowerShell, started by the contained shell | Ran |

A [later spike](ADR-009-Contained-Agent-Sign-In.md#spike-stand-in-gateway) ran
non-interactive turns against a fake model. In this container the agent refused
to write workspace files and its Bash and PowerShell tools failed, while the same
steps worked uncontained. Open question 4 is not answered yes.

**Not shown by this spike:** an agent session. Sign-in, network use, writing agent settings,
interactive input, tool use by the agent and runs longer than 30 seconds were not
tested. Launching a program installed under `Program Files` directly was not
tested.

**Blockers found in source:** the runner stopped a process after 30 seconds and
had no Job Object; credential-named variables are refused and nothing supplies a
credential on the agent's behalf; the profile is per workspace.

**Fixed afterward:** there is no implicit time limit (`bap run --timeout` sets
one), and the process tree shares a Job Object that is closed on exit, timeout or
death of the caller.
[Windows tests](../../bap-edge/internal/appcontainer/lifecycle_windows_test.go)
for a 32-second run and for child cleanup after timeout and after exit passed on
the same machine. Death of the caller is not tested. Sign-in and the per-workspace
profile remain open. Sign-in is proposed in
[ADR-009](ADR-009-Contained-Agent-Sign-In.md).
