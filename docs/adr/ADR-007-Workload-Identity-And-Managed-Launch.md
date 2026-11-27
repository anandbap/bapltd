# ADR-007: Workload identity and managed launch

Date: November 27, 2026

Status: **Proposed.** Not implemented. The decisions below need owner approval before BAP-1502 and BAP-1503 build on them. Ticket: BAP-1501.

## Context

BAP enrolls workstations and issues bounded grants, but cannot show that a specific running agent exercised one. Reviewed in source on this date:

- Remote grants are HMAC-signed bearer tokens ([grants.go](../../bap-controlplane/internal/authz/grants.go)). No key is bound to them.
- The control plane accepts a reported binary hash and session ID. Neither proves which process is calling.
- [IssueSVID](../../bap-controlplane/internal/attestation/spiffe.go) returns a placeholder certificate string with no key pair.
- The [AppContainer runner](../../bap-edge/cmd/boundary_appcontainer.go) names its profile after the workspace, so two runs in one workspace share a SID.
- The [AppContainer launch](../../bap-edge/internal/appcontainer/appcontainer_windows.go) uses no Job Object; on timeout it terminates the direct process only.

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
4. Can the first agent run inside an AppContainer at all? This needs a spike before BAP-1503.
