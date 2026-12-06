# Identity baseline: Phase 0 result, 2026-12-05

Produced by `python scripts/identity_demo.py` against commit `2bf64b1d` (today's code, nothing changed). It is the "before" picture for [the identity bridge plan](IDENTITY_BRIDGE_PLAN.md): each later phase must turn rows to **PREVENTED**, and `--strict` fails CI until they all are.

**Scope.** One workstation, one enrolled proof key, three agents (two Claude Code terminals, one opencode) and one subagent, against a real throwaway control plane and gateway, with the real `bapedge grant present` binary as the signer. The S rows are source checks, not runtime attacks. The probe results cover grants at the gateway; they do not cover the hook and broker paths.

**Totals:** PREVENTED 4, **EXPOSED 9**, NOT BUILT 4, INCONCLUSIVE 1, INFO 1.

| ID | Principle | What was tried | Result | Evidence |
|---|---|---|---|---|
| I1 | P1 | 3 agents on one workstation have 3 distinct identities | **EXPOSED** | 3 agents → 1 actor ID and 1 key. The resource cannot tell them apart. |
| I2 | P1/P3 | One agent presents another's grant | **EXPOSED** | opencode presented Claude terminal-1's grant through `bapedge grant present`: gateway HTTP 200. |
| E1 | P1 | `grant present` refuses callers that are not the agent | **EXPOSED** | The demo script, which is none of the agents, got signed proofs by passing only a grant token. |
| I3 | P3 | Grant presented from another machine's key | PREVENTED | HTTP 403 |
| I4 | P3 | Grant presented as a bearer token | PREVENTED | HTTP 403 |
| I5 | P1 | Identity document signed by a different issuer | PREVENTED | HTTP 403 |
| D1 | P1 | Subagent asks for wider scope than its parent | PREVENTED | Delegation HTTP 403 |
| D2 | P1/P3 | Delegation requires proof of the parent's key | **EXPOSED** | Delegation succeeded with only the parent token string. No key proof. |
| D3 | P1 | Subagent has its own key | **EXPOSED** | The child grant has no `cnf.jkt`: it is not bound to any key. |
| D4 | P1 | Child grant survives revocation of its parent | INCONCLUSIVE | The child grant is **refused by the gateway even before revocation** (HTTP 403), because the gateway rejects grants with no key binding. Probe cannot run until D3 is fixed. |
| D5 | P1 | Child grant carries lineage | INFO | A nested actor chain is present. |
| S1 | P2 | No hardcoded fallback signing secret | **EXPOSED** | `bap-edge/internal/identity/cryptographic_agent.go` |
| S2 | P1 | Agent identity signed with an asymmetric key | **EXPOSED** | Agent SVID is HMAC-signed with a shared local secret. |
| S3 | P1 | Agent private key kept out of a readable file | **EXPOSED** | `principals/<session>.json` holds it as plaintext hex. |
| S4 | P1 | One trust domain and one ID shape | **EXPOSED** | Three hardcoded trust domains: `bap.internal`, `bap.local`, `enterprise.local`. |
| T1 | P5 | Grant and receipt state an assurance level | NOT BUILT | No `assurance` claim. |
| T2 | P5 | Resource can require a minimum assurance | NOT BUILT | No gateway option. |
| T3 | P1 | Instances registered and revocable as a subtree | NOT BUILT | `GET /api/v1/instances` returns 404. |
| T4 | P1 | Identity daemon refuses to sign for another instance | NOT BUILT | No `bapedge identity` command. |

## What this baseline adds beyond the plan

1. **Delegated subagent grants are unusable today.** The gateway requires `cnf.jkt` (ADR-012), but `/api/v1/grants/delegate` still issues child grants without one, so a subagent's grant is refused at the gateway. The ADR lists delegation as migration work "not done yet"; this makes the consequence concrete. Fix it in phase 1 or phase 3: it blocks the whole subagent story.
2. **Delegation is a bearer-token operation (D2).** Anyone who obtains a parent grant string can mint children. This is separate from the shared-key problem and needs its own fix: delegation must require a DPoP proof from the parent's key.
3. **The gateway's existing defenses held (I3 to I5).** Stolen grants, bearer use and a forged issuer are refused. The gap is *who may use the workstation key*, not the gateway's checks.

## How phases turn rows green

| Phase | Rows it should move |
|---|---|
| 1 One issuer, one format | S1, S2, S4. D3 (child grants bound to a key), D2 (delegation requires proof). |
| 2 Instance identity (Linux first) | I1, I2, E1, S3, T1, T4. D4 becomes testable. |
| 3 Subagents | D4, T3. |
| 4 and 5 | T2 once the gateway can require an assurance level; fleet and Windows rows are added to the matrix as they land. |

## After the bridge work (same day)

The same harness, run after phases 1 to 4: **38 rows. PREVENTED 31, EXPOSED 6, NOT BUILT 0, INCONCLUSIVE 0, INFO 1.** Baseline was 19 rows: PREVENTED 4, EXPOSED 9, NOT BUILT 4, INCONCLUSIVE 1, INFO 1.

Added: a refusal of short workstation secrets (S1), key-bound delegated grants with a parent key proof (D2, D3), an instance registry with subtree revoke (T3, D4), an assurance claim with a gateway `--min-assurance` (T1, T2), and an on-host identity service that holds instance keys only in memory and signs only for the caller's own process tree (T4, P1 to P6, N rows).

**Update: the workstation key is gone from grants.** The control plane mints only instance-bound grants, delegation requires an instance-bound parent and a registered child, the gateway rejects a grant with no `instance` claim, and `bapedge grant present` will not sign with the workstation key. The harness was rebuilt on the instance flow: **29 rows, PREVENTED 26, EXPOSED 3 (S2, S3, S4).** The old legacy-mode rows (I1, I2, E1, the legacy D rows) no longer apply because no host-key grant exists to share, present or delegate; R1 to R3 now check that the minting and presenting paths are closed. Instances persist across a control-plane restart.

Rows still not green, and why. **Reconciled 2026-12-06:** an earlier version of this table still listed I1, I2 and E1 as exposed, contradicting the paragraph above. The paragraph is right for grants: the control plane mints only instance-bound grants and `grant present` will not sign with the workstation key, so those rows no longer apply. What remains of the old concern is *local* (broker) authority, not gateway grants; see S2/S3 and the next paragraph.

| Row | Why it is still exposed |
|---|---|
| I1, I2, E1 | Not applicable to gateway grants since the workstation key stopped minting and presenting them. Residual: `proof_key.json` is still readable by the same OS user, and a **local broker ZSP grant** for an agent not launched through `bapedge identity run` is still issued to the legacy per-session principal (`.../workstation/<id>/principal/agent-<client>-<id>`), not to an instance. Closing this needs the legacy local path removed or the key held by the OS (DPAPI/TPM). |
| S2 | The agent SVID is signed with an HMAC local secret. It is a local decision cache, not a trust anchor; the gateway does not rely on it. Replacing it with an asymmetric SVID is not done. |
| S3 | Narrowed 2026-12-06: `principals/<session>.json` holds no private key; the per-session key is derived in memory and older files are scrubbed. The workstation secret it derives from (`zsp/pepper.key`) is still a plaintext file readable by code running as the same user, so same-user compromise is not prevented. The harness row greps only for the stored key, so a green S3 means no more than the first sentence. |
| S4 | **Likely closed by commit `3932d036` (2026-12-06), harness not rerun.** Commit message: one SPIFFE trust domain (`BAP_TRUST_DOMAIN`) for every identity the edge and control plane build. A grep of `bap-edge` Go code on 2026-12-06 finds `bap.local` only in two test fixtures, and `enterprise.local` only in a placeholder email in `internal/mcp/server.go`; the SPIFFE ID there uses `trustdomain.Domain()`. The control plane was not grepped. Receipts on the reviewed workstation show `bap.internal`. Do not mark PREVENTED until `scripts/identity_demo.py --strict` passes. |

Limits worth knowing: assurance is `process`, not `isolated`, because a same-user process can read another's memory. Instance state is stored in the control plane database and survives when the control plane restarts. The Linux process-binding code is built and not yet tested on a real Linux host. PID reuse is a known risk of attributing callers by PID. Fleet attestation against real Kubernetes or a cloud, and KMS-held signing keys, are not done.

## Reproducing it

```powershell
python scripts/identity_demo.py --json identity-results.json
```
It needs Go and the `cryptography` package, builds fresh binaries into `.grant-demo/bin`, and removes its temporary state. A first run may trigger a Windows Firewall prompt for the new executables (127.0.0.1 only). Run it from the repository root. **Limits:** the demo uses development mode and a synthetic enrollment; it does not exercise the hook, MCP, shim or broker layers, and it does not test the Windows or Linux sandboxes.
