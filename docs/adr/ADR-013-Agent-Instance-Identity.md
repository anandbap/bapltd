# ADR-013: Agent instance identity

Date: December 15, 2026

Status: **Accepted and implemented.** This records a decision that was built between
December 5 and December 6, 2026 without its own ADR. It replaces
`IDENTITY_BRIDGE_PLAN.md` (the plan this was built from) and supersedes the identity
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

## Limits

- `process` assurance does not stop a hostile process running as the same OS user from
  injecting into the agent or the identity service. `isolated` and `attested` are not
  issued.
- Process binding is measured on Windows. The Linux implementation has not been
  accepted on a real Linux host.
- These are SPIFFE-format IDs from BAP's own issuer. BAP does not issue standard
  JWT-SVIDs, publish a SPIFFE trust bundle or serve the Workload API, so a third party
  cannot verify them with stock SPIFFE tooling. See
  [ADR-014](ADR-014-SPIRE-As-Upstream-Attestor.md).
- In grants, `act.sub` is still the workstation's SPIFFE ID. The instance ID is in the
  private `urn:bap:claims` claim, so a resource that reads only standard claims sees
  the machine, not the agent.
- The database login CA is classical ECDSA P-256 with a key file.
- Local broker permits are not bound to an instance.

## Evidence

- `scripts/identity_demo.py` (attack matrix) and
  [the measured baseline](../IDENTITY_BASELINE_2026-12-05.md)
- Go tests in `bap-controlplane/internal/instances`, `bap-controlplane/internal/api`,
  `bap-edge/internal/identityd` and `bap-gateway`
