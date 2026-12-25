# ADR-014: SPIRE as an upstream attestor for fleet workloads

Date: December 15, 2026

Status: **Proposed.** Option A is implemented (see
[the guide](../admin-and-workload-identity.md#spire-attested-instances)); the acceptance run on a real
cluster is still open. Builds on
[ADR-013](ADR-013-Agent-Instance-Identity.md).

## Context

BAP already issues per-instance identity (ADR-013). What it cannot do is establish,
without a human typing an enrollment code, that a pod or VM is the workload it says it
is. Its assurance ceiling is `process` for that reason. SPIRE solves this part: node
and workload attestation on Kubernetes, cloud VMs and Linux hosts.

## Decision

Use SPIRE as **evidence at registration time**. Do not replace BAP's issuer, instance
IDs or grants with it.

1. A workload fetches a JWT-SVID from the SPIRE Workload API with an audience naming
   the BAP control plane, and presents it when registering its instance key.
2. The control plane verifies the SVID against a configured trust bundle, maps the
   SPIRE ID to an allowed agent definition by explicit policy, and binds the SVID to
   the instance key in the same registration (the DPoP proof stays required).
3. `attested` assurance is derived **inside `Register` from that verified evidence**.
   It is never taken from the request, and `instances.Cap` is not raised for
   unattested registrations.
4. The issued instance ID keeps BAP's grammar. The SPIRE ID and trust domain are
   recorded as provenance. Gateways and resources keep verifying BAP grants and need
   no SPIFFE dependency.
5. The SVID is checked once. Instance lifetime, grants and revocation remain BAP's.

## Open decision: how a pod gets a host

Registration today requires an enrolled host credential. Two options:

| Option | Consequence |
|---|---|
| **A. Enroll each node once; the SVID only raises the instance's assurance** (recommended) | BAP's own root and its post-quantum transport rules stay as they are. Needs a node-level enrollment step |
| B. Accept the SVID as the host credential | Zero-touch. But the root of trust for those instances becomes SPIRE's classical signature, which must be labelled as such and excluded from any post-quantum claim |

## Post-quantum impact

- SPIRE SVID signatures are classical. ML-DSA support is an open upstream request
  (spiffe/spire#6975). An `attested` instance therefore has a classical link in its
  evidence chain until that lands.
- SPIRE can negotiate X25519MLKEM768 for its own TLS from 1.14.3, which covers
  confidentiality of the Workload API and server traffic, not SVID signatures.

## Non-goals

- Running SPIRE on developer laptops. The identity service stays.
- Making SPIRE a requirement. A deployment without it is unchanged.
- Issuing SVIDs to third parties. That is a separate decision.

## Acceptance

- A pod on a real cluster registers an instance and receives a grant with
  `assurance=attested`.
- The same request with no SVID, an SVID for another audience, an expired SVID, an
  SVID from an untrusted bundle, or a valid SVID presented with another instance key
  does not get `attested`.
- With SPIRE unconfigured, the existing identity tests pass unmodified.
