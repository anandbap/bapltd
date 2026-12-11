# BAP post-quantum and crypto-agility: implementation plan

Plan for `postquantum-chatgpt.md` (the spec). Based on a read of the repository on 2026-12-10 at `5ae6d481`. Nothing here is implemented.

## 1. Summary

- **Transport is closer than the spec assumes.** Go 1.24 and later offer the hybrid X25519MLKEM768 exchange by default, and no BAP TLS configuration overrides it. This is from the Go documentation; no BAP connection has been measured.
- **Several things the spec says to preserve do not exist:** mutual TLS between BAP components, SPIRE, AWS KMS, OpenTelemetry and gRPC.
- **Recommended order:** transport, then agility and verifiers, then audit evidence, then policy signing, then grants, then posture. Post-quantum identity certificates stay experimental.
- **Do not offer a "PQC strict" profile yet.** BAP cannot meet it, and a switch that cannot be turned on misleads the people looking at it.

## 2. Spec compared with the repository

| Spec assumes | Found | Effect on the plan |
|---|---|---|
| Mutual TLS | No server sets `ClientAuth`. Only the dashboard can optionally present a client certificate. | "Hybrid PQC mTLS" means building mTLS first. M1 delivers hybrid server-authenticated TLS; mTLS is a separate decision. |
| SPIFFE/SPIRE | SPIFFE-shaped identifiers only. No SPIRE or go-spiffe. | Phase 5 has no certificate authority to extend. |
| Cedar authorization | Cedar runs in the edge and validates policy in the control plane. Grant issuance does not evaluate it. | Posture requirements need a new decision point at issuance (M6). |
| Envoy | A demo `ext_authz` configuration in `envoy/`. | Not a production path. Document it as untested. |
| AWS KMS | None. | Do not build a provider until there is a user for it. |
| OpenTelemetry, metrics | None. | Report posture through audit events and the admin screen first. |
| Cryptographically verifiable audit | A SHA-256 hash chain. No signature was found, so whoever holds the store can rebuild it. | Signing checkpoints is worth doing even before post-quantum matters. |
| AWS and on-premises | Render, which terminates TLS in front of the control plane. **Decided 2026-12-10: stay on Render.** | BAP can neither enforce nor observe the key exchange on that leg. Report it as unverified. |

## 3. Cryptographic inventory

| Where | Algorithm | Key lifetime | Verified by | Quantum risk |
|---|---|---|---|---|
| TLS, all Go clients and servers | TLS 1.2 minimum, default key exchange | Per connection | Peer | **Record now, decrypt later** for anything not negotiating hybrid |
| Development server certificate, `tlsutil/cert.go` | ECDSA P-256 | 1 year | Clients | Forgery, once a quantum computer exists |
| BAP Root CA | Not inspected (check the public certificate) | Long | All clients | Forgery; longest exposure |
| Policy bundle signature and rotation chain, `policy/signer.go`, `policystore/trust.go` | Ed25519, pinned | Long | Every edge | Forged policy. High value |
| Grant issuer, `authz/issuer.go` | Ed25519, derived from `BAP_SECRET_KEY` | As long as the secret | Gateway, control plane | Forged grants, only in real time |
| Workstation enrollment credential | Ed25519 JWT, bearer | 365 days | Control plane only | Moderate; one verifier, easy to move |
| Workload issuer, `workload/issuer.go` | Ed25519, `BAP_WORKLOAD_ISSUER_KEY` | Long | Resource servers | As grants. Confirm in M0 |
| DPoP proofs, instance and proof keys | Ed25519, ES256 | Seconds to one process | Gateway, control plane | Low |
| Approval sign-in, `write_approval_routes.go` | RS256, ES256 | Identity provider's | Control plane | Set by the provider, not by BAP |
| Audit chain, `audit/store.go` | SHA-256 | Years | Control plane | Hash is fine. The gap is the missing signature |
| Notary, intent, escalation, cookies, bundle MAC | HMAC-SHA-256 | Server secret | Server | **No work needed** |
| Release binaries, `release.yml` | Authenticode, Apple codesign | Years | Operating system | Depends on Microsoft and Apple |

No encryption of data at rest was found, so transport is the only record-now-decrypt-later exposure.

## 4. Rules for every milestone

1. **Verifiers ship before signers.** `policystore/trust.go` rejects any algorithm other than Ed25519. Switching a signing key before the fleet can verify it stops every older edge.
2. **The trusted key decides the algorithm.** `pkg/jose` already does this. Keep it: never select an algorithm from the token.
3. **New post-quantum anchors are introduced under the old one, now,** through the existing rotation chain. Once classical signatures can be forged, that introduction proves nothing.
4. **No silent fallback.** Every classical fallback writes an audit event.
5. **Report only what was observed** by the component that terminated the connection or verified the signature.

## 5. Milestones

### M0: prerequisites and measurements

- Move `bap-edge`, `bap-gateway`, `cchook` and `copilot` from Go 1.24 to 1.27. `crypto/mldsa` is new in 1.27, only the control plane declares it, and the three copies of `jose.go` must stay identical (`tests/test_jose_copies_match.py`). Go 1.24 also no longer receives security fixes.
- Check the FIPS setting of release builds: `crypto/mldsa` returns errors with the Go FIPS module v1.0.0.
- Measure the negotiated key exchange on each real path, including through Render.
- Measure whether a request carrying an ML-DSA-65 grant (3309-byte signature, about 4.4 KB once encoded) passes Render and the gateway.
- Confirm the algorithms of the Root CA certificate and the workload issuer.

**Exit:** CI green on 1.27; a measured table of paths. **Rollback:** revert the version bump.

### M1: hybrid transport, observed and enforceable

- Record `tls.ConnectionState.CurveID` in the control plane (`cmd/server/main.go`, `internal/api`) and gateway (`bap-gateway/main.go`).
- Add a `transport` setting: `observe` (default) or `require-hybrid`. The latter sets TLS 1.3 and hybrid-only `CurvePreferences` in `cmd/server/main.go`, `bap-gateway/main.go`, `cmd/dashboard/main.go` and the clients: `bap-edge/internal/httptransport/client.go`, `bap-gateway/internal/httptransport/client.go`, `cchook/interceptor.go`.
- Refuse to start with `require-hybrid` when TLS terminates in front of the process. The hosted control plane stays on Render, so it runs `observe` and shows its public leg as unverified. M0 records what Render negotiates today; that is a measurement, not a guarantee.
- Demonstrate strict transport with a control plane and gateway that terminate their own TLS (local or on-premises).
- Check that session resumption keeps the required group.

**Exit:** a classical-only client is refused under `require-hybrid` and logged; existing tests pass. **Rollback:** set `observe`.

### M2: crypto-agility and verifiers

- In `pkg/jose` (all three copies): a small registry of algorithm, key type, and status (`active`, `deprecated`, `disabled`), and ML-DSA-65 per RFC 9964: `kty` `AKP`, `alg` `ML-DSA-65`, thumbprint over `alg`, `kty`, `pub`, empty context string.
- Publish several keys with distinct `kid`s in the JWKS.
- Add an algorithm field to the trust pin and rotation links (`policystore/trust.go`, `policy/signer.go`), and accept both.
- Report supported algorithms at policy sync, so the control plane knows when the fleet is ready.
- Interfaces only where there are two implementations. No provider abstraction for providers that do not exist.

**Exit:** edges and gateway verify ML-DSA-65 test vectors; algorithm confusion tests pass; nothing signs with it yet. **Rollback:** previous release.

### M3: signed audit checkpoints

- Sign `{checkpoint id, previous hash, event range, count, chain head, time, key id, algorithm}` with ML-DSA-65 in `internal/audit`, domain-separated.
- Derive the key from the server secret with a new label, as `issuerSeed` does; `mldsa.NewPrivateKey` takes a 32-byte seed. Keep old public keys.
- Offline verifier command that needs only the exported records and public keys.

**Exit:** editing one exported record fails verification. **Rollback:** stop emitting checkpoints; the chain is unchanged.

A derived key means whoever holds the server secret can sign. Evidence that must hold against the operator needs an external key or an external copy of the checkpoints. Decide which claim BAP makes.

### M4: policy signing and trust anchors

- Introduce an ML-DSA-65 policy key, announced by a link signed with the current Ed25519 key.
- Sign bundles with both; upgraded edges require both. The bundle format is BAP's own, so this needs no new token standard.
- Switch on only when every enrolled edge reports support.

**Exit:** removing either signature is rejected; an old edge still works during the dual period. **Rollback:** stop requiring the second signature. Once an edge pins both, reverting needs a signed rotation, so rehearse it.

### M5: grant signatures

- Opt-in `grant_signature: ML-DSA-65` for the issuer, used only for resource servers that support it.
- DPoP and instance keys stay Ed25519.
- **No hybrid JWT.** Composite JOSE signatures are still a draft.
- Grant lifetime and replay rules unchanged.

**Exit:** issuance, verification, revocation and delegation tests pass in both modes; sizes and latency recorded. **Rollback:** switch the issuer to EdDSA; outstanding grants expire in minutes.

### M6: posture, policy and admin screen

- Posture holds key exchange, grant algorithm and fallback flag, each set by the verifying component, never by the agent.
- A resource can require hybrid transport or a post-quantum grant; missing posture denies. Build this on the grant rules now in progress rather than a second rule system. Decide then whether it moves to Cedar.
- The admin screen shows transport, identity, grant and audit protection separately, with no single "quantum safe" badge.

**Exit:** the spec's demo 4 works. **Rollback:** remove the requirement from the resource.

### M7: identity certificates (experimental)

Needs mTLS and a certificate authority, which BAP does not have. Limit this to an isolated lab chain using Go's ML-DSA X.509 support, if wanted for the demo, and label it experimental.

## 6. Not planned, and why

| Item | Reason |
|---|---|
| SLH-DSA | Optional in the spec; no standard library support. |
| Cloudflare CIRCL | The standard library covers ML-KEM and ML-DSA. |
| Post-quantum Authenticode | No public Windows trust path was found. Review yearly. |
| AWS KMS, SPIRE | Not used today. |
| Load tests at 100 to 3,000 agents | Run after M5, when there is something to compare. |

## 7. Demos

Spec demos 1 and 2 follow M1, demo 5 follows M3, demo 3 follows M5, demo 4 follows M6, and demo 6 depends on M7. Demos 1, 2 and 4 need components that terminate their own TLS, not the Render deployment.

## 8. Decisions needed

1. Is mTLS between BAP components in scope? The spec assumes it exists.
2. ~~Must Render stay?~~ Decided 2026-12-10: yes. Strict transport is for self-terminated deployments only.
3. Must audit evidence hold against the operator of the control plane?
4. Is any customer asking for FIPS validation? That is a separate matter from using FIPS algorithms.

## 9. Sources and unconfirmed claims

- Go 1.27 release notes, https://go.dev/doc/go1.27 : the `crypto/mldsa` package, ML-DSA in TLS 1.3 and X.509.
- RFC 9964, https://www.rfc-editor.org/rfc/rfc9964.txt : ML-DSA for JOSE and COSE.
- Composite JOSE signatures draft, https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/
- **Unconfirmed:** NIST IR 8547 is widely reported to deprecate quantum-vulnerable public-key algorithms after 2030 and disallow them after 2035. Reports disagree on whether it is final and what 2030 covers. Read the publication before quoting dates.
- CNSA 2.0 dates were not checked.
