# BAP post-quantum and crypto-agility: implementation plan

Plan for `postquantum-chatgpt.md` (the spec). Based on a read of the repository on 2026-12-10 at `5ae6d481`; the identity root (section 4a) and the M0/M1 status were added on 2026-12-13 at `f8a9646e`. Two post-quantum signatures are implemented, both off by default: workstation credentials (M2a) and grants with their status list (M5, 2026-12-15).

## 1. Summary

- **Transport is closer than the spec assumes.** Go 1.24 and later offer the hybrid X25519MLKEM768 exchange by default, and no BAP TLS configuration overrides it. This is from the Go documentation; no BAP connection has been measured.
- **Several things the spec says to preserve do not exist:** mutual TLS between BAP components, SPIRE, AWS KMS, OpenTelemetry and gRPC.
- **Recommended order:** transport, then agility and verifiers, then the identity root (section 4a), then audit evidence, policy signing, grants and posture. Post-quantum identity certificates stay experimental.
- **Do not offer a "PQC strict" profile yet.** BAP cannot meet it, and a switch that cannot be turned on misleads the people looking at it.

## 2. Spec compared with the repository

| Spec assumes | Found | Effect on the plan |
|---|---|---|
| Mutual TLS | No server sets `ClientAuth`. Only the dashboard can optionally present a client certificate. | "Hybrid PQC mTLS" means building mTLS first. M1 delivers hybrid server-authenticated TLS; mTLS is a separate decision. |
| SPIFFE/SPIRE | SPIFFE-shaped identifiers only. No SPIRE or go-spiffe. | Phase 5 has no certificate authority to extend. |
| Cedar authorization | At the time of the read, grant issuance did not evaluate Cedar. Since 2026-12-15 the grant rules are evaluated as Cedar at issuance (`policy/grant_cedar.go`). | Posture requirements (M6) can be added to that decision point. |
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
| Workstation enrollment credential | Ed25519 JWT, bound to the proof key (`cnf.jkt`) where enrollment sent one; needs the host-proof change | 365 days | Control plane only | **High: identity root.** One verifier, easy to move |
| Workstation proof key, `proof_key.json` | Ed25519 | Reused at every login; no expiry or rotation | Control plane only (host proof). Grants are bound to agent instance keys, never to this one | **High: identity root** |
| Workload issuer, `workload/issuer.go` | Ed25519, `BAP_WORKLOAD_ISSUER_KEY` | Long | Resource servers | As grants. A second identity root, for managed workloads |
| DPoP proofs, agent instance keys | Ed25519, ES256 | One process | Gateway, control plane | Low |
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

## 4a. Identity root

A workstation proves who it is with two things: a credential signed by the grant issuer, and a proof signed by its own key. Both are Ed25519 and both are long-lived.

### Decisions

1. **The issuer signature moves first.** The issuer's public key is published in the JWKS. Whoever can break Ed25519 can forge a workstation credential that names their own proof key, so a post-quantum proof key protects nothing while Ed25519 credentials are accepted.
2. **The workstation proof key moves to ML-DSA-65.** This reverses the earlier choice to keep every proof key on Ed25519. The key has no expiry, so it is a standing target, not a short-lived one.
3. **Agent instance keys and their DPoP proofs stay Ed25519.** They live for one process.
4. **`X-BAP-Host-Proof` names the key by thumbprint (`kid`) instead of carrying it.** It is BAP's own header, read only by the control plane, which receives the public key at enrollment. This is not possible for the `DPoP` header: RFC 9449 requires `jwk`.
5. **Existing machines move by logging in again,** not by a key-to-key rotation. A workstation credential is issued only for a one-time code (created by an administrator) or an approved device code (administrator or sign-in). No route accepts a workstation credential for either, so a forged Ed25519 credential cannot be traded for an ML-DSA one. BAP cannot make the identity provider's sign-in post-quantum; that limit stays. Outside production mode, and from loopback, the sign-in forms still accept any typed email.
6. **ML-DSA seeds for the issuer derive from `BAP_SECRET_KEY`** under a new label, as `issuerSeed` does. No new key file.
7. **The workload issuer is not moved here.** It is verified by resource servers, so it follows their verifiers, with M5.

### Header sizes, measured 2026-12-13

Real `crypto/mldsa` keys and signatures, on the claims of a test fixture (no groups, few scopes, so real tokens are larger). Characters as sent.

| | Ed25519 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|
| Workstation credential | 1206 | 4352 | 5537 | 7295 |
| Grant | 1544 | 4690 | 5875 | 7633 |
| Proof carrying its public key (`jwk`) | 489 | 5916 | 8239 | 11134 |
| Proof naming the key by `kid` | | 3590 | 4775 | 6533 |

Per request, with ML-DSA-65:

| Request | Token and proof |
|---|---|
| To the control plane after M2a (ML-DSA credential, Ed25519 proof) | about 6.0 KB |
| To the control plane after M2b, proof by `kid` | about 10.3 KB |
| To the control plane after M2b, proof with `jwk` | about 13.8 KB |
| To the gateway after M5 (ML-DSA grant, Ed25519 instance proof) | about 6.4 KB |

| Path | Result |
|---|---|
| Control plane handler on Go's HTTP server | A grant and two full ML-DSA-65 proofs (22 KB) were read: the handler answered 401 "Valid enrolled workstation credential required", not 431. One header of 1,024,000 bytes accepted, 1,126,400 refused. |
| Gateway listener settings, stand-in handler | The same single-header limits. No server in the repository sets `MaxHeaderBytes`. |
| Through Render | **Not measured.** It needs requests to the deployed service. |
| Proxies customers may put in front | Vendor documents: Cloudflare allows [128 KB](https://developers.cloudflare.com/fundamentals/reference/connection-limits/); [AWS API Gateway](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-quotas.html) allows 10,240 bytes in total, which an ML-DSA-65 grant plus another full ML-DSA proof would exceed. Not tested. |

A full ML-DSA-65 proof is just over 8 KB on one line, a common per-header default in proxies (not checked here). To measure Render, the developer runs this; a 401, 403, 404 or 200 means the header passed, 400, 413 or 431 means it did not:

```powershell
foreach ($kb in 4,8,12,16,32) { try { $r = Invoke-WebRequest "https://bap-controlplane.onrender.com/api/v1/control/revocations" -Headers @{ "X-Size-Probe" = "a" * ($kb*1KB) } -SkipHttpErrorCheck; "$kb KB: $($r.StatusCode)" } catch { "$kb KB: $_" } }
```

### Migration order

Each step keeps already-installed clients working until step 4.

| Step | Change | Old clients |
|---|---|---|
| 1 (M2a) | Control plane verifies ML-DSA-65 credentials, then, in a later deploy, mints them | Unaffected. They store the credential and decode only its payload; nothing outside the control plane verifies it |
| 2 (M2b) | Control plane accepts ML-DSA-65 public keys at enrollment and `kid` proofs | Keep their Ed25519 keys |
| 3 (M2b) | `bapedge` and `cchook` create and use ML-DSA-65 proof keys at login | Keep working |
| 4 | Stop accepting Ed25519 workstation credentials and proofs | Must upgrade and log in again |

**Step 4 delivers the protection.** Until then a forged Ed25519 credential is still accepted. Set its date when step 3 ships. Credentials last 365 days, so either wait out the last Ed25519 one or force a new login.

Requirements for steps 2 and 3:

- **Refuse an unreadable public key.** `PresenterJKT` returns an empty thumbprint for anything but a 32-byte Ed25519 key. The device-code flow already rejects such a key; one-time-code registration does not, and mints an unbound credential. A new client against an old control plane would silently get a bearer credential. The client must also check that the returned `cnf.jkt` matches its key.
- **Store enrolled public keys by thumbprint.** One key per agent ID is not enough for a `kid` proof if one agent ID enrolls from two hosts (check `EnrollWithVersion`).
- **`cchook/host_proof.go` builds proofs itself,** outside the three `jose.go` copies, so `tests/test_jose_copies_match.py` will not catch it. It needs its own change and test.
- **The Python SDK needs no change:** it asks `bapedge` for the proof.

### First milestone (M2a): ML-DSA-65 workstation credentials

Status 2026-12-13: implemented in the working tree, not committed or deployed.

- With `BAP_WORKSTATION_SIG=ML-DSA-65`, the control plane, gateway, edge and agent-auth end-to-end modules ran 45 tests: 41 passed, 4 skipped. The enrolled credential there was 5,716 characters. Those modules enroll with a one-time code, from a Python client and from `bapedge register`; the browser device-code login was not exercised.
- The RFC 9964 ML-DSA-65 example key gives the RFC's `pub` (start and end compared) and `kid`. The RFC's example signature was not checked.
- DPoP proofs and HTTP message signatures refuse ML-DSA keys. The ML-DSA issuer key is refused for any token that is not a workstation credential.
- Not done: a deployed run. Render's header limit is still unmeasured, so do that before turning the setting on there.

Scope:

- `pkg/jose`, all three copies: ML-DSA-65 sign and verify, `AKP` keys and thumbprints (RFC 9964), with the RFC's test vectors. This is the part of M2 it needs, not the registry or trust-pin work.
- `authz`: a second issuer key derived under a new label. Verification picks the key by `kid`; the key decides the algorithm. It is not published in the JWKS yet, so no gateway sees it.
- `BAP_WORKSTATION_SIG`: `EdDSA` (default) or `ML-DSA-65`. Grants are unchanged.

Exit: both kinds of credential verify; a token naming the other algorithm is refused; an enrolled client logs in and works with the setting on. Rollback: set `EdDSA`; issued ML-DSA credentials still verify. Rolling back the build instead makes those machines log in again.

Out of scope here but exploitable today without a quantum computer: the HMAC-signed agent SVID (finding S2 in `scripts/identity_demo.py`). The identity root is not sound until it is fixed.

## 5. Milestones

### M0: prerequisites and measurements

Status 2026-12-13: all modules are on Go 1.27; the workload issuer is Ed25519; no FIPS setting was found in `.github`; header sizes are measured except through Render (section 4a). Open: the Root CA algorithm, and a measured key-exchange table (no record of one was found).

- Move `bap-edge`, `bap-gateway`, `cchook` and `copilot` from Go 1.24 to 1.27. `crypto/mldsa` is new in 1.27, only the control plane declares it, and the three copies of `jose.go` must stay identical (`tests/test_jose_copies_match.py`). Go 1.24 also no longer receives security fixes.
- Check the FIPS setting of release builds: `crypto/mldsa` returns errors with the Go FIPS module v1.0.0.
- Measure the negotiated key exchange on each real path, including through Render.
- Measure whether a request carrying an ML-DSA-65 grant (3309-byte signature, about 4.4 KB once encoded) passes Render and the gateway.
- Confirm the algorithms of the Root CA certificate and the workload issuer.

**Exit:** CI green on 1.27; a measured table of paths. **Rollback:** revert the version bump.

### M1: hybrid transport, observed and enforceable

Status 2026-12-13: merged (`3535e3b6`). Its exit criteria were not re-checked for this update.

- Record `tls.ConnectionState.CurveID` in the control plane (`cmd/server/main.go`, `internal/api`) and gateway (`bap-gateway/main.go`).
- Add a `transport` setting: `observe` (default) or `require-hybrid`. The latter sets TLS 1.3 and hybrid-only `CurvePreferences` in `cmd/server/main.go`, `bap-gateway/main.go`, `cmd/dashboard/main.go` and the clients: `bap-edge/internal/httptransport/client.go`, `bap-gateway/internal/httptransport/client.go`, `cchook/interceptor.go`.
- Refuse to start with `require-hybrid` when TLS terminates in front of the process. The hosted control plane stays on Render, so it runs `observe` and shows its public leg as unverified. M0 records what Render negotiates today; that is a measurement, not a guarantee.
- Demonstrate strict transport with a control plane and gateway that terminate their own TLS (local or on-premises).
- Check that session resumption keeps the required group.

**Exit:** a classical-only client is refused under `require-hybrid` and logged; existing tests pass. **Rollback:** set `observe`.

### M2: crypto-agility and verifiers

The ML-DSA-65 code in `pkg/jose` is pulled forward into M2a (section 4a); the rest of M2 follows it.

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

Status 2026-12-15: implemented as `BAP_GRANT_SIG=ML-DSA-65`, control-plane wide and not yet per resource server. With it on, only the ML-DSA key is published and an Ed25519 grant is refused. Unit tested in the control plane and gateway; sizes, latency and a deployed run are outstanding.

- Opt-in `grant_signature: ML-DSA-65` for the issuer, used only for resource servers that support it.
- Agent instance keys and their DPoP proofs stay Ed25519. The workstation proof key does not (section 4a).
- Third-party gateways that verify BAP grants (ADR-012) are unlikely to accept ML-DSA yet; keep them on EdDSA until tested.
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
5. When does the control plane stop accepting Ed25519 workstation credentials (section 4a, step 4), and do we force a new login?
6. Should the control plane also refuse workstation credentials it has no stored record of issuing? Only the control plane verifies them, so that would stop forgery whatever the algorithm, at the cost of a store that must survive restarts. It complements M2a; it was not assessed in depth.

## 9. Sources and unconfirmed claims

- Go 1.27 release notes, https://go.dev/doc/go1.27 : the `crypto/mldsa` package, ML-DSA in TLS 1.3 and X.509.
- RFC 9964, https://www.rfc-editor.org/rfc/rfc9964.txt : ML-DSA for JOSE and COSE.
- Composite JOSE signatures draft, https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/
- **Unconfirmed:** NIST IR 8547 is widely reported to deprecate quantum-vulnerable public-key algorithms after 2030 and disallow them after 2035. Reports disagree on whether it is final and what 2030 covers. Read the publication before quoting dates.
- CNSA 2.0 dates were not checked.
