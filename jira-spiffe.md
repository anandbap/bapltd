# BAP SPIFFE / JWT-SVID / JWKS / Proof-of-Possession Reference & Backlog

> Grounded directly in the current codebase (`bap-controlplane`, `bap-gateway`, `bap-edge`) as of commit `96dcf835`.
> Every endpoint, claim, algorithm, and gap below reflects observed implementation.

---

## 1. Architecture & Related Concepts

BAP separates **identity** (who the workstation or agent is), **authorization** (what operation it may perform on which resource), and **proof of possession** (proving the caller holds the private key bound to the token):

```
  [Developer / Agent]
         │
         ├── 1. Enrollment (`bap login` / `bap register`)
         │      └─> Workstation Proof Key (Ed25519, `proofkey` / OS credential store)
         │      └─> Workstation Credential (`token_use="workstation"`, `spiffe_id`)
         │
         ├── 2. JWT-SVID (`POST /api/v1/svid/jwt`)
         │      └─> Short-lived (5m) identity token (`sub` = workstation SPIFFE ID, `aud`)
         │      └─> Verified offline via `GET /.well-known/spiffe-bundle.json` (`use="jwt-svid"`)
         │
         └── 3. Execution Grant (`POST /api/v1/instances/grants` / `POST /oauth2/token`)
                └─> RFC 9068 `at+jwt` bound to an agent instance (`instance`, `assurance`) + `cnf.jkt`
                └─> Presented with DPoP (`RFC 9449`) + HTTP Message Signature (`RFC 9421`)
                └─> Verified by `bap-gateway` via `GET /.well-known/jwks.json` (`use="sig"`)
                    + Token Status List (`GET /oauth2/status/{epoch}`, `statuslist+jwt`)
                    + Central spend (`POST /oauth2/introspect` with `bap_use=true`)
```

### Core Concepts

| Concept | Standard / Spec | Purpose in BAP |
|---|---|---|
| **SPIFFE ID** | SPIFFE URI (`spiffe://<trust_domain>/...`) | Canonical workload/principal identifier across edge, control plane, and gateway. |
| **JWT-SVID** | SPIFFE JWT-SVID | 5-minute identity-only token asserting workstation identity for a target audience (`aud`). |
| **SPIFFE Bundle** | `spiffe-bundle.json` | Public JWKS for verifying JWT-SVIDs (`use: "jwt-svid"`), separate from grant keys. |
| **Execution Grant** | RFC 9068 (`typ: at+jwt`), RFC 9396 (`authorization_details`), RFC 8693 (`act` delegation) | Short-lived capability token authorizing a specific `action` on `resource` for a specific `instance`. |
| **JWKS** | RFC 7517 (`/.well-known/jwks.json`) | Public keys for verifying Execution Grants and Token Status Lists (`use: "sig"`). |
| **DPoP** | RFC 9449 (`typ: dpop+jwt`) | Sender-constrains every grant request and instance registration/grant call to `cnf.jkt` with single-use `jti` replay protection. |
| **HTTP Message Signatures** | RFC 9421 + RFC 9530 (`Content-Digest`) | Binds method, `@target-uri` (including query string), `authorization`, `content-digest`, and destination headers to the presenter key. |
| **Token Status List** | `typ: statuslist+jwt` (zlib-compressed bitstring) | Revocation bitmap for active grants (`status.status_list.idx` + `uri`), cached up to 30s (max 5m) and failed-closed on error. |

---

## 2. SPIFFE ID Shapes (`spiffeid` package)

Implemented identically in [bap-controlplane/internal/spiffeid/spiffeid.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/spiffeid/spiffeid.go) and [bap-edge/internal/spiffeid/spiffeid.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/spiffeid/spiffeid.go) (verified identical by tests in `bap-edge`). Every dynamic segment is escaped with `url.PathEscape` and validated by `spiffeid.Parse`:

| Kind | Shape | Built By | Purpose |
|---|---|---|---|
| `KindCA` | `spiffe://<TD>/ca` | `spiffeid.CA(td)` | Issuing authority |
| `KindWorkstation` | `spiffe://<TD>/workstation/<W>` | `spiffeid.Workstation(td, instance)` | Enrolled workstation |
| `KindWorkstationSession` | `spiffe://<TD>/workstation/<W>/session/<S>` | `spiffeid.WorkstationSession(td, instance, session)` | One session on a workstation |
| `KindWorkstationPrincipal` | `spiffe://<TD>/workstation/<W>/principal/<P>` | `spiffeid.WorkstationPrincipal(td, instance, principal)` | Canonical agent principal beneath its workstation |
| `KindPrincipal` | `spiffe://<TD>/principal/<P>` | `spiffeid.Principal(td, principal)` | Legacy/fallback principal when no workstation is known |
| `KindAgentClient` | `spiffe://<TD>/agent/<C>` | `spiffeid.AgentClient(td, client)` | Agent client type (e.g., `claude-code`, `codex`) |
| `KindAppInstance` | `spiffe://<TD>/app/<A>/instance/<I>` | `spiffeid.AppInstance(td, app, instance)` | Enrolled application/workstation instance (`RegisteredAgent.SPIFFEID`) |
| `KindHostAgentInstance` | `spiffe://<TD>/host/<H>/agent/<D>/i-<hex>` | `spiffeid.HostAgentInstance(td, hostKey, definition, unique)` | Running agent instance registered via `identityd` / `bapedge agent` |

---

## 3. Cryptographic Algorithms & Key Separation

Implemented in [bap-controlplane/pkg/jose/jose.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/pkg/jose/jose.go), [bap-controlplane/internal/svid/svid.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/svid/svid.go), and [bap-controlplane/internal/authz/issuer.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/authz/issuer.go).

### Key Derivation & Domain Separation
All asymmetric keys on the control plane are deterministically derived from `BAP_SECRET_KEY` via HMAC-SHA256 with distinct domain-separation labels:

| Key Purpose | Label | Algorithms | Published In |
|---|---|---|---|
| **Grant & Status-List Signing (EdDSA)** | `bap.grant-issuer.v1` | `EdDSA` (`OKP/Ed25519`) | `/.well-known/jwks.json` (`use: "sig"`) when `BAP_GRANT_SIG != ML-DSA-65` |
| **Grant & Status-List Signing (PQ)** | `bap.grant-issuer.mldsa65.v1` | `ML-DSA-65` (`AKP`, RFC 9964) | `/.well-known/jwks.json` (`use: "sig"`) when `BAP_GRANT_SIG=ML-DSA-65` |
| **Workstation Credential Signing (PQ)** | `bap.workstation-issuer.mldsa65.v1` | `ML-DSA-65` (or `bap.grant-issuer.v1` EdDSA) | **Never published** (control plane internal only) |
| **JWT-SVID Signing (Standard)** | `bap.svid.es256.v1` | `ES256` (`EC/P-256`) | `/.well-known/spiffe-bundle.json` (`use: "jwt-svid"`) |
| **JWT-SVID Signing (EdDSA)** | `bap.svid.eddsa.v1` | `EdDSA` (`OKP/Ed25519`) | `/.well-known/spiffe-bundle.json` (`use: "jwt-svid"`) |
| **JWT-SVID Signing (PQ)** | `bap.svid.mldsa65.v1` | `ML-DSA-65` (`AKP`) | `/.well-known/spiffe-bundle.json` (`use: "jwt-svid"`) |

### Key Separation & Algorithm Pinning Invariants
- **Strict key-use separation:** SVID keys have `use: "jwt-svid"` (`svid.Verify` rejects any key without `use == "jwt-svid"`). Grant keys have `use: "sig"`. Zero overlap between `/.well-known/spiffe-bundle.json` and `/.well-known/jwks.json`.
- **No `alg` confusion or `"none"`:** `jose.go` rejects symmetric algorithms and `"none"`, and selects the verification algorithm from the trusted JWK (`kty`/`crv`/`alg`), never from the unverified JWT header.
- **No PQ/EdDSA downgrade:** When `BAP_GRANT_SIG=ML-DSA-65`, the Ed25519 key is omitted from `/.well-known/jwks.json` and `TokenMinter.parse` explicitly refuses Ed25519 grants.
- **Zero-downtime rotation overlap:** `BAP_PREVIOUS_SECRET_KEY` triggers `TokenMinter.AddPreviousSecret` and `svid.Issuer.AddPreviousSecret`, publishing prior public keys as verification-only in both `/.well-known/jwks.json` and `/.well-known/spiffe-bundle.json`.
- **DPoP & RFC 9421 algorithms:** Client proof keys use `EdDSA` (`OKP/Ed25519`) or `ES256` (`EC/P-256`); `ML-DSA-65` is not accepted for DPoP or HTTP Message Signatures.

---

## 4. Endpoints & Verification Rules

### Control Plane (`bap-controlplane`)
- `POST /api/v1/svid/jwt` ([svid_handlers.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/api/svid_handlers.go)):
  - Authenticates caller via `workstationIdentity(r)` (workstation credential).
  - Enforces `KillSwitch`, `WorkstationBlocked(..., true)`, and `RecoveryOnly` (returns `403`).
  - Rejects unknown JSON fields (`DisallowUnknownFields`); caller cannot spoof `sub` — `sub` is always `claims.SPIFFEID`.
  - Mints 5-minute JWT-SVID (`TTL = 5m`, `MaxLifetime = 1h`, `typ: "JWT"`, random 16-byte `jti`).
  - Supports `alg`: `ES256` (default), `EdDSA`, `ML-DSA-65`; requires 1–8 non-empty `audience` strings (≤ 256 chars).
  - Sets `Cache-Control: no-store`.
- `GET /.well-known/spiffe-bundle.json` ([svid_handlers.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/api/svid_handlers.go)):
  - Returns `{ keys, spiffe_refresh_hint: 300, spiffe_sequence: 1 }`, `Cache-Control: public, max-age=300`.
  - Supports `?standard=true` (or `?standard=1`) to filter to `EC` and `RSA` keys for strict standard SPIFFE verifiers.
- `GET /.well-known/jwks.json` & `GET /api/v1/auth/jwks` ([oauth.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/api/oauth.go)):
  - Publishes active grant verification key (`use: "sig"`) plus any `BAP_PREVIOUS_SECRET_KEY` overlap keys.
- `GET /.well-known/oauth-authorization-server` ([oauth.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/api/oauth.go)):
  - Publishes RFC 8414 metadata (`issuer`, `jwks_uri`, `token_endpoint`, `introspection_endpoint`, `bap_status_list_uri`, `bap_access_evaluation_endpoint`).
- `GET /oauth2/status/{epoch}` ([oauth.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/api/oauth.go), [issuer.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/authz/issuer.go)):
  - Serves `application/statuslist+jwt` signed by the grant key (`exp = +5m`, `ttl = 30s`, `bits = 1`, zlib-compressed bitmap in 8192-grant blocks). Returns `404` for unknown/prior epochs.
- `POST /api/v1/instances/register` & `POST /api/v1/instances/grants` ([instances.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/api/instances.go)):
  - Registers agent instances (`HostAgentInstance` SPIFFE ID) using host bearer + instance DPoP proof (`proveKey`); subagents require `ParentProof` from parent's key.
  - Issues instance-bound grants (`cnf.jkt` = instance key thumbprint, `instance`, `assurance`).

### Gateway (`bap-gateway/grantverify.go`)
1. Parses `Authorization: DPoP <token>` (`typ == "at+jwt"`).
2. Verifies signature against cached `/.well-known/jwks.json` (auto-refreshes once per 30s on unknown `kid`; 5m cache TTL).
3. Checks `iss`, `aud` (`BAP_GATEWAY_AUDIENCE` / `urn:bap:gateway`), `exp` (non-zero, not expired), `nbf` (`<= now+5s`), `token_use != "workstation"`, non-empty `cnf.jkt`, non-empty `claims.Instance`, and `MinAssurance`.
4. Verifies `DPoP` header (`RFC 9449`) against `cnf.jkt`, `r.Method`, `htu`, `ath`, within `proofWindow = 60s`, and records `jti` in `dpopSeen` (1,000,000 capacity).
5. Enforces `RFC 9421` HTTP Message Signature + `Content-Digest` (`RFC 9530`) whenever there is a body, extra signed headers, query string (`r.URL.RawQuery != ""`), or `Signature-Input` header, and verifies `signed.KeyID == claims.CnfJKT`.
6. Checks `statuslist+jwt` (`revoked`) with forced JWKS refresh retry on signature mismatch and mandatory `exp`; fails closed if unavailable.
7. Calls `POST /oauth2/introspect` (`bap_use=true`) to atomically spend one use on the control plane.

### Edge (`bap-edge`)
- **Workstation Proof Key (`internal/proofkey`):** Ed25519 key stored in OS credential store (`secretstore`) with fallback/compat file copy `proof_key.json` (`0600`) unless `BAP_PROOFKEY_FILE=off`. Signs DPoP + RFC 9421 headers via `proofkey.Headers` / `bapedge grant present`.
- **On-Host Identity Service (`internal/identityd`):** Holds per-instance Ed25519 keys in memory; attributes callers by OS peer PID + process tree / OS containment (`bwrap` on Linux, AppContainer on Windows, Seatbelt `sandbox-exec` on macOS).
- **Visibility:** `bap status` & `bap status --json` ([cli_tools.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/cmd/cli_tools.go)) display `spiffe_id`; CP V3 Workstations table ([v3.html](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/dashboardui/web/v3.html)) and `/agents` UI ([app.js](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/api/agents_ui/app.js)) display full workstation and instance SPIFFE IDs + `assurance`.

---

## 5. Missing Items & Wishlist (Jira Backlog)

| Priority | Title | Current Gap (Observed in Code) | Proposed Implementation |
|---|---|---|---|
| **P0** | **KMS / HSM Backing for Control Plane Signing Keys** | `BAP_SECRET_KEY` is a static env string deriving all Ed25519/ES256/ML-DSA-65 keys in memory (`issuer.go`, `svid.go`). | Support AWS KMS / GCP KMS / PKCS#11 HSM `crypto.Signer` for grant & SVID keys so raw private key material never lives in app memory. |
| **P0** | **Privilege-Separated `identityd` + Hardware-Backed Workstation Key** | `identityd` runs as the developer's UID (`assurance: "process"` on non-sandboxed runs), and `proof_key.json` is written to disk by default (`fileCopyOff()` defaults `false`). | Run `bapedge identity serve` as a Windows Service / dedicated OS user, default `BAP_PROOFKEY_FILE=off` (TPM/CNG/Keychain), and mint `assurance: "isolated"` only for hardware/OS-confined agents. |
| **P1** | **Per-Agent JWT-SVIDs (Not Just Workstation SVIDs)** | `handleSVIDIssue` only mints JWT-SVIDs for `claims.SPIFFEID` (workstation `app/.../instance/...`), not for `HostAgentInstance` (`host/.../agent/.../i-...`). | Add an instance-authenticated SVID endpoint (workstation bearer + instance DPoP) minting SVIDs with `sub = spiffe://<td >/host/<H>/agent/<D>/i-<X>` and `assurance` claim for LLM proxies. |
| **P1** | **Bind `ParentProof` to Child `public_key` on Subagent Registration** | In `instances.go:106`, `ParentProof` is a DPoP proof over `/api/v1/instances/register` + `hostToken`, not bound to `req.PublicKey`. | Require `ParentProof` (or a signed claim/header) to commit to the child's JKT (`cnf_child_jkt`) so a parent proof cannot be replayed with an attacker's child key. |
| **P1** | **Distributed DPoP Replay Cache in `bap-gateway`** | `dpopSeen` in `grantverify.go:292` is an in-memory map (`1,000,000` entries), scoped to one gateway replica. | Back `dpopSeen` with Redis / shared store when running multiple `bap-gateway` replicas behind a load balancer. |
| **P2** | **Strict SPIFFE ID Character Set Validation** | `spiffeid.go` uses `url.PathEscape` / `PathUnescape`, allowing `%XX` in segments rather than strict SPIFFE spec `[a-zA-Z0-9._-]` segments and lowercase trust domain. | Enforce SPIFFE spec character set on trust domains and path segments (reject `%XX` and uppercase trust domains) in `spiffeid.Parse`. |
| **P2** | **Dynamic `spiffe_sequence` & `ETag` on Bundle/JWKS** | `handleSVIDBundle` returns a hardcoded `spiffe_sequence: 1` (`svid_handlers.go:97`). | Increment `spiffe_sequence` on key rotation/startup and emit `ETag` / `If-None-Match` on `spiffe-bundle.json` and `jwks.json`. |
| **P2** | **X.509-SVID Support for Workload mTLS** | Only JWT-SVIDs (`ES256`, `EdDSA`, `ML-DSA-65`) are implemented; no X.509-SVID CA or workload cert issuance exists. | Add optional intermediate X.509 CA + `/api/v1/svid/x509` CSR signing for services requiring SPIFFE mTLS instead of HTTP JWT-SVIDs. |
| **P2** | **LLM Proxy Reference Middleware (`--model-socket` / Bedrock PEP)** | Gateway verifies grants (`grantverify.go`), and `svid.Verify` exists in `bap-controlplane`, but no standalone SVID+Grant verifier package is exported for external LLM proxies. | Extract `pkg/svidverify` + `pkg/grantverify` as a lightweight Go/Python SDK and wire `--model-socket` (ADR-009) so LLM proxies enforce `assurance: "isolated"` + JWT-SVID. |
