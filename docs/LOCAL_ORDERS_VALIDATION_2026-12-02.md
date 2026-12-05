# Local Orders validation and fixes — December 2, 2026

Continuation: [production readiness assessment](PRODUCTION_READINESS_2026-12-02.md) records the subsequent 43-check run, session-authority fixes, release-mode probes and unresolved performance/release gates. Its results supersede this report's earlier measurement snapshot.

**Verdict: the deterministic local resource flow passes its checks. The installed managed-agent pilot is not yet qualified for production.** Managed Claude Code and autonomous workload attribution remain untested. AgentCore is NOT RUN.

Base commit: `3cad910463d670566b5394c3dedd2e9b2c461b47`. The checkout already had a modification to `.agents/hooks.json`; this task did not change that file. The fixes below are uncommitted working-tree changes. Rebuilt binaries are confined to `.test-tmp/local-validation/bin`; the installed binaries were not replaced.

## Observed failures and implemented fixes

| Before the fix | Change | Observed after the fix |
|---|---|---|
| A separate process presenting A's fresh unused bearer grant reached Orders with HTTP 200. A second same-user process also succeeded. | Bind resource access to the issuer-signed enrolled public key. Require an Ed25519 presenter signature covering grant digest, instance, action, exact resource, session, request digest, nonce and timestamp. Reject stale/replayed proofs. | Wrong-key and bearer-only processes receive 403; a fresh legitimate proof can still use each same, previously refused grant. |
| An exact shipment-status grant authorized a nested private field. | Exact, case-sensitive resource matching; descendants and query variants require an explicit wildcard. Include the actual query in gateway resource matching. | Nested private field receives 403 and produces no backend operation. |
| The control plane's financial fixture was anonymously readable. | Require independent gateway or administrator authentication on that backend route. Authenticate the Envoy adapter route as well. | Direct anonymous access receives 401. Forged verified-identity headers do not authenticate a caller. |
| Gateway egress handlers returned allow responses without reaching an Orders backend. | Add an explicit protected backend route, with `--backend-url`, `--backend-prefix`, and a separate `BAP_BACKEND_TOKEN`. Strip agent grants, proofs and admin credentials before forwarding. | The real gateway forwards authorized requests to the independent Orders fixture. Its own backend log confirms execution. The existing egress authorization demo is not treated as a forwarding proxy. |
| Admission could be confused with backend success, and audit listing always returned only 100 events. | Record resource admission/refusal separately; record the resource handler's actual HTTP result. Honor an authenticated audit `limit` between 1 and 10,000. | Export can retain the full fixture run and distinguish authorization from independently logged backend reads. A handler response is not claimed to be a signed backend commit. |

The gateway also refuses oversized bodies before consumption when it cannot bind their digest. Offline verification requires the same presenter signature; central-consumption mode never falls back during an issuer outage.

## Actual controls and entry points

| Stage | Active implementation |
|---|---|
| Binary startup | `bap-controlplane/cmd/server/main.go:runStart`; `bap-gateway/main.go:runStart` |
| Fixture entitlement and enrollment | `bap-controlplane/internal/api/handlers.go:handlePreRegister`, `handleRegisterEdge`; registered scopes and public key |
| Grant issuance | `handlers.go:handleAcquireGrant`; `internal/authz/grants.go:MintWithDetails` |
| Scope policy | `internal/authz/bounds.go`; registration scope/target checks and grant action/resource checks. The remote grant path uses those checks; loading Cedar and recording its bundle version does not establish that this remote request was evaluated by Cedar. |
| Presenter and consumption | `internal/authz/presenter.go:ConsumePresentedWithDetails`; `handlers.go:consumePresentedGrant`; gateway `presenter.go:verifyOfflinePresenter` |
| Resource route | `bap-gateway/main.go:pepGuard`; `backend.go:protectedBackend`; synthetic backend in `scripts/validate_local_orders.py:Orders` |
| Evidence | `internal/api/resource_evidence.go:recordResourceAuthorization`; gateway handler-result audit; independent fixture backend log |
| New managed APIs | `internal/api/managed_routes.go:registerManagedRoutes` is called by the real server. Managed workload registration, authorization, revocation and evidence APIs are active. Statements in older ADR/architecture documents saying there is no API are stale. |
| Managed resource libraries | `internal/resourceguard`, `internal/workload`, `internal/authority`, `pkg/workloadproto`, and `internal/evidence` are exercised by portable and API integration tests. Their transactional write contract is distinct from the legacy HTTP gateway's central-consumption contract. |
| Claude launcher | `run_claude_cli_bap.ps1` and `scripts/bap_launcher_engine.ps1` provide the existing hook/session path. No actual Claude Orders run or protected instance-key custody was demonstrated here. |

## Requirement verdicts

These verdicts apply to the original complete requirements, not merely to individual assertions.

| Requirement | Verdict | Evidence / remaining boundary |
|---|---|---|
| 1. Standalone startup | PASS, fixture scope | Real control-plane and gateway binaries start with fresh local state; two distinct agents enroll; no cloud or model call. |
| 2. Delegated read | BLOCKED for complete requirement | Authorized synthetic A read reaches Orders. Identities and entitlement are administrator-provisioned fixtures; independent requester authentication and an actual managed runtime launch are not established. |
| 3. Autonomous read | NOT RUN | A distinct approved workload, authenticated owner and trigger were not exercised. An owner string or noninteractive credential is not substituted for that proof. |
| 4. Presenter binding | PASS, cryptographic fixture cases; BLOCKED for managed-session qualification | Wrong-key and keyless sibling processes fail on fresh grants, followed by successful legitimate controls. Keys live only in fixture memory. This does not prove that a hostile same-user process cannot extract/use a real agent's key. |
| 5. Exact scope/default deny | PASS, local resource route | Other order, write, sibling field, nested field and never-grant requests fail; prohibited backend operation counts remain zero. Broad customer-support justification cannot grant the other order. |
| 6. Lifecycle | PASS for expiry, use limits and request revocation; active-session termination NOT RUN | Real 60-second expiry; two concurrent uses yield one 200 and one 403; bounded two-use grant yields 200/200/403; revocation blocks new issuance and an existing unused grant. Measured request revocation is a sample, not a maximum fleet window. |
| 7. Enforcement/failure | PASS for exercised direct-call and issuer-outage cases; laptop isolation BLOCKED | Direct fixture/backend calls fail. New issuance and consumption of an existing valid matching grant fail when the issuer is stopped. Loopback and a fixture service credential are not OS isolation or a host-wide network filter. |
| 8. Independent reconstruction | PASS for fixture allow/deny correlation; complete requirement BLOCKED | Grant metadata, public identities, policy version, admission/refusal, actual gateway result and independent backend grant IDs are exported without raw credentials. An autonomous run and real requester attribution remain absent. |
| 9. Managed Claude Code | NOT RUN | Finding a Claude command is not a managed acceptance run. |
| Future AgentCore | NOT RUN | Outside this phase; no AWS resources were deployed. |

The outer development session had a human-enabled override. Disposable control-plane processes used `--mode prod`, durable fresh SQLite authority, explicit initialization, a one-hour policy lease, a one-minute grant TTL, freshly generated synthetic service/signing identities, and gateway `--consume=true`. Resource presenter/scope checks did not depend on the edge override. The run does not qualify normal installed edge enforcement.

## Performance

The final source rebuild passed **34/34 local assertions with zero failures**. Both affected regression suites passed. All disposable services were stopped after the run.

That run measured 44 successful grant issuances and 41 successful protected reads, serially over local HTTP with durable authority:

| Measurement | Median | p95 |
|---|---:|---:|
| Grant issuance | 4.582 ms | 26.166 ms |
| Signed gateway request through the Orders backend | 12.209 ms | 27.924 ms |

The observed revocation request plus the next denied use took **27.8 ms**. This is one local sample, not a maximum revocation SLA.

Standalone offline presenter verification benchmark: **80,484 ns/op = 0.080484 ms/op** on this Windows AMD Ryzen 7 5700U laptop. It is a crypto benchmark, not whole-agent overhead.

Three short brokered `git rev-parse --is-inside-work-tree` calls measured shell authorization at **2.18–7.08 ms**, but **pre-execution overhead was 611–1,107 ms**, and total tool wall time was **2.61–2.89 seconds**. Therefore the resource path is millisecond-scale; this session's full broker workflow is not subsecond. `broker_before_reporting` includes command runtime, so test duration must not be presented as pure enforcement overhead. Broker samples are in `.test-tmp/local-validation/broker-performance.json`. Development override is active in those samples; no release-mode performance claim is made.

## Reproduce and inspect evidence

Prerequisites: Windows; locally approved Python with the already installed `cryptography` package; Go 1.27 for the control plane; Go 1.24 or newer for the gateway; dependencies already in the approved cache; root `bapedge.exe`. No package installation or registry download is performed.

From the workspace, run through the broker:

```powershell
bapedge.exe exec --shell pwsh ".\scripts\run_local_orders_validation.ps1"
```

The runner builds ordinary control-plane/gateway binaries without development override tags. It uses only workspace output/temp/cache directories, disables dependency downloads, runs the affected module tests, launches disposable services and separate presenter processes, waits for genuine expiry, exports evidence and stops only its own processes. Existing installed services are not stopped. `-SkipExpiryWait` omits that one test and must not be reported as an expiry pass.

Evidence:

- Before fixes: `.test-tmp/local-validation/orders-final/results.json` — five failing assertions, including fresh-grant theft, nested scope access and the unguarded financial backend.
- First complete fixed run: `.test-tmp/local-validation/after-fix/results.json` — 34 assertions passed, including expiry; separate `audit.json` and backend log.
- Final source rebuild/run: `.test-tmp/local-validation/after-fix-final/results.json` and `audit.json` — final binary hashes, configuration, commands, assertion details, backend log and timing samples.
- Regression suites: `.test-tmp/local-validation/fixed-controlplane-tests.log`, `fixed-gateway-tests.log`, `portable-tests.log` and `presenter-benchmark.log`.

State is retained locally for review. Disposable service state can contain synthetic signing material and is not a public evidence export. The JSON evidence exports omit raw credentials and private keys.

The presenter migration contract uses a base64-encoded raw Ed25519 public key in legacy enrollment's `public_key` field. Requests carry `X-BAP-Presenter-Proof`; the gateway relays it as `presenter_proof` to grant consumption. Its wire format and signing domain are defined in `internal/authz/presenter.go` and demonstrated by the fixture signer. Missing keys/proofs fail closed; old bearer-only resource integrations need updating. This does not automatically provision protected keys in an existing launcher.

## Remaining work before a readiness claim

1. **Edge/Claude integration:** provision and protect each actual session's instance key, supply enrolled public keys, and generate presenter proofs for resource calls. Existing clients lacking a key/proof now fail closed on these remote resource routes; they do not automatically become proof-capable after rebuilding the server.
2. **Windows boundary:** qualify the managed launch/key custody path against same-user processes and verify backend isolation in the real installation. The fixture memory model is not that qualification.
3. **Identity/workloads:** demonstrate a verified delegated requester and an autonomous workload with independent owner/trigger attribution.
4. **Installed acceptance:** run allowed/denied Orders requests through the supported Claude launch path under normal release enforcement. These fixes are in source and isolated test binaries, not installed globally.

For a future AgentCore host, the existing managed API expects a registered host/definition, a fresh challenge, a verified launcher attestation naming the instance/public key, and signed authorization requests. A trusted adapter must verify and map the AWS workload assertion to those BAP identities; that adapter is not implemented here. IAM bootstrap identity alone must not confer order-level authority. Reuse exact-scope, wrong-key, expiry, consumption, revocation, outage and evidence tests; repeat platform identity/key-custody tests on the new host.
