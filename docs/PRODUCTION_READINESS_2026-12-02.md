# BAP readiness validation — December 2, 2026

**Production verdict: NO-GO. The exercised local resource flow passes; the complete managed-agent product is not qualified.** This is the continuation of `LOCAL_ORDERS_VALIDATION_2026-12-02.md` and supersedes its 34-check performance snapshot.

## Scope and provenance

Base commit: `3cad910463d670566b5394c3dedd2e9b2c461b47`, with uncommitted fixes. The pre-existing `.agents/hooks.json` change was preserved. Validation ran on Windows 10.0.26300.0. Artifacts and synthetic state remain under `.test-tmp`; installed binaries and services were not replaced. Only fixture-owned services were stopped.

The outer development session had a human-enabled override. The Orders control plane used production mode, fresh durable SQLite authority, explicit initialization, a one-hour policy lease, a one-minute grant TTL, and central gateway consumption. Synthetic entitlement and Ed25519 identities were provisioned by the fixture. This establishes neither corporate IdP authentication nor protected key custody for a real agent.

A separate edge binary was built without development override support. Its reported `allow_dev_overrides=false` and `headless_stepup=false` were checked and an ordinary authorized read succeeded through it. It still reports `git_commit=dev` and `build_date=unknown`; it is a test artifact, not an approved release.

| Executed artifact | SHA-256 |
|---|---|
| Control plane | `934afd862ea9652244c689d1d99bc2a1e9506d086e407e445cb206e2abdf8cb1` |
| Gateway | `7a584f47c790aeaae8bc063e7fc48a257978bbdb5ef27b2530ec3072990bacd3` |
| Separate release-mode edge | `62718b0f76ec3d4f815352303e10b826390e98cff7dcc7486635c31284ded2ee` |

The edge hash in the Orders result identifies the enrollment fixture artifact; that test does not execute a real managed agent. The separate production probe is the evidence for executing the release-mode edge.

## Defects reproduced and fixed

The earlier fixes bind resource grants to Ed25519 presenter proofs, enforce exact resource scope, protect direct backend routes, forward allowed operations to a real independent Orders fixture, and distinguish authorization evidence from actual handler/backend outcomes. See the earlier report for before/after cases.

Continued validation exposed nine failing session assertions. An agent could request authority under another agent's run or a missing/invented production run, and closed/revoked runs could retain authority. `internal/api/grant_session.go` now verifies the server's authenticated session record, instance/application ownership, session lifecycle and user revocation at issuance and use, including parent authority. Unknown labels remain only a development compatibility path. These regression cases now pass, and the full control-plane suite was rerun successfully.

Production startup previously permitted a missing managed-workload signing seed, generating a replacement issuer identity on restart. Startup now requires all three stable signing inputs: `BAP_SECRET_KEY`, `BAP_POLICY_SIGNING_SEED`, and `BAP_WORKLOAD_ISSUER_KEY`, validates their formats, and refuses ephemeral production authority. A real server restart preserved the public issuer key and reopened existing durable authority without reinitialization. Dashboard startup logging no longer embeds the administrator token in its URL.

The Docker build now copies the control-plane source explicitly and has a root `.dockerignore` excluding runtime state, credential paths, private-key formats and build outputs. An actual Docker build and approved image/package sources remain unqualified.

Broker fixes retain synchronous durable local audit while removing redundant foreground reporting after successful durable queueing, use bounded audit-tail reads, reuse a freshly verified policy snapshot, and avoid unnecessary PowerShell/git setup for eligible literal native reads. Interrupted audit appends are separated before the next record. Protected-policy, expiry, revocation and fallback behavior remain covered by regression tests.

## Original acceptance requirements

| Requirement | Verdict | Evidence and remaining boundary |
|---|---|---|
| 1. Standalone local startup | PASS, fixture scope | Actual control plane and gateway start without cloud/model calls; distinct agents enroll and authenticate sessions. |
| 2. Delegated read | BLOCKED for complete requirement | Authorized A reaches Orders 101. Entitlement is synthetic; independent requester authentication and a real managed launch are unqualified. |
| 3. Autonomous read | NOT RUN | No qualified owner/workload/trigger attribution flow. A human bearer used noninteractively is not autonomous acceptance. |
| 4. Presenter binding | PASS for fixture; BLOCKED for managed qualification | Wrong-key/keyless sibling processes fail on fresh grants; legitimate follow-up controls succeed. Fixture-memory keys do not prove custody against hostile same-user processes. |
| 5. Exact scope and default deny | PASS, exercised route | Other order, write, sibling/nested field and ungranted requests fail without prohibited backend operations. |
| 6. Lifecycle | PASS for exercised request checks | Real expiry, bounded/concurrent use, agent/user revocation and ended-session denial covered. Active workload termination and a fleet revocation SLA are NOT RUN. |
| 7. Enforcement and outage | PASS for exercised HTTP cases; host isolation BLOCKED | Direct unauthenticated access fails; issuer outage refuses issuance and consumption of an existing matching grant. Loopback service authentication does not establish OS containment. |
| 8. Independent reconstruction | PASS for fixture correlation; complete requirement BLOCKED | Scrubbed grant/policy/admission/result evidence correlates with independent backend records. Real requester/autonomous attribution remains absent. |
| 9. Real managed Claude Code | NOT RUN | No actual managed allowed/denied Orders run. |
| Future AgentCore | NOT RUN | No AWS deployment or acceptance run. |

`bap-edge/internal/managed/contract.go` explicitly states that no provider implements the managed contract and no command uses it. The managed APIs and portable libraries exist and are tested, but the ordinary enrollment/launcher flow has not demonstrated protected presenter-key generation, custody and use. These are product integration blockers, not gaps that synthetic fixture assertions can close.

## Executed checks

| Check | Result / evidence under `.test-tmp` |
|---|---|
| Updated real local Orders flow | **43 PASS, 0 FAIL** — `readiness/orders/results.json`; independent export `readiness/orders/audit.json` |
| Release-mode/startup/restart probes | **7 PASS, 0 FAIL** — `readiness/production-probes/results.json` |
| Full control-plane suite after session fixes | PASS — `readiness/controlplane-final.log` |
| Full edge and gateway suites | PASS — `local-validation/performance/final-edge-tests.log` and prior runner evidence; subsequent audit-tail changes passed focused audit/cmd checks |
| Full cchook and copilot suites | PASS — `readiness/cchook-full.log`, `readiness/copilot-full.log` |
| Four Node UI suites | PASS — `readiness/test_v3_controls.cjs.log`, `test_v3_discovery.cjs.log`, `test_activity_metrics.cjs.log`, `test_v3_admin.cjs.log` |
| Qualification helper unit tests | 3 PASS — `readiness/qualification-unit.log` |
| Release/startup helper tests | 10 PASS — `readiness/release-startup-unit.log`; installer/registry effects mocked |
| Selected local identity-boundary tests | 5 PASS — `readiness/identity-boundary.log`; no real IdP login |
| Recommendation wire integration | PASS — `readiness/recommendation-wire.log`; development-mode fixture, not human terminal acceptance |
| Supervised native job beyond legacy limit | PASS, 125.52 s — `readiness/long-job.log` |
| Documentation capability claim checker | PASS, 13 documents — `readiness/capability-claims.log` |
| Working-tree whitespace check | `git diff --check` passed; Git emitted line-ending conversion notices |

Commands are reproducible through the required broker, for example:

```powershell
bapedge.exe exec --shell pwsh 'python scripts/validate_local_orders.py --presenter --binary-dir .test-tmp/local-validation/bin --output .test-tmp/readiness/orders --expiry-wait'
bapedge.exe exec --shell pwsh 'python scripts/probe_production_readiness.py'
```

`scripts/run_local_orders_validation.ps1` builds and tests the resource fixture with cached toolchains and `GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`. The release-mode edge probe requires the separately built release-mode binary. No public package downloads were used. The result files identify the binaries actually exercised; rebuilding changes that provenance.

## Performance qualification

These measurements have distinct boundaries and must not be substituted for each other.

| Measurement | Samples | Median | p95 / range |
|---|---:|---:|---:|
| Grant issuance, local production-mode fixture | 45 | 4.731 ms | p95 17.659 ms; max 28.577 ms |
| Signed gateway read through real Orders fixture | 41 | 7.515 ms | p95 16.526 ms; max 30.945 ms |
| Optimized broker, development override comparison | 8 per binary | 260.291 ms after; 2387.765 ms before | After range 228.408–344.334 ms |
| Separate release-mode broker, repeat reads | 3 | 354.998 ms | Range 352.955–394.915 ms |
| Separate release-mode broker, first measured read | 1 | 9042.025 ms | Pre-execution 8869.559 ms |

The development comparison reduced median wall time by 89.1%; it does not qualify production enforcement performance. Release-mode repeat reads are substantially faster than the earlier seconds-scale behavior, but the initial 9.04-second observation is unresolved. Its measured bootstrap was 2.328 ms, child execution 92.360 ms and reporting 17.997 ms; most delay was elsewhere in pre-execution. No cause is asserted without finer attribution. Three repeat samples are insufficient for p95/p99 or a load SLA. The benchmark context label describes the outer human-enabled session; the candidate release binary itself excludes overrides.

Request revocation plus the next refused use took 45.66 ms in one local sample. This is not a maximum revocation or process-termination guarantee.

**Performance verdict:** local resource authorization operates in milliseconds; full broker latency and cold/tail behavior are not production-qualified. Evidence: `readiness/orders/results.json`, `local-validation/performance/final-comparison.json`, `readiness/production-probes/results.json`, `readiness/release-performance.json`.

## Release gates still open

1. Implement and qualify the managed provider/launcher integration, protected presenter-key custody, containment, real delegated requester identity and autonomous owner/trigger attribution; then execute the real Claude allowed/denied acceptance cases.
2. Attribute and resolve the observed 9-second release-mode pre-execution delay; qualify cold/warm p95/p99 under representative concurrency and durable audit conditions.
3. Produce matched, immutable release artifacts with actual commit/build provenance, then validate a clean supported installation, reboot/logon/crash recovery and actual deployment backup/restore. Fixture restart and mocked installer tests do not close these gates.
4. Qualify the intended deployment's TLS, network/OS isolation, persistent storage and corporate IdP. Verify Docker and dependency sources against the approved build environment before treating container delivery as qualified.

The local fixes and passing tests justify continued controlled validation. They do not justify a production-ready claim or a rollout of the current dirty-checkout artifacts.
