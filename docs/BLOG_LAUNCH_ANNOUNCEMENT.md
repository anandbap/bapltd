# Where BAP stands: every capability, and how far it goes
## Identity, zero standing privilege and runtime authorization for AI agents

*Updated December 15, 2026. Describes the source at v1.15.1 (`e8e0cb70`).*

Coding agents now run shells, edit repositories, call internal APIs and query databases. By default they do all of it as the developer who launched them, with that developer's credentials. The Bounded Authority Plane (BAP) exists to change that.

This post lists what BAP does today, and where each part stops. It replaces our October launch post, which mixed shipped work with target state.

## Five ideas

1. **Every agent gets its own identity.** An action belongs to one running agent instance, not to the human who started it.
2. **Zero standing privileges.** An agent holds nothing that is useful after its task ends.
3. **Every protected action needs a permit or a grant.** A *permit* authorizes a command on the workstation. A *grant* is a signed, key-bound token that a gateway or resource verifies.
4. **Intent is never authority.** Prompts, plans and self-reports do not widen access. Policy does, or a person does.
5. **Don't depend on the agent cooperating.** Hooks are useful. A resource that refuses without a valid grant is better.

## How it fits together

```text
  Claude Code · Codex · Copilot · Antigravity · OpenCode · Python agents
                                 │
        hooks / plugins  ·  MCP  ·  terminal shims          (layers 1-3)
                                 │
                 bapedge: policy + execution broker          (layer 4)
                                 │  permit, or ask a human
                                 ▼
                          the workstation
                                 │
                                 │  grant + DPoP proof
                                 ▼
              BAP gateway  ·  BAP database proxy             (layer 5)
                                 │  verify, spend, record
                                 ▼
                         APIs  ·  PostgreSQL

        bapcontrolplane: enrollment · signed policy · grants
                 revocation · audit · dashboard
```

## The capability list

How to read the status column:

- **Delivered**: implemented in the source, with tests.
- **Delivered, limited**: implemented, with a boundary you need to know before relying on it.
- **Opt-in**: implemented, off by default.
- **Preview**: a demo, simulation or early surface. Not something to depend on.

"Delivered" describes the code. It is not a production certification; see [the last section](#are-we-production-ready).

### Agent identity

| Capability | Status | Notes |
|---|---|---|
| Workstation enrollment by one-time code | Delivered | Administrator issues the code |
| Workstation enrollment by device flow / OIDC sign-in | Delivered, limited | Not yet qualified against a customer's corporate IdP |
| Workstation proof key, host proof of possession | Delivered | |
| Per-instance Ed25519 key for each running agent | Delivered, limited | `bapedge identity run`. Assurance level `process`. Measured on Windows; the Linux implementation is not yet accepted on a real host. For single-user workstations; not yet qualified for shared or multi-user hosts. Same-user processes are not isolated from each other |
| Subagent identity, registered with a proof from the parent | Delivered | Up to 8 levels deep. A child is never more trusted than its parent |
| Delegation chain in grants (RFC 8693 `act`) | Delivered | |
| Assurance levels, with a per-gateway minimum | Delivered, limited | `--min-assurance`. `isolated` and `attested` are defined but no provider qualifies for them yet |
| SPIFFE-format instance identity, single trust domain | Delivered, limited | Minted by the control plane and bound to the instance key; carried in grants and as the URI SAN of database login certificates. No standard SVIDs, no published trust bundle, no SPIRE |
| TPM-backed attestation | Preview | Simulated quote code only |

### Permits and local authorization

| Capability | Status | Notes |
|---|---|---|
| Cedar policy evaluation on the workstation | Delivered | |
| Command decomposition and effect classification (bash, PowerShell, cmd) | Delivered, limited | Parser-based. Syntax it can't see through needs approval |
| Single-use, short-lived command permits | Delivered | Issued automatically where signed policy allows |
| Bounded workspace edit permits | Delivered | Default 25 edits / 600 seconds |
| Read-only inspection without prompts | Delivered | Credentials and out-of-workspace effects excluded |
| Human approval inbox | Delivered | `bapedge zsp approve <request-id>`, from a human terminal |
| Cross-folder trust at session, project or global scope | Delivered | `bapedge trust` / `untrust` / `permissions` |
| Step-up escalation with approval-fatigue throttling | Delivered | |
| Approval coach | Delivered | |
| Repeated-denial circuit breaker | Delivered | Warns, then halts an agent that keeps retrying |
| Audit (shadow) mode | Delivered | Logs what would have been refused |
| `why` / `policy test` explanations | Delivered | Shows the decision and the rule behind it |

### Execution and local protection

| Capability | Status | Notes |
|---|---|---|
| Execution broker (`bapedge exec`) and restricted shell (`bapsh`) | Delivered, limited | Governs what is routed through it |
| Windows AppContainer runner (`bapedge run`) | Delivered, limited | Not yet qualified for full interactive agent sessions |
| Linux bubblewrap runner | Preview | Written, not qualified |
| macOS Seatbelt runner | Preview | Seatbelt (native execution unverified) |
| Workspace egress allowlist and local egress proxy | Delivered, limited | Applies to traffic routed through it. Not host-wide |
| Protection of policy and agent-instruction files | Delivered | Hook and broker checks |
| Pinning and drift detection for skills, prompts and MCP tools | Delivered | `bapedge pin` |
| Workspace scan for prompt injection and drift | Delivered, limited | Pattern-based detection |
| Credential path protection and sensitive environment stripping | Delivered, limited | On governed paths |
| Canary honeytokens | Delivered, limited | Detects the token in inspected input. It does not watch the disk |
| File checkpoints and rollback | Delivered, limited | `bapedge rollback`. Covers the files BAP identified as targets of the command |
| Endpoint compliance reports, MDM profile generation, biometric step-up API | Preview | API surface; not qualified with Intune, Jamf or real authenticators |

### Grants and the resource side

| Capability | Status | Notes |
|---|---|---|
| Grants as OAuth 2.0 access tokens (RFC 9068), EdDSA | Delivered | |
| Proof of possession with DPoP (RFC 9449) | Delivered | A copied grant without its key is refused |
| Request body binding (RFC 9421, RFC 9530) | Delivered | |
| Exact action and resource scope (RFC 9396) | Delivered | |
| Single-use and counted grants, consumed atomically | Delivered, limited | Counted centrally, on a single control-plane node |
| Audience restriction (RFC 8707) | Delivered | |
| Token exchange endpoint (RFC 8693) | Delivered, limited | Registered scopes set the ceiling; grant rules, evaluated as Cedar with optional admin policies, narrow it |
| Introspection (RFC 7662) and AuthZEN 1.0 evaluation | Delivered | |
| JWKS, issuer metadata (RFC 8414), resource metadata (RFC 9728) | Delivered, limited | One issuer key; no automated rotation ring yet |
| Token Status List for offline revocation checks | Delivered, limited | Pull-based. Push (CAEP) is planned |
| Agent-type grant rules | Delivered, limited | Agent type is self-declared by the registering process |
| Delegated child grants with attenuation and use budgets | Delivered | A child can't exceed its parent |
| BAP gateway as a reverse-proxy enforcement point | Delivered, limited | Protects the routes placed behind it |
| Multi-tenant egress destination checks | Preview | GitHub REST calls under `/repos/` can be forwarded with a token held by the gateway, opt-in, tested against a fake GitHub only. Other destinations get a decision and no forwarding |
| Brokered downstream credentials (AWS, GitHub and others) | Preview | The exchange flow exists; it does not mint real provider credentials yet |
| Envoy `ext_authz` | Preview | Endpoint authorizes the path and method Envoy forwards, and is unit tested. Read-only requests. Not yet run against a real Envoy |
| SaaS token to session binding | Preview | Control-plane API |
| Signed intent records | Preview | Evidence only. An intent record never grants access |

### Database access

| Capability | Status | Notes |
|---|---|---|
| Short-lived client certificates for agent instances | Delivered, limited | No database password. Five minutes by default. The login CA is classical ECDSA P-256, outside the post-quantum work |
| PostgreSQL proxy with live authorization | Delivered, limited | Closes an open session within seconds of a rule being withdrawn |
| Statement-level audit against the agent instance | Delivered, limited | First 4 KB of each statement; not parameters or results |

See the [hands-on demo](DB_LOGIN_DEMO.md).

### Revocation and incident response

| Capability | Status | Notes |
|---|---|---|
| Revoke a grant, including its descendants | Delivered | |
| Revoke an agent instance and its whole subagent tree | Delivered | |
| Revoke a session, an agent or an application | Delivered | |
| Freeze or quarantine | Delivered | |
| Fleet-wide kill switch | Delivered | Reaches workstations through policy sync; no fleet-wide time SLA is claimed |
| Workstation deregistration | Delivered | |

### Policy management

| Capability | Status | Notes |
|---|---|---|
| Ed25519-signed policy bundles, bound to the machine | Delivered | |
| Pinned trust and signed key rotation | Delivered | |
| Live sync with offline fallback and signed leases | Delivered | |
| Permission toggles owned by the control plane | Delivered | Workstations are read-only |
| Cedar validation and draft-policy simulation | Delivered | |
| Developer recommendations for blocked calls | Delivered | An administrator approves them |
| Fleet permission suggestions | Delivered | |
| Workspace-scoped learning proposals | Delivered | `bapedge learn`; a person reviews and applies |
| Minimum edge version enforcement | Delivered | |
| Governance proposals and decision timeline | Preview | Control-plane API |
| Human approval for writes while identity is degraded | Delivered, limited | Approver sign-in can require MFA |

### Client integrations

| Client | Status |
|---|---|
| Claude Code (plugin, hooks, launcher) | Delivered |
| OpenAI Codex (plugin, launcher) | Delivered, limited |
| GitHub Copilot CLI (plugin, launcher) | Delivered, limited |
| Google Antigravity (plugin, launcher) | Delivered, limited |
| OpenCode (plugin, launcher) | Delivered, limited |
| Cursor, Gemini CLI, browser and SaaS adapters | Preview |
| BAP MCP server for any MCP client | Delivered, limited. Covers calls the client sends to it |
| Python SDK (sessions, grants, DPoP presentation) | Delivered, limited |

"Limited" for a client usually means its hook surface, its version or its approval flow decides how much BAP sees.

### Visibility and audit

| Capability | Status | Notes |
|---|---|---|
| Agent Watch dashboard: sessions, agents, activity, admin | Delivered | |
| Session review: prompts, decisions, timing | Delivered | Prompt capture is a signed policy setting |
| Per-layer evidence reporting | Delivered | A layer shows as observed only after real events arrive |
| Offline spool and re-delivery of audit events | Delivered | |
| Hash-chained audit log with verification | Delivered, limited | Tamper-evident against edits; not independently notarized |
| SIEM export (JSON and CEF) | Delivered, limited | Pull export |
| Notarization and WORM export | Preview | HMAC stand-in for a KMS, and a manifest rather than a write to immutable storage |
| Shadow AI discovery and disposition | Delivered, limited | Reports what its scanners can see |
| Pilot roster and onboarding coverage | Delivered | |
| Telemetry privacy minimization | Delivered, limited | See [telemetry privacy](TELEMETRY_PRIVACY.md) |

### Post-quantum

| Capability | Status | Notes |
|---|---|---|
| Hybrid TLS key exchange (X25519MLKEM768), observed | Delivered, limited | Where a proxy terminates TLS in front of BAP, BAP can't vouch for that leg |
| `require-hybrid` transport mode | Opt-in | Refuses classical-only connections. For deployments where BAP terminates its own TLS |
| ML-DSA-65 signed workstation credentials | Opt-in | RFC 9964. Proof keys are still Ed25519 |
| ML-DSA-65 signed grants and revocation list | Opt-in | `BAP_GRANT_SIG=ML-DSA-65`. Unit tested, not yet run in a deployment |
| ML-DSA policy signatures and audit checkpoints | Not yet | On the [plan](security/pqc-implementation-plan.md) |

We don't call BAP "quantum safe". Transport, identity, grants and audit each move separately, and we report them separately.

### Install and operations

| Capability | Status | Notes |
|---|---|---|
| User-mode install, no administrator rights for the core | Delivered | |
| `doctor`, `status`, `sweep` diagnostics and cleanup | Delivered | |
| Supervised background daemon | Delivered | |
| Control plane with durable single-node state (SQLite) | Delivered, limited | One replica |
| Semantic versioning with build metadata | Delivered | |

## What is not here yet

So nobody has to infer it:

- SPIRE or any external workload identity provider
- High availability or multi-region control plane
- KMS- or HSM-held signing keys
- Automated issuer key rotation
- mTLS between BAP components
- Push revocation
- Host-wide kernel enforcement. Landlock (not implemented), eBPF (simulation only), WFP (not implemented), Endpoint Security (not implemented), NetworkExtension (not implemented)

## What we're building next

1. A supported Envoy integration.
2. GitHub App installation tokens for the egress path, so no long-lived token sits even at the gateway.
3. SPIFFE identities from SPIRE as a grant actor, for agents running on servers and Kubernetes.
4. Temporal policy: "this agent read customer data, so no external calls for the rest of the session."

## Are we production ready?

Not yet. BAP is a **Windows pilot candidate**. The local end-to-end resource flow passed 43 of 43 checks in our [December 2 validation](PRODUCTION_READINESS_2026-12-02.md), and that same report lists the gates still open: managed agent launch with protected key custody, latency qualification, release provenance and recovery, and deployment qualification with a real IdP and TLS.

The status labels above were compiled from the source and the project's own readiness records. They are a map of the code, and your pilot should verify the parts you plan to rely on.

## Read further

- [Architecture and limitations](../ARCHITECTURE.md)
- [Grants and permits](GRANTS_AND_PERMITS.md)
- [Standards-based grants (ADR-012)](adr/ADR-012-Standards-Based-Grants.md)
- [Security assurance FAQ](FAQ_AND_SECURITY_ASSURANCE.md)
- [Onboarding](ONBOARDING.md)
