# BAP — Post-Quantum Cryptography and Crypto-Agility Implementation Specification

## 1. Objective

Extend the BAP / Agent Watch platform to support post-quantum cryptography (PQC), hybrid cryptographic operations and algorithm-independent trust management.

BAP must progressively protect agent identity, workload identity, communication channels, authorization grants and audit evidence against emerging quantum computing threats.

The implementation must preserve BAP's existing architectural principles:

- Zero Standing Privileges (ZSP).
- Verifiable agent and workload identity.
- Short-lived authorization grants.
- SPIFFE/SPIRE-based identity.
- Mutual TLS authentication.
- Cedar-based authorization.
- Centralized policy enforcement.
- Cryptographically verifiable audit.
- Windows and Linux support.
- On-premises and AWS deployment support.

Post-quantum capabilities must be integrated into the existing platform, not implemented as a disconnected demonstration.

## 2. Instructions to Codex

Before making any changes:

1. Inspect the entire existing repository.
2. Identify all cryptographic operations, dependencies and trust boundaries.
3. Identify the current Go version and supported deployment platforms.
4. Identify existing certificate issuance, rotation and validation mechanisms.
5. Identify all TLS clients, servers, proxies and termination points.
6. Identify STS grant formats, signing algorithms and verification paths.
7. Identify audit signing and integrity mechanisms.
8. Identify SPIRE, Envoy, AWS KMS and other relevant dependency versions.
9. Review existing tests, threat models and architectural documentation.
10. Produce an implementation plan identifying exact files and components requiring modification.

Verify current algorithm and API availability against official Go, NIST, SPIFFE, SPIRE and AWS documentation.

Do not assume that a cryptographic algorithm supported by Go is automatically supported by SPIRE, Envoy, JWT libraries, AWS KMS or external relying parties.

Reuse existing components wherever possible. Avoid unnecessary refactoring.

## 3. Target Architecture

Introduce a logical Cryptographic Trust Layer shared across BAP components.

The layer shall provide:

- Cryptographic algorithm registry.
- Cryptographic security profiles.
- Signing and verification interfaces.
- Key provider abstraction.
- TLS configuration management.
- Cryptographic capability discovery.
- Trust bundle management.
- Cryptographic posture reporting.
- Algorithm lifecycle management.
- Downgrade prevention.
- Cryptographic audit telemetry.

The layer must integrate with:

- HookWatch.
- Agent Runtime.
- Agent Registry.
- SPIFFE/SPIRE integration.
- Security Token Service.
- Cedar policy engine.
- Enforcement proxies.
- Administrative control plane.
- Audit infrastructure.

Preserve existing agent IDs, workload IDs, SPIFFE URIs and authorization semantics.

## 4. Cryptographic Standards

Use standardized cryptographic algorithms and established implementations.

| Standard | Algorithm | Purpose |
|---|---|---|
| NIST FIPS 203 | ML-KEM | Key establishment |
| NIST FIPS 204 | ML-DSA | Digital signatures |
| NIST FIPS 205 | SLH-DSA | Optional long-term signatures |
| TLS 1.3 | Hybrid classical/PQC key exchange | Transport security |
| AES-256-GCM | Symmetric encryption | Data protection |
| SHA-256 / SHA-384 | Cryptographic hashing | Integrity |

Prefer native Go cryptographic libraries.

Where native support is unavailable, evaluate maintained implementations such as Cloudflare CIRCL.

Do not implement cryptographic primitives from scratch.

Do not claim FIPS compliance solely because a FIPS-standardized algorithm is used. Validate cryptographic module certification separately.

## 5. Cryptographic Security Profiles

Implement centrally managed, versioned security profiles.

### Profile A: Classical

Maintain existing cryptographic behavior for legacy environments.

### Profile B: Hybrid PQC

Require hybrid post-quantum TLS key establishment.

Permit existing classical SPIFFE certificates.

Support PQC or hybrid signatures for internal BAP artifacts where interoperability has been validated.

### Profile C: PQC Strict

Require quantum-resistant key establishment and authentication.

Require quantum-resistant authorization grant signatures.

Reject classical-only authentication and signing.

Enable only when all relevant trust components support the required algorithms.

### Profile D: Migration

Support explicitly authorized classical and PQC environments during migration.

Every fallback must be observable and auditable.

Fallback must never occur silently.

### Proposed configuration

```yaml
cryptography:
  profile: hybrid-pqc
  policy_version: 1

  transport:
    minimum_tls_version: "1.3"
    key_exchange_groups:
      - X25519MLKEM768
    allow_classical_fallback: false

  identity:
    certificate_profile: classical
    pqc_certificates_enabled: false

  grants:
    signature_profile: classical
    preferred_pqc_algorithm: ML-DSA-65

  audit:
    pqc_checkpoints_enabled: false
    checkpoint_algorithm: ML-DSA-65

  enforcement:
    fail_closed: true
    report_negotiated_algorithms: true
    audit_policy_violations: true
```

Adapt configuration names to existing BAP conventions.

Reject invalid, unsupported or internally inconsistent profiles during startup.

## 6. Phase 1 — Quantum-Resistant Transport

### Requirements

Enable hybrid classical/post-quantum TLS key establishment across supported BAP communication paths.

Prioritize X25519 combined with ML-KEM-768 using standardized TLS negotiation.

Preserve existing SPIFFE X.509 SVID authentication.

Do not require certificate replacement in this phase.

### Communication paths

Inventory and protect applicable connections:

- HookWatch to control plane.
- Agent Runtime to control plane.
- Agent Runtime to STS.
- Agent Runtime to enforcement proxy.
- Control plane to internal services.
- Service-to-service communication.
- Administrative APIs.
- Audit ingestion.

For each connection, identify whether TLS terminates in Go, Envoy, a load balancer, an external service or another component.

### Enforcement

For strict hybrid transport:

- Require TLS 1.3.
- Restrict negotiated key exchange groups to approved hybrid groups.
- Reject unsupported peers.
- Preserve certificate chain validation.
- Preserve SPIFFE identity validation.
- Preserve mutual authentication.
- Prevent silent classical downgrade.

Use verified TLS negotiation information for cryptographic posture reporting.

If the Go version does not expose required negotiated information, document the limitation and use supported enforcement or instrumentation mechanisms.

Never infer negotiated algorithms solely from configured preferences.

Review TLS session resumption and ensure it does not bypass required cryptographic posture guarantees.

### Acceptance criteria

- Two supported BAP components successfully establish hybrid PQC mTLS.
- Existing SPIFFE certificates remain valid.
- Existing identity and authorization flows continue functioning.
- Classical-only peers are rejected under strict hybrid policy.
- Invalid certificates and incorrect SPIFFE identities remain rejected.
- TLS termination boundaries are documented.
- Negotiated or enforced cryptographic posture is observable.

## 7. Phase 2 — Crypto-Agile Signing and Key Management

Create reusable cryptographic interfaces following existing Go package conventions.

Illustrative interface:

```go
type Signer interface {
    Algorithm() string
    KeyID() string
    Sign(ctx context.Context, message []byte) ([]byte, error)
}

type Verifier interface {
    Algorithm() string
    Verify(
        ctx context.Context,
        keyID string,
        message []byte,
        signature []byte,
    ) error
}
```

Adapt interfaces to existing cryptographic abstractions and provider requirements.

Explicitly distinguish signing raw messages from signing precomputed digests.

### Key providers

Support extensible providers:

- Existing BAP key provider.
- Native Go cryptographic provider.
- AWS KMS provider.
- Software-backed development provider.
- Future HSM or enterprise key management provider.

Verify provider-specific algorithm support.

Private keys must never be exported from non-exportable key providers.

### Algorithm registry

Maintain metadata for:

- Algorithm identifier.
- Algorithm family.
- Security category.
- Supported operations.
- Provider availability.
- Public key encoding.
- Signature encoding.
- Lifecycle status.
- Approved security profiles.

Lifecycle states:

- Experimental.
- Active.
- Deprecated.
- Disabled.

Prevent algorithm confusion, key-type confusion and untrusted algorithm selection.

## 8. Phase 3 — Quantum-Resistant STS Grants

Extend the existing BAP STS to support quantum-resistant grant signing.

Evaluate ML-DSA-65 as the preferred initial PQC signature algorithm.

Preserve existing grant semantics:

- Agent identity.
- Workload identity.
- Audience.
- Resource.
- Authorized action.
- Issuance time.
- Expiration time.
- Unique grant identifier.
- Policy decision reference.
- Existing proof-of-possession or binding requirements.

Do not increase grant lifetime to accommodate PQC.

### Grant signature modes

Support:

1. Existing classical signatures.
2. ML-DSA signatures.
3. Hybrid classical and ML-DSA signatures.

Use standardized token encodings and registered algorithm identifiers wherever supported.

If standardized hybrid encoding is unavailable in the existing token ecosystem, document the limitation and implement an isolated experimental profile rather than inventing a production cryptographic protocol.

### Hybrid verification

When a hybrid signature is required:

- Both signatures must be present.
- Both signatures must validate.
- Both signatures must bind to the same canonical payload.
- Both signing keys must be authorized.
- The signature profile must be protected against modification.
- Removing either signature must invalidate the grant.

### Additional controls

- Enforce algorithm allowlists.
- Prevent unsigned grants.
- Reject unknown key IDs.
- Reject expired grants.
- Reject incorrect audiences.
- Preserve existing replay protection.
- Preserve existing revocation semantics.
- Support key rotation.
- Prevent classical-only grants from satisfying PQC-required policies.

### Performance

Measure:

- Grant issuance latency.
- Verification latency.
- Grant size.
- HTTP and gRPC metadata limits.
- KMS request throughput.
- KMS latency and cost.
- CPU and memory utilization.

Do not introduce an external KMS call for every grant without evaluating throughput, availability and operational cost.

## 9. Phase 4 — Cryptographic Posture and Cedar Authorization

Introduce a trusted cryptographic posture model.

Illustrative attributes:

```json
{
  "crypto_profile": "hybrid-pqc",
  "tls_version": "1.3",
  "key_exchange": "X25519MLKEM768",
  "identity_signature": "ECDSA",
  "grant_signature_profile": "classical",
  "pqc_transport": true,
  "pqc_identity": false,
  "pqc_grant": false,
  "fallback_used": false
}
```

These attributes must originate from trusted enforcement components, not arbitrary agent-supplied metadata.

Bind posture information to the authenticated session or request.

Do not allow an agent to self-declare quantum-resistant status.

### Cedar integration

Extend authorization context to support cryptographic requirements.

Illustrative policy:

```cedar
forbid (
    principal,
    action,
    resource
)
when {
    resource.requiresPQCTransport == true &&
    context.crypto.pqcTransport == false
};
```

Adapt the policy to the existing Cedar schema and entity model.

Validate missing attributes explicitly and ensure policy evaluation errors cannot result in authorization bypass.

### Example policies

- Production database access requires PQC transport.
- Sensitive financial resources require PQC-signed grants.
- Privileged administrative operations require an approved cryptographic profile.
- Legacy resources may permit classical transport through explicitly approved exceptions.

Missing or unverifiable posture must fail closed for resources requiring PQC.

## 10. Phase 5 — Quantum-Resistant Agent and Workload Identity

Implement an experimental PQC certificate capability.

Do not replace the existing production SPIRE trust hierarchy automatically.

### Requirements

Evaluate:

- ML-DSA X.509 certificate issuance.
- ML-DSA certificate signing requests.
- Certificate chain validation.
- TLS client authentication.
- TLS server authentication.
- SPIFFE URI SAN validation.
- SVID rotation.
- Trust bundle distribution.
- SPIRE integration.
- Envoy compatibility.
- AWS Private CA compatibility.
- Windows and Linux interoperability.

### Migration model

Maintain existing classical trust infrastructure.

Introduce an isolated experimental PQC trust hierarchy.

Support controlled coexistence of classical and PQC credentials where the identity infrastructure permits it.

Preserve existing SPIFFE identities.

Ensure trust profile selection cannot be influenced by an untrusted peer.

A PQC leaf certificate signed through a classical-only trust chain must not be reported as fully quantum-resistant identity.

Validate the entire authentication path.

### Production gate

Do not enable PQC identity by default until certificate issuance, rotation, verification, trust distribution, revocation mechanisms and proxy interoperability are validated.

If SPIRE does not support the required algorithms, document the gap rather than bypassing SPIFFE trust validation.

## 11. Phase 6 — Quantum-Resistant Audit Evidence

Extend the existing audit infrastructure to support long-term cryptographic integrity.

Protect applicable records:

- Agent registration.
- Agent card publication.
- Identity lifecycle events.
- Authorization decisions.
- STS grant issuance.
- Grant revocation.
- Administrative actions.
- Action execution receipts.
- Cryptographic policy changes.

Prefer PQC-signed batch checkpoints over signing every individual event when appropriate.

### Audit checkpoint contents

- Checkpoint identifier.
- Previous checkpoint hash.
- Event range.
- Event count.
- Merkle root or existing integrity-chain root.
- Timestamp.
- Signing algorithm.
- Signing key identifier.
- Digital signature.
- Cryptographic policy version.

Use deterministic canonicalization and domain separation.

Provide an independent verification utility capable of validating exported audit evidence without access to private signing keys.

Preserve historical verification keys and relevant trust metadata across rotations.

Document how historical evidence is re-anchored when algorithms are deprecated.

## 12. Phase 7 — Administrative Visibility

Extend the existing BAP administration interface.

Provide visibility into:

- Active cryptographic profile.
- Agent cryptographic capabilities.
- Verified agent cryptographic posture.
- PQC transport coverage.
- Classical-only connections.
- Certificate algorithms.
- STS signing algorithms.
- Trust hierarchy status.
- Cryptographic policy violations.
- Downgrade attempts.
- Unsupported components.
- Key rotation status.
- Audit checkpoint verification.

Display transport, identity, grant and audit protection independently.

Do not represent an agent as fully quantum-resistant merely because it supports hybrid TLS.

Support administrative controls to:

- Assign approved cryptographic profiles.
- Require PQC for selected resources.
- Disable deprecated algorithms.
- Manage migration exceptions.
- Revoke affected grants using existing mechanisms.
- Stop agents using existing administrative controls.

## 13. Observability

Integrate with existing OpenTelemetry and metrics infrastructure.

Suggested metrics:

```text
bap_crypto_tls_handshakes_total
bap_crypto_tls_handshake_duration_seconds
bap_crypto_pqc_connections_total
bap_crypto_downgrade_attempts_total
bap_crypto_policy_denials_total
bap_crypto_signature_operations_total
bap_crypto_signature_duration_seconds
bap_crypto_verification_failures_total
bap_crypto_grant_size_bytes
bap_crypto_certificate_size_bytes
bap_crypto_key_rotation_total
bap_crypto_audit_checkpoint_total
```

Use bounded metric labels such as component, algorithm, profile and outcome.

Do not use individual agent IDs, grant IDs or certificate serial numbers as high-cardinality metric labels.

Never log private keys, session secrets, raw credentials or reusable authorization grants.

## 14. Threat Model Extensions

Extend the existing BAP threat model with:

| Threat | Mitigation |
|---|---|
| Harvest now, decrypt later | Hybrid PQC TLS |
| Future classical signature forgery | ML-DSA signatures |
| Cryptographic downgrade | Strict negotiation and policy enforcement |
| Signature stripping | Mandatory verification of both hybrid signatures |
| Algorithm confusion | Explicit algorithm and key binding |
| Forged posture claims | Trusted session-bound posture |
| Compromised signing keys | Rotation, revocation and protected key providers |
| Oversized PQC payload denial of service | Input limits and resource controls |
| Legacy proxy termination | End-to-end trust boundary inventory |
| Audit evidence forgery | PQC-signed checkpoints |
| Dependency incompatibility | Capability discovery and production gates |
| Cryptographic implementation vulnerabilities | Maintained libraries and dependency scanning |

PQC must not weaken existing authorization, identity verification or administrative controls.

## 15. Testing Requirements

### Unit tests

- Algorithm registry.
- Profile validation.
- Key provider behavior.
- Signature generation and verification.
- Invalid signatures.
- Unsupported algorithms.
- Incorrect key types.
- Hybrid signature stripping.
- Key rotation.
- Cryptographic posture validation.
- Audit checkpoint verification.

### Integration tests

- Hybrid PQC mTLS.
- Classical-only peer rejection.
- Existing SPIFFE identity validation.
- STS grant issuance and verification.
- Cedar posture-based authorization.
- Agent registration.
- Certificate rotation.
- Grant revocation.
- Administrative agent stop.
- Audit verification.
- AWS and on-premises deployment compatibility.

### Negative tests

- Invalid certificate.
- Incorrect SPIFFE URI.
- Expired grant.
- Incorrect audience.
- Missing hybrid signature.
- Forged posture.
- Unknown algorithm.
- Unsupported key provider.
- Attempted downgrade.
- Oversized signature.
- Malformed certificate.
- Tampered audit checkpoint.
- Missing required cryptographic context.

### Performance tests

Benchmark classical and PQC configurations using:

- 25 agents for functional demonstration.
- 100 concurrent agents.
- 1,000 concurrent agents.
- 3,000 simulated agents.

Measure p50, p95 and p99 latency, throughput, CPU, memory, network overhead, certificate rotation traffic and grant sizes.

Use measured results rather than assumed performance improvements.

## 16. Demonstration Scenarios

### Demo 1 — Quantum-resistant communication without certificate replacement

Start existing BAP components using their current SPIFFE certificates.

Enable hybrid PQC transport.

Demonstrate successful authenticated communication and verified cryptographic posture.

### Demo 2 — Downgrade prevention

Attempt to connect using a classical-only client.

Demonstrate rejection under the hybrid-required profile.

Show the corresponding audit event.

### Demo 3 — Quantum-resistant Zero Standing Privileges

Register an agent.

Authenticate the agent.

Request a short-lived authorization grant.

Issue a PQC-signed or validated hybrid-signed grant.

Execute an authorized action.

Demonstrate expiration and rejection of subsequent unauthorized access.

### Demo 4 — Cryptographic posture-based authorization

Configure a production resource to require PQC transport.

Demonstrate denial over classical transport.

Demonstrate successful authorization over verified hybrid transport.

### Demo 5 — Quantum-resistant audit

Generate audit records.

Create a PQC-signed checkpoint.

Verify the checkpoint independently.

Modify an exported audit record and demonstrate verification failure.

### Demo 6 — Experimental PQC identity

Where dependency support permits, issue and validate a PQC certificate.

Preserve the original SPIFFE identity.

Demonstrate successful authentication and rotation.

Clearly label unsupported or experimental capabilities.

## 17. Implementation Constraints

- Do not rewrite BAP.
- Do not replace SPIRE unnecessarily.
- Do not introduce custom cryptographic primitives.
- Do not introduce undocumented production cryptographic protocols.
- Do not weaken mTLS validation.
- Do not weaken Zero Standing Privileges.
- Do not extend credential lifetime.
- Do not silently downgrade algorithms.
- Do not trust agent-supplied cryptographic posture.
- Do not hardcode cryptographic algorithms across business logic.
- Do not store private keys in source code or configuration.
- Do not claim full quantum resistance for partially protected systems.
- Maintain backward compatibility through explicit security profiles.
- Preserve existing functionality and regression tests.
- Prefer incremental, independently testable commits.

## 18. Required Deliverables

Produce:

1. Existing cryptographic architecture inventory.
2. Dependency and algorithm compatibility matrix.
3. Updated architecture documentation.
4. Cryptographic Trust Layer implementation.
5. Hybrid PQC transport implementation.
6. Cryptographic profile configuration.
7. STS signing and verification extensions.
8. Cedar cryptographic posture integration.
9. PQC audit checkpoint implementation.
10. Experimental PQC certificate implementation, where supported.
11. Administrative visibility enhancements.
12. Updated threat model.
13. Unit and integration tests.
14. Performance benchmark results.
15. Demonstration scripts.
16. Deployment instructions.
17. Migration and rollback instructions.
18. Known limitations and production readiness assessment.

Suggested documentation locations:

```text
docs/security/pqc-architecture.md
docs/security/crypto-inventory.md
docs/security/crypto-profiles.md
docs/security/pqc-compatibility.md
docs/security/pqc-threat-model.md
docs/security/pqc-migration.md
docs/security/pqc-benchmarks.md
docs/security/pqc-demo.md
```

Adapt paths to the existing repository structure.

## 19. Implementation Order

### Milestone 1 — Foundation

- Repository assessment.
- Dependency verification.
- Cryptographic inventory.
- Crypto-agile configuration.
- Hybrid PQC TLS.
- Downgrade prevention.
- Transport telemetry.

### Milestone 2 — Authorization

- Signing abstraction.
- Key provider abstraction.
- PQC STS signatures.
- Trusted cryptographic posture.
- Cedar enforcement.

### Milestone 3 — Evidence

- PQC audit checkpoints.
- Independent audit verification.
- Administrative visibility.
- Performance benchmarks.

### Milestone 4 — Identity

- Experimental PQC certificate hierarchy.
- SPIRE compatibility validation.
- Certificate lifecycle testing.
- Production migration readiness assessment.

## 20. Definition of Done

BAP shall demonstrate quantum-resistant transport without requiring replacement of existing SPIFFE certificates.

BAP shall support configurable cryptographic policies and prevent unauthorized downgrade.

BAP shall support quantum-resistant authorization grant signing wherever the selected token format and providers permit.

BAP shall enforce resource-specific cryptographic requirements using trusted posture information.

BAP shall support independently verifiable PQC-protected audit evidence.

Existing identity, authorization, revocation and Zero Standing Privileges capabilities must continue to function.

All experimental or unsupported capabilities must be clearly documented.

## 21. Execution Instructions

Begin with repository discovery and architecture assessment.

Present:

- Current cryptographic architecture.
- Identified security gaps.
- Dependency compatibility findings.
- Exact files requiring modification.
- Proposed implementation sequence.
- Risks and blockers.

Then implement Milestone 1 and run the complete regression suite.

Continue through subsequent milestones when prerequisites are satisfied.

If a dependency blocks a capability, document the blocker and continue with independent implementation work. Do not substitute insecure workarounds.

At the completion of each milestone, report:

- Files changed.
- Capabilities implemented.
- Tests executed.
- Test results.
- Performance findings.
- Remaining limitations.
- Next implementation steps.

The final implementation must be functional, testable and integrated into the existing BAP platform, rather than consisting solely of documentation, placeholder interfaces or mocked cryptographic behavior.
