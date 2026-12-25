# Identity and grant status against the spec

Spec: `BAP_CODEX_IDENTITY_GRANT_SCALE_SPEC.md` (revision 2026-12-25, not in this repository). Reviewed 2026-12-25 on
`develop`, commit `6d4411e5` plus the uncommitted changes of
[the plan](../superpowers/plans/2026-12-25-close-assessment-gaps.md).

This is a source review, not a qualification: nothing here was run on a deployed service or an installed release.

- **in source:** the code is there; it may have unit tests.
- **partial:** some of the item is there; the next step says what is not.
- **missing:** known not to be built.
- **not checked:** nobody looked closely enough to say.

**P0** marks the ten items to do first. It replaces the spec's own priority.

## Not measured

| What | State |
|---|---|
| One-node and three-node throughput, p50/p99, lock statistics | NOT_RUN: run the "Cluster Test" workflow on the merged commit |
| Cluster tests, SPIRE interop tests | NOT_RUN for these changes |

## Identity

| ID | Status | P0 | Evidence | Next step |
|---|---|---|---|---|
| ID-01 Agent definition and lifecycle | not checked | | [registry](../../bap-controlplane/internal/api/handlers.go) | Audit owner, version approval and tenant |
| ID-02 Issued instance identity | in source | | [instances](../../bap-controlplane/internal/instances/registry.go) | `bapedge run claude` registers one and does not start without it; check on Windows |
| ID-03 Instance key proof and custody | partial | | [ADR-013](../adr/ADR-013-Agent-Instance-Identity.md) | Key custody is the same user account (see RT-05) |
| ID-04 Nested agents | in source | | [strong_test](../../perf/cluster/strong_test.go) | Run in CI |
| ID-05 Assurance levels | partial | | [ADR-013](../adr/ADR-013-Agent-Instance-Identity.md) | Only `process` for local agents; hook sessions are labels |
| ID-06 External SPIFFE | partial | | [federation](../../bap-controlplane/internal/api/federation.go) | JWT-SVID only here; X.509-SVID not checked; run SPIRE interop |
| ID-07 Keycloak/OIDC human federation | partial | | [sign-in](../admin-and-workload-identity.md) | Qualify with a Keycloak fixture |
| ID-08 Administrators, reviewers, tenants | partial | P0 | [sign-in](../admin-and-workload-identity.md) | Named admin and viewer exist; separation of duties and tenant isolation do not |
| ID-09 Autonomous service identity | missing | P0 | [plan](../superpowers/plans/2026-12-25-close-assessment-gaps.md) | Design mandates; choose the first workflow |
| ID-10 AWS workload federation | missing | P0 | [plan](../superpowers/plans/2026-12-25-close-assessment-gaps.md) | Needs an AWS test account and role |
| ID-11 Other cloud and CI profiles | not checked | | | Audit after ID-10 |
| ID-12 Generic OIDC adapter | partial | | [sign-in](../admin-and-workload-identity.md) | Qualify Entra and Okta one at a time |
| ID-13 SCIM | missing | | [plan](../superpowers/plans/2026-12-25-close-assessment-gaps.md) | Choose the identity provider |

## Grant

| ID | Status | P0 | Evidence | Next step |
|---|---|---|---|---|
| GR-01 One token service | in source | | [oauth](../../bap-controlplane/internal/api/oauth.go) | Independent client conformance test |
| GR-02 Subject, actor, bounded target | partial | P0 | [grant rules](../../bap-controlplane/internal/api/grant_rules.go) | Every instance grant names one action and resource; subject and actor not re-reviewed |
| GR-03 Default deny with Cedar | partial | P0 | [policy](../../bap-controlplane/internal/policy) | On for a new production install; off for existing, development and ephemeral ones |
| GR-04 Expiry and proof of possession | in source | | [gateway verification](../../bap-gateway/grantverify.go) | Independent verifier test |
| GR-05 Atomic single use | in source | | [cluster_test](../../perf/cluster/cluster_test.go) | Run in CI |
| GR-06 Attenuation and cascade revoke | in source | | [strong_test](../../perf/cluster/strong_test.go) | Run in CI |
| GR-07 Signed human approval | partial | | [ADR-011](../adr/ADR-011-Approving-Degraded-Writes.md) | Audit MFA/step-up and resume-once |
| GR-08 Low-risk permits | not checked | | [grants and permits](../GRANTS_AND_PERMITS.md) | Audit |
| GR-09 Revocation and residual window | partial | | [cluster_test](../../perf/cluster/cluster_test.go) | State the window for active downstream sessions |
| GR-10 Stored consent | missing | P0 | [plan](../superpowers/plans/2026-12-25-close-assessment-gaps.md) | Design first |
| GR-11 Unattended mandate | missing | | [plan](../superpowers/plans/2026-12-25-close-assessment-gaps.md) | Design with ID-09 |
| GR-12 Resource catalog and credential broker | missing | P0 | [plan](../superpowers/plans/2026-12-25-close-assessment-gaps.md) | Choose the first connector |
| GR-13 Enterprise secrets custody | not checked | | | Audit after GR-12 |

## Runtime

| ID | Status | P0 | Evidence | Next step |
|---|---|---|---|---|
| RT-01 Independent gateway | in source | | [apis_test](../../bap-gateway/apis_test.go) | Probe the direct backend path on a deployment |
| RT-02 Credentials away from agents | partial | | [cluster compose](../../perf/cluster/docker-compose.yml) | Gateway holds a static backend token: label it as standing |
| RT-03 Permit to OS effect | partial | | [exec](../../bap-edge/cmd/exec.go) | Effect-level set is not the grant-to-runner path |
| RT-04 Five-layer probes | not checked | | [architecture](../../ARCHITECTURE.md) | Probe with no hook |
| RT-05 Protected identity service | partial | P0 | [identityd](../../bap-edge/internal/identityd) | Run it under its own account; needs an admin install |
| RT-06 Agent with no endpoint daemon | partial | | [loadgen](../../perf/loadgen/main.go) | Show it with an external identity |
| RT-07 Supported action manifests | not checked | | | Audit |
| RT-08 MCP gateway and A2A | not checked | | | A2A is recommended against for now |
| RT-09 SDK quickstarts | not checked | | [quickstart](../../quickstart/smoke.py) | Audit |
| RT-10 Independent products | not checked | | | Audit |

## Control plane

| ID | Status | P0 | Evidence | Next step |
|---|---|---|---|---|
| CP-01 Shared authority | partial | | [cluster](../../bap-controlplane/internal/api/cluster.go) | Approver sign-ins in progress are per node |
| CP-02 Stateless replicas | partial | P0 | [cluster](../../bap-controlplane/internal/api/cluster.go) | One lock serializes writes; decide from measurements |
| CP-03 Event ingestion | not checked | | [cluster_test](../../perf/cluster/cluster_test.go) | Audit backpressure and recovery |
| CP-04 Fleet freshness | partial | | [cluster](../../bap-controlplane/internal/api/cluster.go) | Discovery and watch-mode observations are per node |
| CP-05 Dashboard with joined trace | partial | | [dashboard](../../bap-controlplane/internal/dashboardui) | A refused use names the instance the grant was issued to; check the joined view on a deployment |
| CP-06 Performance proof | partial | P0 | [perf/cluster](../../perf/cluster/README.md) | Run Cluster Test and record the numbers |
| CP-07 Tenant isolation and roles | partial | | [sign-in](../admin-and-workload-identity.md) | No tenants inside one control plane |
| CP-08 Signing keys and encryption | not checked | | | Audit |
| CP-09 Management API and portability | not checked | | | Audit |
