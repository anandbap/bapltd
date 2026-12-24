# Control plane HA, phase 0: cluster test harness

> Executed inline with superpowers:executing-plans.

**Goal:** A harness on a free GitHub runner that builds from the branch, records a single-node baseline and holds the two-node tests that phase 3 must turn green.

**Spec:** `docs/superpowers/specs/2026-12-24-controlplane-ha-design.md`

## Global constraints

- No change to control plane, gateway or edge code.
- Nothing is committed or pushed without the user's say.
- Tests use the Go standard library only and skip when `BAP_NODES` is unset.
- A known gap fails the run if it starts passing, or fails for a different reason.

## Review focus

- A harness fault (node down, bad setup) read as an expected gap: transport errors and setup steps call `t.Fatal`; each gap names the reason it expects.
- Proof URLs: clients connect to a node but send `Host: lb:8080`, the shared issuer.
- The baseline must not pass through the load balancer: it sets the issuer to `cp1`.
- A 2-vCPU private-repo runner: CPU caps and the setup line record the core count.
- Secrets are generated per run and never written to the report artifact.

## Tasks

1. `perf/cluster/{Dockerfile,docker-compose.yml,nginx.conf}`: `cp1`-`cp3`, `lb`, `gateway`, `agents`.
2. `perf/cluster/{go.mod,harness_test.go,cluster_test.go}`: three checks that pass today, seven known gaps.
3. `perf/cluster/run.sh correctness|baseline|up|down` (`up` leaves the dashboards reachable in a Codespace), `.github/workflows/cluster-test.yml`, `perf/cluster/README.md`.
4. Verify: `go vet ./...` in `perf/cluster`; then the workflow, which needs a push.

Device login and write approvals across nodes are not covered: both need an identity provider. They are added in phase 2d.
