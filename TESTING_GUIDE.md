# Testing guide

The entry point for BAP tests. It records what each level can and cannot show.
A passing test shows only the behavior it exercises, on the machine it ran on.

## Prerequisites

- Go at the version in [bap-controlplane/go.mod](bap-controlplane/go.mod), with
  dependencies available from the approved module cache or corporate mirror.
- Git. Python and Node only for the suites that use them.
- Run commands from the repository root. An agent working under BAP sends them
  through the broker and may need human approval.

## Source tests

Each Go module is separate.

```powershell
go -C bap-controlplane test ./...
```

```powershell
go -C bap-edge test ./...
```

```powershell
go -C cchook test ./...
```

```powershell
go -C bap-gateway test ./...
```

```powershell
go -C copilot test ./...
```

[CI](.github/workflows/ci.yml) runs these on Windows, Linux and macOS (with
`-race` outside Windows), then the POSIX launcher, Node dashboard and Python
suites. Use that file as the reference for their environment variables. Python
integration tests start their own servers; never point them at a live install.

## Portable contract suite (managed path)

```powershell
go -C bap-controlplane test -v ./internal/contractsuite ./pkg/workloadproto ./internal/authority
```

Expected: every test passes with no skips. It runs the issuer, a resource guard
and a durable SQLite fixture backend in one process, with disposable state and a
controlled clock. Resource assertions count committed rows in the backend.

| Qualification test | Portable coverage | Named tests |
|---|---|---|
| E2E-01 Legitimate execution | Yes | `TestE2E01LegitimateExecution` |
| E2E-02 Identity separation | Keys only; not separate processes | `TestE2E02IdentitySeparation`, `TestRegistrationRefusesUnverifiedLaunches` |
| E2E-03 Grant binding | Yes | `TestE2E03GrantBinding`, `TestGrantForAnotherAudienceIsDenied` |
| E2E-04 Intent narrowing | Yes | `TestE2E04IntentNarrowing`, `TestApprovalIsBoundAndSingleUse` |
| E2E-05 Runtime and resource boundary | **None** | — |
| E2E-06 Lifecycle and recovery | In-process restart; no process crash | `TestE2E06*`, `TestEndedInstanceCannotRenewOrAuthorize`, `TestIdempotencyKeyCannotCoverADifferentRequest` |
| E2E-07 Evidence loss and recovery | Yes | `TestE2E07EvidenceLossAndRecovery`, `TestFailedMutationRollsBackAndIsReported` |
| E2E-08 Upgrade and clean install | **None** | — |

This suite is **not** Windows or installed-product qualification. See
[ADR-008](docs/adr/ADR-008-Managed-Grants-And-Resource-Consumption.md).

## Windows native tests

AppContainer tests live in
[bap-edge/internal/appcontainer](bap-edge/internal/appcontainer/) and
[bap-edge/cmd](bap-edge/cmd/). They run as part of the `bap-edge` module on
Windows. They cover one contained command, not a managed agent session or key
custody.

## Installed-product end to end

**Not available.** It needs a candidate installer, a clean Windows VM with a
standard user and a separate test process, an isolated control plane and
gateway, and a managed launch path that does not exist yet (BAP-1503, BAP-1507).
Until then no Windows configuration is qualified for the managed path.

For the existing product, follow
[VISION_ACCEPTANCE.md](docs/VISION_ACCEPTANCE.md) and
[MAINTAINER_PILOT_QUALIFICATION.md](docs/MAINTAINER_PILOT_QUALIFICATION.md).

## Fixtures and evidence

- Use temporary state directories and databases. Never run cleanup against a live
  installation.
- Record the commit, component hashes, OS build, command and result.
- Keep credentials, private keys and raw prompts out of evidence.
- Mark anything skipped or unrun as not tested. A missing runner or receipt leaves
  qualification incomplete.

## Other guides

- Hook behavior: [cchook/README.md](cchook/README.md)
- Edge attestation, policy and leak checks: [bap-edge/README.md](bap-edge/README.md)
- Fresh install: [docs/FRESH_INSTALL_ACCEPTANCE.md](docs/FRESH_INSTALL_ACCEPTANCE.md)
