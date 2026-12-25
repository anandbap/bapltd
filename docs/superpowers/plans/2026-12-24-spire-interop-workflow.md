# SPIRE interop test workflow (plan)

Goal: check in GitHub Actions that BAP accepts an identity issued by a real SPIRE server, and still works on its own identity when there is no SPIRE.

## Where things stand

- `POST /oauth2/token` already exchanges a SPIRE JWT-SVID for a BAP grant when `BAP_FEDERATED_SPIFFE_BUNDLES` names its trust domain (`internal/api/federation.go`).
- `TestFederatedSPIRETokenExchange` covers that with a homemade ES256 key. Nothing runs real SPIRE.
- `tests/test_spiffe_tpm_kernel_sandboxing.py` is skipped entirely (its endpoints were removed). Do not use it for this: it would pass without testing anything.
- BAP does not detect SPIRE or call its Workload API. "Uses SPIRE when available" is only true in the sense that an operator configures the bundle.
- The bundle is read once per trust domain and never refreshed, so a SPIRE key rotation breaks exchange until restart.

## Phase 1: test what exists (no product code)

New file `.github/workflows/spire-interop.yml`, following `cluster-test.yml`: `workflow_dispatch` plus PR path filters (`bap-controlplane/**`, `perf/spire/**`, the workflow file), `permissions: contents: read`, `timeout-minutes: 15`.

Images come from repository variables `BAP_SPIRE_SERVER_IMAGE` and `BAP_SPIRE_AGENT_IMAGE` (approved mirror), with a pinned SPIRE version as the default. Go is set up as in `ci.yml` (`go-version-file: bap-controlplane/go.mod`, `GOTOOLCHAIN: local`).

Files: `perf/spire/docker-compose.yml`, `server.conf`, `agent.conf`, `run.sh`.

`run.sh`:

1. Start the SPIRE server, trust domain `spire.test`, key type `ec-p256` set explicitly.
2. Start the agent with join-token attestation.
3. Register one entry: `spiffe://spire.test/ns/ci/sa/payments-worker`, selector `unix:uid:<uid>`.
4. Fetch a JWT-SVID through the Workload API (`docker exec` in the agent container: `spire-agent api fetch jwt -audience http://localhost:8080`). Retry until the entry has synced.
5. Export the bundle: `spire-server bundle show -format spiffe`, wrapped as `{"spire.test": <bundle>}`.
6. Set `BAP_SPIRE_SVID`, `BAP_FEDERATED_SPIFFE_BUNDLES`, `BAP_REQUIRE_SPIRE=1` and run `go test ./internal/api -run SPIREInterop -v -count=1`.

New test `internal/api/spire_interop_test.go`: skips when `BAP_SPIRE_SVID` is unset, **fails** instead when `BAP_REQUIRE_SPIRE=1`. It loads the bundle through the environment variable, not `SetFederatedBundles`, so the real config path is tested.

What has to line up:

| Item | Requirement |
|---|---|
| SVID audience | exactly BAP's issuer (`http://localhost:8080` in tests) |
| DPoP `htu` | `<issuer>/oauth2/token` |
| SPIRE JWT key | EC P-256 (BAP rejects RSA and P-384) |
| Bundle key | `use: "jwt-svid"`, `kid` matching the token |
| SVID lifetime | 1 hour or less |

Cases:

| Case | Expected |
|---|---|
| SPIRE SVID, bundle configured | 200, `spiffe_id` matches the entry, grant verifies |
| Same key after its instance is revoked | 403 |
| SPIRE SVID with another audience | 401 |
| SVID signed by a key not in the bundle | 401 |
| SPIRE SVID, no bundle configured | 401 |
| No SPIRE: BAP issues its own SVID | existing `TestInstanceSVIDIssue` passes |

The last row is a different code path from the SPIRE one (BAP issues the SVID itself; SPIRE's is exchanged for a grant), so this is not one test with the issuer swapped.

To verify while building (not checked yet): the current SPIRE image tag, the config key for the JWT key type, the agent image's UID, and whether the image has a shell.

## Phase 2: real plug and play (built 2026-12-25)

Follows ADR-014: SPIRE is evidence at registration, and BAP's IDs, grants and revocation stay its own.
So "use SPIRE when present" means the instance is `attested`, not that SPIRE replaces BAP's identity.

- `SPIFFE_ENDPOINT_SOCKET` turns it on; unreachable fails closed.
- The control plane follows the agent's bundles. `run.sh` rotates the real server's JWT key under a
  running control plane, and launches an agent with `bapedge identity run`.
- `BAP_SPIFFE_GRANT_IDS` lists who may get grants.
- Settings and behaviour: `docs/admin-and-workload-identity.md`.
