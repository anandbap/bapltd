# Release 3: Ready to Hand Over Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Build one task per session.

**Goal:** A stranger installs BAP and makes one controlled call in 15 minutes, using only the docs.

**Architecture:** One signed Windows installer for the workstation part, one container image each for the control plane and the gateway, one Python package, and about 12 short pages of docs. Each is built by GitHub Actions from a version tag.

**Tech Stack:** WiX, GitHub Actions, GitHub Container Registry, Python packaging, Microsoft Entra for the sign-in test.

**Spec:** https://claude.ai/artifact/QWouckg8K3vzGj8bw9kNhX , section Release 3. Needs Release 1. Release 2 features are documented only if they are finished.

## Global Constraints

- Short paths: `internal/…` and `cmd/server/…` mean under `bap-controlplane/`. `web/…` means `bap-controlplane/internal/dashboardui/web/`. `pkg/…` means `bap-controlplane/pkg/…`. "Both route files" are `internal/api/ui.go` and `internal/dashboardui/server.go`. `requirements.json` and `capabilities.json` are in `internal/assurance/`.
- All Global Constraints of `2027-01-01-release-1-one-product.md` apply.
- **Every shell command in this plan is run by a person**, in PowerShell, from the repository root.
- A release build fails when a file is missing or unsigned. It never falls back to a weaker file without an error.
- No signing key, certificate or client secret goes in the repository or in a log.
- The licence change (Task 1.2) is finished before anything here is published.

## Review Focus

1. Upgrade on a machine where an agent is running. The installer says so and does not leave half an install. (Task 3.1)
2. Going back one version after new settings were saved. The old version starts, or says clearly why it cannot. (Task 3.3)
3. A PC with no internet or with a company proxy. The installer works, and the docs name the one setting. (Tasks 3.1, 3.5)
4. An Entra user in over 200 groups. Their token holds no group list. Sign-in says why it was refused. (Task 3.6)
5. A container starts with no saved data volume. It warns that data will be lost, and refuses in production mode. (Task 3.2)

## Decisions for you to check

| Decision | Why | Cost if wrong |
|---|---|---|
| Sign with Azure Artifact Signing | About $10 a month when I checked | A new monthly cost. Check that it accepts your country and your type of business first |
| Do not count on free signing from SignPath | It is for open source projects, and the new licence is not open source | None |
| The Python package keeps the name `bap-ltd` | People have it installed today | `bap-sdk` must point to it |
| Docs stay as Markdown in the repository | No site to run or pay for | Less polished than a website |

## Order

3.1 → 3.2 → 3.3, then 3.4 → 3.5. 3.6 stands alone. 3.7 is last.

---

### Task 3.1: A signed Windows installer

**Files:**
- Modify: `packaging/intune/build_msi.ps1`, the `.wxs` file beside it, `.github/workflows/release.yml`, `scripts/bump_version.py`, `tests/test_packaging_and_cicd.py`

**Interfaces:**
- Produces: `bap-<version>-x64.msi`, signed, holding `bapedge.exe`, the hook program built from `cchook`, the default config, policy and schema. The control plane and gateway are not in it; they ship as images.

- [ ] **Step 1: Write the failing tests** in `tests/test_packaging_and_cicd.py`: `test_msi_script_uses_its_version_argument`, `test_msi_script_stops_when_wix_is_missing` (no ZIP path is left), `test_release_signs_the_msi_and_every_exe`, `test_release_fails_when_the_msi_is_missing` (`if-no-files-found: error`), `test_release_publishes_last` (PyPI publish needs the signing job), `test_wix_file_matches_the_tool_version`.
- [ ] **Step 2: Run** `python -m pytest tests/test_packaging_and_cicd.py -v`. Expected: the new tests FAIL.
- [ ] **Step 3: Build.** Pick one WiX version, change the `.wxs` to its syntax, and pin it in the workflow. Sign the programs first, build the MSI, then sign the MSI. Check both with `Get-AuthenticodeSignature` in the workflow and stop unless the status is `Valid`. Close running BAP programs through the installer, and undo everything if a step fails.
- [ ] **Step 4: You set up signing** and add its values as GitHub repository secrets. An agent never sees them.
- [ ] **Step 5: Run** the tests again, then a release build from a test tag. Expected: pass, and a signed MSI as the build output. Commit with message `Ship a signed installer`.

### Task 3.2: Container images

**Files:**
- Create: `bap-gateway/Dockerfile`, `compose.yml`, `.github/workflows/images.yml`, `tests/test_images.py`
- Modify: `Dockerfile`, `.dockerignore`

**Interfaces:**
- Produces: `ghcr.io/<owner>/bap-controlplane:<version>` and `ghcr.io/<owner>/bap-gateway:<version>`. `compose.yml` starts both plus a sample API from `examples/`.

- [ ] **Step 1: Write the failing tests.** Both Dockerfiles end with a user that is not root and name a health check. `.dockerignore` lists `*.key`, `*.pem`, `.env*`, `.bap-admin-token` and `.git`. No workflow pushes a tag named `latest`. `compose.yml` holds no password and mounts a data volume for the control plane.
- [ ] **Step 2: Run** `python -m pytest tests/test_images.py -v`. Expected: FAIL.
- [ ] **Step 3: Build.** Pin base images by digest. Push only from a version tag, with a build provenance attestation.
- [ ] **Step 4: Run** the tests, then `docker compose up`. Expected: the console opens, and the sample call is allowed and then refused after you stop the agent. Commit with message `Ship container images`.

### Task 3.3: Upgrade and go back

**Files:**
- Create: `scripts/upgrade_check.py`, `docs/qualification/upgrade.md`
- Modify: `internal/api/durability.go`, `internal/api/durability_test.go`

- [ ] **Step 1: Write the failing tests.** `TestOldDataOpensInThisVersion` uses a saved checkpoint from the last published version. `TestNewerDataIsRefusedWithAClearMessage`: data with a higher format number gives "This data was written by a newer BAP. Install version X or restore a backup." and changes nothing on disk.
- [ ] **Step 2: Run** `go -C bap-controlplane test ./internal/api -run Data`. Expected: FAIL.
- [ ] **Step 3: Build.** Store a format number. Raise it only when an older version cannot read the data. Make a backup file before the first write by a new version. `upgrade_check.py` installs the old version, adds settings, upgrades, checks them, goes back and checks again.
- [ ] **Step 4: Run** the tests and the script. Expected: pass. Save the output in `upgrade.md`. Commit with message `Test upgrade and going back`.

### Task 3.4: One Python package

**Files:**
- Modify: `pyproject.toml`, `setup.py`, `bap/sdk.py`, `python-agent/pyproject.toml`, `scripts/build_wheel.py`
- Move: `python-agent/bap_sdk/` to `bap_sdk/`
- Test: `tests/test_sdk_package.py` (create)

**Interfaces:**
- Produces: `from bap import BAPSession` as the one entry point. It is the class that exists today in `bap_sdk.client`, and the quick start uses it. Importing `bap` must stay fast, so load it on first use with a module `__getattr__`. Modify `bap/__init__.py` too. `import bap_sdk` keeps working. `bap-sdk` gets one last version that only depends on `bap-ltd`.

- [ ] **Step 1: Write the failing tests.** The built wheel holds `bap_sdk`. A clean virtual environment can run `from bap import BAPSession`. `bap/sdk.py` no longer changes `sys.path` and no longer hides an `ImportError`. Every Python block in `docs/PYTHON_SDK_GUIDE.md` compiles and uses only names that exist.
- [ ] **Step 2: Run** `python -m pytest tests/test_sdk_package.py -v`. Expected: FAIL.
- [ ] **Step 3: Build**, then run the tests and the full Python suite. Expected: pass. Commit with message `Ship one Python package`.

### Task 3.5: Short docs

**Files:**
- Create in `docs/`: `index.md`, `quick-start.md`, `how-it-works.md`, `add-an-api.md`, `add-an-mcp-server.md`, `rules-and-limits.md`, `approvals.md`, `agents-and-identity.md`, `model-gateway.md`, `install-and-upgrade.md`, `troubleshooting.md`, `security-and-limits.md`
- Move: older design and demo notes to `docs/archive/`
- Modify: `README.md`, `scripts/check_capability_claims.py` (`DEFAULT_DOCS`)
- Test: `tests/test_docs.py` (create)

- [ ] **Step 1: Write the failing tests.** Every link between docs works. Every page outside `archive/` is linked from `index.md`. Every `bapedge` and `bapgateway` command in the docs is in `CLI_REFERENCE.md`. No page is over 1,000 words. `quick-start.md` has at most 10 numbered steps.
- [ ] **Step 2: Run** `python -m pytest tests/test_docs.py -v`. Expected: FAIL.
- [ ] **Step 3: Write the pages.** Start each with what the reader will have at the end. Write steps, then the result to expect. Use screenshots of the real console with made-up data. `security-and-limits.md` states what BAP does not do. `README.md` fits on one screen: what it is, a picture, the quick start link, the licence in two lines.
- [ ] **Step 4: Run** the tests and `python scripts/check_capability_claims.py`. Expected: pass. Commit with message `Replace the docs with twelve short pages`.

### Task 3.6: Sign in with Microsoft Entra

**Files:**
- Create: `docs/qualification/entra.md`
- Modify: the sign-in code in `internal/api/write_approval_routes.go` and its tests, `docs/install-and-upgrade.md`

- [ ] **Step 1: You register a test app** in an Entra tenant you control, with two roles (admin and approver) and two test users. Keep the client secret on the test machine.
- [ ] **Step 2: Look at a real ID token** and write down which claims are there. Do not save the token. The approval code needs the second-factor claim `amr`. Entra may not send it. Check this before you write code.
- [ ] **Step 3: Write the failing tests** for what you found. A token without second-factor proof cannot approve. A token with too many groups (`_claim_names` is present) is refused with "Your account is in too many groups. Ask your admin to use app roles." Users are matched by `oid` and `tid`, not by email.
- [ ] **Step 4: Build**, using app roles rather than groups. If `amr` is missing, ask for the second factor through an Entra authentication context and check the `acrs` claim.
- [ ] **Step 5: Run** `go -C bap-controlplane test ./...`, then sign in, approve and sign out with both users. Expected: pass. Save what you saw, with names removed, in `entra.md`. Commit with message `Support sign-in with Entra`.

### Task 3.7: Prove it

**Files:**
- Create: `docs/qualification/<date>-acceptance/VISION_ACCEPTANCE.csv` (a copy), `docs/qualification/pilot.md`

- [ ] **Step 1: Run the 79 tests** in the copy, as `docs/VISION_ACCEPTANCE.md` says, in groups of about ten. Only what you saw work is PASS. Link the output for each.
- [ ] **Step 2: Fix or accept each FAIL.** An accepted one goes in `docs/security-and-limits.md`.
- [ ] **Step 3: The stranger test.** Give a person who has never used BAP a clean Windows PC and a link to `quick-start.md`. Do not help. Record the time. Fix what stopped them, then repeat with a new person until one finishes in 15 minutes.
- [ ] **Step 4: The pilot.** One team, one real use with test data, two weeks. Count the calls, the wrong refusals, the approvals and the time to approve. Agree the pass limits with the team before the start and write them in `pilot.md`.
- [ ] **Step 5:** Commit with message `Record acceptance and pilot results`.

**Done when:** a stranger makes a controlled call in 15 minutes from the docs, and the pilot meets its own limits.
