# BAP security backlog

Date: 2026-12-31. 26 items. Branch `develop`, commit `910ca2ab`.

**2026-12-31 · B01–B10 done.** The developer reported that all tests passed after the fixes. The findings below describe the original review.

**2026-12-31 · Follow-up after a review of that commit. Not yet built or tested.**

- B01: both OpenCode copies register their hooks by name, and the shell adapter refuses when `bapedge` is missing. Enrollment records an empty pin baseline so a machine with nothing to pin is not locked out. Audit mode records a pin failure and does not block.
- B05: the gateway has `--mode prod|dev`. The Dockerfile names a policy, and the compose files, tests and scripts pass an audience and public URL.
- B06: `ensure_certs.ps1`, the build script, the dashboard and the token readers use the private folder. **You do by hand:** delete `bap-root-ca.key`, `controlplane-key.pem`, `policy-signing.key` and `.bap-admin-token` from the checkout if they are still there, and make new keys if the folder was ever shared.
- B10: `BAP_ENFORCE_GRANT_RULES=true` turns rules on for an existing install, and `bapcontrolplane rules-exception` signs an exception.
- Left open: an older signed permit file put back on disk restores its uses (for B12). `packaging/pypi-server/.../perf/docker-compose.yml` runs the published wheels; give its gateway the new flags when the next wheel is released.

**2027-01-01 · B11 and B14–B23 written and tested.** The developer reported that the Go tests of all four modules pass, and the Python suite passed apart from one duplicate test, since removed. The new CI workflow has not run yet.

- B11: `.github/workflows/security.yml` (govulncheck, pip-audit, gitleaks), SBOMs at release. `tests/test_jose_copies_match.py` already checks that the `jose` copies match.
- B14: `BAP_GATEWAYS_FILE` gives each gateway its own key, its resources and a revoke switch. Without the file the shared token still works.
- B15: approval fields are in the log's hash, and a signed head beside the policy key catches a rewritten or cut log.
- B16: a remembered approval belongs to one agent and one control plane (`--any-agent` to widen). The agent's name is not proven until B12.
- B17: release builds of the Copilot hook ignore developer overrides; refused danger-zone options are logged.
- B18: undeclared actions and environments are refused, the whole task is signed, and grants name it. `BAP_REQUIRE_TASK=true` requires a task declared with the administrator's credential. No ticket or schedule connector yet.
- B19, B20: `BAP_CALL_RULES_FILE` (field limits, `approve_each_time`, `other_person`); the gateway's `apis` file names the `fields` to read. An approval is spent with the grant use.
- B21: call ID in the log and in `X-BAP-Call-ID`, the same rules for tool arguments (the gateway sends all of a tool's arguments to the control plane), DPoP-bound tokens, 5-minute bearer tokens, `key_bound_only` tools.
- B22: `GET /api/v1/discovery/shadow-it/registry` with `BAP_AGENT_REGISTRY_FILE`. Renamed MCP entries are matched by what they run. A renamed agent *process* is still missed: processes are found by name.
- B23: longest time from revoke to stop, by the configured timers: HTTP API, the next call; MCP open stream, 10 s with the control plane reachable and 30 s without; database session, about 7 s and 21 s. The 5-second online target is met for MCP only when the control plane answers promptly.

**Not done:** B12 (needs a separate OS account and service); B13 (waits for B12: until then every program of the user can read the key that would renew the credential); B24 (needs real pilot resources); B25 (only if AgentCore is chosen); B26 (manual acceptance tests and an outside reviewer).

**How this was made.** I read the code. I ran nothing: no tests, no attacks. "Found" means I saw it in the code. Each item starts with a test that should fail today. If that test passes, the finding is wrong, so close the item.

**What I did not read fully:** the Windows sandbox, the cloud sign-in and database proxy code, the person sign-in checks, the Python SDK, the installers, and most of the hook file. This list is not complete, and it does not replace an independent review.

**Line numbers** are from that commit and will move. Search by function name.

## Start here

Do these six first. They are small or contained, and an outside reviewer could raise any of them.

1. **B01** If the policy file is missing, BAP serves a policy that allows everything.
2. **B02** An amount limit on a grant is accepted but never checked.
3. **B03** Stopping a person does not stop the MCP token they already hold.
4. **B04** One agent can use another agent's local permit by being in its session list.
5. **B05** The gateway starts with unsafe settings without complaint.
6. **B06** Signing keys and the admin token sit in the project folder.

Then finish Wave 1 before any new feature.

## What is already good

- The gateway checks who issued a grant, which gateway it is for, its expiry, the agent's key and replay. It refuses when the control plane cannot answer.
- No grant is issued without an identified agent.
- A subagent must prove its parent, and cannot get more than its parent.
- Production mode needs lasting storage and stable signing keys.
- Audit mode, hooks off and the developer override need the control plane's permission, in the edge code I read.
- A workstation cannot send audit events under the control plane's name.

## The eight tests that matter

These are the same eight tests as in the CIO brief.

| Test | What must be true | Items |
|---|---|---|
| T1 | It finds an agent nobody told it about | B22 |
| T2 | An agent with no approved task gets no access | B01, B04, B08, B10, B18 |
| T3 | It blocks an amount over the limit, and a record the agent may not see | B02, B19 |
| T4 | A risky action waits for a person, for that exact action, once | B20, B21 |
| T5 | A stolen pass does not work from another machine | B09, B12, B13, B21 |
| T6 | Access stops within an agreed time, including access already given | B03, B23 |
| T7 | One ID links the decision to the resource's log | B15, B21 |
| T8 | The agent cannot go around the gateway | B05, B24 |

Size: **S** is one focused change. **M** is several files. **L** needs a short design first.

---

# Wave 1: close the holes

### B01. A missing policy must mean "no", not "yes"
- **2026-12-31 · Fixed.** Before the fix, all five Go tests failed and Node reported 14 failures including subtests. The developer reported that all seven tests passed after the fix, including both OpenCode copies. The full control plane and Edge suites also passed after a retry for a Windows cleanup error. The two extra tests were `TestPinningRefusesOtherAgentsSkill` and `TestOpenCodeRefusesWhenServiceDown`.
- **Severity:** Critical if it happens in a live install. **Size:** S. **Test:** T2.
- **Original finding.** Three places allowed access when something was missing.
  1. If the control plane finds no policy file, it serves `permit(principal, action, resource);`. That allows everything. It only prints a warning. I saw no production check that stops it. I did not check whether a policy saved from an earlier run replaces it. Other layers, such as grant rules and the edge's own checks, may still refuse.
  2. The OpenCode plugin lets the tool run if its checker cannot start or gives no readable answer.
  3. The check for changed files passes when its list of known files is missing, empty or cannot be read.
- **Where:** `bap-controlplane/cmd/server/main.go` (about line 437); `plugins/opencode/index.js`; `checkContentPinning` in `bap-edge/cmd/exec.go`. Your `docs/REQUIREMENTS_FROM_CODE.md` lists all three.
- **Change:** In production, refuse to start without a policy file. In development, serve a policy that refuses everything. Do not search nearby folders for the file in production. Make the plugin refuse the tool on any error. Refuse when an enrolled machine's file list is missing.
- **Write these tests first:** `TestProductionRefusesMissingPolicy`, `TestProductionRefusesEmptyPolicy`, `TestDevelopmentMissingPolicyDeniesAll`, `TestOpenCodeRefusesWhenAdapterFails`, `TestPinningRefusesMissingManifestWhenEnrolled`.
- **Done when:** a search for `permit(principal, action, resource);` finds no fallback that decides access.

### B02. Check the amount limit, or refuse it
- **2026-12-31 · Fixed.** All six API tests returned HTTP 200 before the fix. The issuer now refuses positive `max_amount` values before signing, including inherited limits. The developer reported that the three tests listed below, `TestDelegationRefusesMaxAmount`, `TestAgentBRefusedMaxAmountWithAgentAParent`, `TestFederatedMaxAmountRefusedWhenSPIREDown`, `TestDelegationCannotWidenParent`, and the full control plane suite all passed.
- **Severity:** High. **Size:** S. **Test:** T3.
- **Original finding.** BAP signed `max_amount` and narrowed it for subagents without checking the actual transaction amount.
- **Where:** `GrantConstraints.MaxAmount` in `bap-controlplane/pkg/types/types.go`; `internal/authz/bounds.go`; `internal/api/oauth.go`; `internal/api/federation.go`; `internal/api/handlers.go` (`issueGrant`).
- **Change:** Refuse to issue any grant with `max_amount` above 0. Say that amount limits are not supported yet. B19 brings it back with a real check.
- **Write these tests first:** `TestIssueGrantRefusesMaxAmount`, `TestTokenExchangeRefusesMaxAmount`, `TestFederatedGrantRefusesMaxAmount`.
- **Done when:** no path can issue a grant with an amount limit, and the docs do not claim one.

### B03. Stopping a person stops their MCP access at once
- **2026-12-31 · Fixed.** The 4 tests for this item failed before the fix. The developer reported that the tests below and `TestMCPRefusesWhenSessionStoreDown` passed after the fix.
- **Severity:** High. **Size:** S. **Test:** T6.
- **Problem:** When a person is revoked, the check on an MCP token does not look at that. Their token works until it expires: 15 minutes by default, 1 hour at most.
- **Where:** `introspectMCP` in `bap-controlplane/internal/api/mcp_oauth.go`. Compare `workstationIdentity` in `session_identity.go`, which does call `IsUserRevoked`.
- **Change:** Return "inactive" when `s.sessionStore.IsUserRevoked` is true for the email or the subject. Do the same check before issuing or renewing a token.
- **Write these tests first:** `TestMCPTokenInactiveAfterUserRevoked`, `TestMCPTokenNotIssuedToRevokedUser`, `TestMCPTokenStillActiveForOtherUser`.
- **Done when:** the next call after revocation is refused.

### B04. A local permit works only for the agent it was given to
- **2026-12-31 · Fixed.** The 6 tests for this item failed before the fix. The developer reported that the tests below and `TestPermitRefusedWithLegacySignature` passed after the fix.
- **Severity:** High. **Size:** M. **Test:** T2. **Existing tickets:** SEC-2 and SEC-3, both still open in the code.
- **Problem:** Three weak points in one place.
  1. The check passes if the session matches **or** the identity matches. It should need the identity.
  2. A permit holds a list of other sessions that may use it. That list is not covered by the signature.
  3. The number of uses left and the "used up" mark are not covered by the signature either.
- **Where:** `verifyGrantChecks` and `isGrantSessionMatched` in `bap-edge/internal/authz/zsp_store.go`; `signGrant` in `zsp_engine.go`.
- **Change:** Need the grant's `PrincipalSVID` to equal the caller's. Replace the free list with a signed child permit, which may only hold less than its parent. Sign every field that decides who may use a permit. Keep use counts in a store the agent cannot write, or sign each new state. Old permits are short-lived, so let them expire rather than migrate them.
- **Write these tests first:** `TestPermitRefusedForSameSessionOtherPrincipal`, `TestPermitRefusedAfterLinkedSessionAdded`, `TestPermitRefusedAfterUsesReset`, `TestChildPermitCannotExceedParent`, `TestRevokedParentStopsChild`.
- **Done when:** agent B fails every test with agent A's permit, and normal subagents still work.
- **Limit:** a hostile program under the same Windows user can still read the local secret (`pepper.key`) and sign its own. B12 fixes that.

### B05. The gateway refuses to start in an unsafe way
- **2026-12-31 · Fixed.** The 6 tests for this item failed before the fix. The developer reported that the tests below passed after the fix.
- **Severity:** High. **Size:** M. **Test:** T8.
- **Problem:** In `bap-gateway/main.go` and the files beside it:
  - With no certificate it serves plain HTTP. With no host set it listens on every network address.
  - Gateways left on the default name `urn:bap:gateway` share it, so a grant for one could fit another.
  - Demo routes for financial records and core banking are always on.
  - If `--public-url` is not set, it trusts the address in the request.
  - The local audit file is readable by other users on the machine, and write errors are ignored.
  - The outbound guard records "allow (HTTP 200)" before the call is made.
- **Change:** Add a production mode, on by default. In it, refuse to start without a certificate, its own audience and a public URL. Let a loopback address run without a certificate. Put the demo routes behind `--demo`. Use file mode 0600. If the audit record cannot be written, refuse the call. Record the real outcome.
- **Write these tests first:** `TestProductionGatewayRefusesPlainHTTP`, `TestProductionGatewayRefusesDefaultAudience`, `TestProductionGatewayRefusesMissingPublicURL`, `TestDemoRoutesOffByDefault`, `TestCallRefusedWhenAuditWriteFails`, `TestEgressAuditRecordsRealStatus`.
- **Done when:** a bare start fails with one clear message that says what to set.
- **Note:** this will break demo scripts that rely on today's defaults. Update them in the same change.

### B06. Move keys out of the project folder
- **2026-12-31 · Fixed.** The 2 tests for this item failed before the fix. The developer reported that the tests below passed after the fix.
- **Severity:** High. **Size:** S. **Test:** none of the eight; this protects all of them.
- **Problem:** `bap-root-ca.key`, `controlplane-key.pem`, `policy-signing.key` and `.bap-admin-token` are in the repository folder. Git ignores them and I did not find them tracked. I did not open them. A zip, a backup or a coding agent could still take them. The server also looks for the admin token in the parent folder.
- **Where:** `bap-controlplane/cmd/server/main.go` (the `.bap-admin-token` lookup, `SaveCertAndKey`); `docs/signing-keys.md`, which already describes `BAP_KEY_DIR` and Vault.
- **Change:** Keep keys in a folder only the service can read. In production, refuse to start if a key is inside a git working folder. Stop reading the parent folder. **You do by hand:** make new keys if this folder was ever shared, zipped or backed up, then delete the old ones.
- **Write these tests first:** `TestProductionRefusesKeysInsideGitTree`, `TestAdminTokenNotReadFromParentDir`.
- **Done when:** the repository folder holds no private key after a normal start.

### B07. Close the open pages, and remove fake status
- **2026-12-31 · Fixed.** The 2 tests for this item failed before the fix. The developer reported that the tests below passed after the fix.
- **Severity:** Medium. **Size:** S. **Test:** none of the eight; an outside reviewer would object.
- **Problem:** Some addresses answer without sign-in. They show the policy or do work for anyone. `/api/v1/pep/status` always says `OPERATIONAL` and never asks the gateway. `/api/v1/pep/simulate` returns canned answers.
- **Where:** the route table in `bap-controlplane/internal/api/handlers.go`: `policy/bundle`, `policy/tier`, `policies/cedar/current`, `policies/cedar/validate`, `governance/simulate`, `sessions/prompt/analyze`, `pep/status`, `pep/simulate`, `endpoint/layers`, `endpoint/mdm/profile`, `managed/status`, `control/chain/verify`.
- **Change:** Need admin viewer or a workstation credential on each. Make status a real check of the gateway, or delete it. Put simulate behind demo mode. `control/revocations` is open on purpose, so leave it.
- **Write these tests first:** one table test, `TestEveryRouteDeclaresItsAccess`. It lists every route with who may call it, and fails when a new route is missing. Also `TestPEPStatusReportsGatewayDown`.
- **Done when:** the only open routes are on a short written list, each with a reason.
- **Check first:** whether any edge program reads the policy bundle without signing in.

### B08. An unknown session is refused, not trusted
- **2026-12-31 · Fixed.** The 3 tests for this item failed before the fix. The developer reported that the tests below passed after the fix.
- **Severity:** High. **Size:** M. **Test:** T2. **Existing ticket:** SEC-1, now partly fixed.
- **Problem:** `bap-edge/cmd/session_binding.go` now stops agent B from using the session of a *running* agent A. Good. It still says yes in two cases: when no running program owns that session, and when Windows cannot list the programs.
- **Change:** For an agent caller, refuse in both cases. Keep today's behaviour for a person in a plain terminal that names no session. The long-term fix is a signed request from each agent, which B12 brings.
- **Write these tests first:** `TestClaimedSessionWithoutOwnerRefused`, `TestClaimedSessionRefusedWhenProcessListUnreadable`, `TestPlainTerminalWithoutSessionStillWorks`.
- **Done when:** naming a session is never enough on its own.
- **Your choice:** the code comments say today's behaviour is deliberate. Refusing more may block a person after a crash, so the message must say how to recover.

### B09. Fix enrolment
- **2026-12-31 · Fixed.** The 4 tests for this item failed before the fix. The developer reported that the tests below passed after the fix.
- **Severity:** High. **Size:** M. **Test:** T5.
- **Problem:**
  - `handleRegisterEdge` ignores the error when it creates the machine's credential.
  - A machine that sends no key gets a credential that anyone who copies it can use.
  - One enrolment path gives the machine permission for everything (`*`). So does the path for agents from a trusted partner domain.
  - Very old credentials with no type are still accepted.
- **Where:** `bap-controlplane/internal/api/handlers.go` (about lines 819 and 1030), `federation.go` (about line 236), `host_proof.go`, `session_identity.go` (`workstationIdentity`).
- **Change:** Return an error if the credential fails. In production, need a key at enrolment. Start each new machine with no permissions, and let an admin's role add them. Refuse old credentials after a date you set.
- **Write these tests first:** `TestEnrolmentFailsWhenMintFails`, `TestProductionEnrolmentNeedsKey`, `TestNewMachineHasNoScopes`, `TestLegacyCredentialRefusedAfterCutoff`.
- **Done when:** a fresh machine can do nothing until someone gives it a role.
- **Link:** NEW-56 covers the role a workstation has before it asks.

### B10. Rules are on by default
- **2026-12-31 · Fixed.** The 2 tests for this item failed before the fix. The developer reported that the tests below passed after the fix.
- **Severity:** High. **Size:** S to code, but plan the rollout. **Test:** T2. **Existing ticket:** NEW-58.
- **Problem:** When grant rules are not enforced, they allow anything the machine is registered for. A fresh install in strict mode already turns rules on. Existing installs and development installs do not.
- **Where:** `GrantRules.Enforce` in `bap-controlplane/internal/policy/grant_rules.go`; `lineageRefusal` in `internal/api/grant_rules.go`.
- **Change:** In production, refuse to start with rules off, unless an admin signs a dated exception. Show a clear warning on the console while rules are off.
- **Write these tests first:** `TestProductionNeedsEnforcedGrantRules`, `TestRulesOffExceptionExpires`.
- **Done when:** a new install with no rules refuses every grant.
- **Depends on:** B09, or new machines will have no way to get a role.

### B11. Check for known holes on every change
- **Severity:** Medium. **Size:** S. **Test:** none of the eight; it is a basic question from any reviewer.
- **Problem:** I found no dependency check, secret check or code security check in `.github/workflows`.
- **Change:** Add `govulncheck` for each Go module, a secret scan, a Python dependency check and an SBOM for each release. Use the approved mirrors. Add a test that the three copies of `jose/` (edge, control plane, gateway) stay the same, ignoring line endings. They match today, and they check signatures, so they must not drift apart.
- **Write this test first:** `TestJoseCopiesAreIdentical`.
- **Done when:** a planted fake secret and a known bad dependency each fail the build.

---

# Wave 2: strong identity and proof

### B12. Run the identity service under its own account
- **Severity:** High. **Size:** L. **Test:** T5. **Existing:** `docs/BACKLOG.md`, "Identity service with its own account"; SEC-5; BAP-1719.
- **Problem:** Agents and BAP run as the same Windows user. Any program of that user can read the machine credential and `pepper.key`. This is the biggest weakness in BAP's identity story.
- **Change:** Use the design in your backlog: its own account, a key only it can read, and the control plane accepts identity requests only from it. Move the local permit signing into it too.
- **Write these tests first (on real Windows):** `TestUserProgramCannotReadServiceKey`, `TestUserProgramCannotGetIdentityWithoutService`, `TestUserProgramCannotSignLocalPermit`.
- **Done when:** a test program running as the user fails all three.
- **Start early:** it is the longest item, and B13 waits for it. Begin the design during Wave 1.

### B13. Short-lived machine credential
- **Severity:** High. **Size:** M. **Test:** T5. **BAP gap:** R3.
- **Problem:** The machine credential lasts 365 days (`MintWorkstationSession` in `internal/authz/grants.go`).
- **Change:** Make it last 24 hours or less and renew by itself, using the key from B12. Renewal needs the machine to be enrolled and not blocked.
- **Write these tests first:** `TestMachineCredentialExpiresWithinADay`, `TestRenewalNeedsKey`, `TestBlockedMachineCannotRenew`, `TestRenewalSurvivesShortOutage`.
- **Depends on:** B09, B12.

### B14. Each gateway has its own credential
- **Severity:** Medium. **Size:** M. **Test:** T8.
- **Problem:** All gateways share one `BAP_GATEWAY_TOKEN`. If one leaks, it works as any gateway.
- **Where:** `requireGatewayOrAdmin`, `handleCloudToken` and `handleGatewayResources` in the control plane.
- **Change:** Register each gateway with its own key and its own list of resources. Record which gateway used each grant. Limit the admin token to emergency use, and log each use loudly.
- **Write these tests first:** `TestGatewayCannotUseGrantForAnotherAudience`, `TestRevokedGatewayRefused`, `TestAuditNamesTheGateway`.

### B15. Make the log hard to rewrite
- **Severity:** Medium. **Size:** M. **Test:** T7.
- **Problem:** Each log entry holds a hash of the one before. No key is involved. Someone who can write to the database could change an entry and recompute everything after it. Some fields are not covered, such as how an action was approved.
- **Where:** `bap-controlplane/internal/audit/store.go` (`computeEventHash`, `writeEventIdentity`). You already send logs to a SIEM, which helps.
- **Change:** Sign the latest hash every few minutes with a key kept away from the database. Send that signature to the SIEM. Check the log against the last signed value at start. Cover the approval fields in a new hash version.
- **Write these tests first:** `TestRewrittenChainFailsSignedHead`, `TestTruncatedLogDetected`, `TestApprovalFieldsAreHashed`.
- **Done when:** a full rewrite of the database is detected.

### B16. Remembered approvals belong to one agent and one control plane
- **Severity:** Medium. **Size:** M. **Test:** T4. **Existing tickets:** SEC-4 and SEC-7. SEC-4 is still open. I found no sign of a fix for SEC-7.
- **Problem:** "Remember this" applies to every agent in the same folder. Saved approvals also seem to survive a move to another control plane.
- **Where:** `MatchRememberedRule` in `bap-edge/internal/authz/approval_coach.go`; `approval_session.go`.
- **Change:** Save the owner (this agent, or any agent) and the control plane's key ID in each rule. Use "this agent" unless the person picks otherwise. Show the choice in the approval message.
- **Write these tests first:** `TestRememberedRuleRefusedForOtherAgent`, `TestRememberedRuleRefusedAfterRepin`.

### B17. Finish the remaining SEC tickets
- **Severity:** Medium. **Size:** S.
- **Problem and current state from my reading:**
  - SEC-8 (human-only commands): looks done. `login`, `register`, `logout`, `managed` and setting an identity variable are now blocked. Add the test and close it.
  - SEC-9 (Copilot): a developer build may run a BAP program it finds in the workspace. That is on unless the build turns it off. I found no danger-zone check by text search.
  - SEC-10 (refusals not logged): `bap-edge/cmd/exec.go` still only prints to the screen.
- **Change:** Make the Copilot setting safe by default. Add the danger-zone check wherever Copilot reads a loosening setting. Log each refusal.
- **Write these tests first:** `TestHumanOnlyCommandsTable`, `TestCopilotReleaseBuildIgnoresWorkspaceBinary`, `TestDangerRefusalIsAudited`.

---

# Wave 3: complete the six stages

### B18. Access is tied to a declared task (stage 3)
- **Value:** High. This is the stage you have not built. **Size:** L. **Test:** T2. **BAP gap:** R2.
- **Problem:** An agent can declare a task today, but no access decision reads it. The check itself is also weak:
  - An action outside the declared list is refused only when its name contains a few words, such as `drop_table`.
  - An empty environment skips that check.
  - The signature covers a stored summary that is never recomputed from the fields.
  - The workstation declares the task for itself.
- **Where:** `VerifyActionAgainstIntent` in `bap-controlplane/internal/intent/intent.go`; `handleAttestIntent` in `handlers.go`; `permissionRefusal` in `permission.go`, which is the one right place to add it.
- **Change:** First fix the check: refuse anything not declared, and recompute the summary. Then add an `intent` layer to `permissionRefusal`. Put the task ID in the grant and the log. Let a task come from a source the agent does not control, such as a ticket, a schedule or a person.
- **Rule to keep:** a task can only reduce access. It never gives access.
- **Write these tests first:** `TestUndeclaredActionRefused`, `TestEmptyEnvironmentRefused`, `TestChangedIntentFieldsRefused`, `TestGrantRefusedWithoutTaskWhenRequired`, `TestTaskNeverAddsPermission`, `TestTaskIDInGrantAndAudit`.
- **Depends on:** B10.

### B19. Check the amount and the record
- **Value:** High for a bank. **Size:** L. **Test:** T3. **BAP gap:** R5.
- **Problem:** The gateway knows the address being called. It does not judge what is inside the request.
- **Change:** For each API operation, let an admin name the few fields that matter, such as `amount`, `currency` and `account`. The gateway reads only those and sends them with the use check. The control plane compares them with the rule. Refuse if a field is missing, appears twice or has the wrong type. Forward the rebuilt body, as `checkMCPBody` in `mcp.go` already does.
- **Where:** `bap-gateway/apis.go` (`handleOperation`), `introspectUse`, and the control plane's use check.
- **Write these tests first:** `TestAmountOverLimitRefused`, `TestAmountAtLimitAllowed`, `TestMissingAmountRefused`, `TestDuplicateAmountKeyRefused`, `TestNegativeAndHugeAmountRefused`, `TestOtherCurrencyRefused`, `TestRecordNotInRuleRefused`.
- **Depends on:** B02.

### B20. A person approves one exact API call, once
- **Value:** High. **Size:** L. **Test:** T4. **BAP gap:** R6.
- **Problem:** Today an approval for API access opens a time window: 60 minutes by default and up to 8 hours. It does not cover one exact call.
- **Change:** Add an "approve each time" mark to a rule. The first call waits and creates a request that shows the action, record, amount and agent. The approval holds a fingerprint of that exact request. It works once and ends in minutes. Reuse the store in `internal/writeapproval` and the passkey page, which already does exact commands.
- **Write these tests first:** `TestMarkedCallWaitsForPerson`, `TestApprovalRefusedForChangedBody`, `TestApprovalWorksOnce`, `TestRequesterCannotApproveOwnWhenOtherPersonRequired`, `TestApprovalExpires`.
- **Also fix:** ADR-011 says an approval is spent before the grant is used, so a failed use loses it. Spend both together.
- **Depends on:** B19, so the person sees the amount.

### B21. MCP tools get the same controls
- **Value:** High, because most agents will come this way. **Size:** L. **Tests:** T4, T5, T7.
- **Problem:** Ordinary MCP clients use a pass that works for whoever holds it. The gateway checks the tool name but not its arguments. I found no approval step on this path. The log does not hold the token's ID.
- **Where:** `bap-gateway/mcp.go`; `introspectMCP` and `auditMCP` in the control plane.
- **Change:** Add a call ID to the log and to the request the tool receives. Apply B19 and B20 to tool arguments. Support key-bound tokens (DPoP) for clients that can. For others, keep a 5-minute life and allow only low-risk tools.
- **Write these tests first:** `TestMCPCallIDInBothLogs`, `TestMCPArgumentOverLimitRefused`, `TestMCPRiskyToolWaitsForPerson`, `TestCopiedKeyBoundMCPTokenRefused`, `TestBearerMCPTokenCannotCallRiskyTool`.
- **Depends on:** B03, B19, B20.

### B22. Connect what you find to what you know (stage 1)
- **Value:** High. **Size:** M. **Test:** T1.
- **Problem:** BAP finds known agent names on enrolled machines. I found no link from a finding to the list of approved agents.
- **Where:** `bap-edge/cmd/discovery_worker.go`, `bap-edge/internal/discovery`, `bap-controlplane/internal/api/discovery_api.go`.
- **Change:** Match each finding to the registry. Show three lists: known, unknown, and approved but not seen. Give each unknown agent an owner and a decision date. Add signs that do not depend on a name, such as a program that calls a model service or opens an MCP server.
- **Write these tests first:** `TestUnknownAgentIsListedAsUnknown`, `TestRenamedAgentIsStillFound`, `TestApprovedAgentNotSeenIsListed`.
- **Say plainly:** this covers only machines where BAP runs. Agents in the cloud or in SaaS need their own source.

### B23. Measure how fast access stops
- **Value:** High. **Size:** M. **Test:** T6. **BAP gap:** R8.
- **Problem:** Open database and streaming sessions are not measured. A gateway in offline mode can be 30 seconds late.
- **Change:** Cut open streams when access is revoked. An MCP stream can stay open for 5 minutes today without a new check. Publish one number: the longest time from revoke to stop, for each path.
- **Write these tests first:** `TestOpenMCPStreamCutOnRevoke`, `TestOpenDatabaseSessionCutOnRevoke`, `TestRevocationTimeWithinTarget`.
- **Your choice:** the target. I suggest 5 seconds online and 30 seconds offline.

---

# Wave 4: prove it

### B24. Prove the agent cannot go around
- **Size:** M. **Test:** T8. **BAP gap:** R7.
- **Problem:** The bypass test uses a test API. Your real resources are not tested.
- **Change:** Write a script that tries each resource directly from an agent's machine, without BAP. Every try must fail. The fix for a failure is usually a network rule, not BAP code.
- **Done when:** it runs on a real pilot resource and keeps its report.

### B25. Small link to AWS AgentCore
- **Size:** M, after a short trial. This is your fallback.
- **Problem:** I found no mention of AgentCore in the code.
- **Change:** Build only what AgentCore lacks for you. Read the current AWS documents first, because they change often. Start with one trial: an AgentCore agent calls one API through the BAP gateway, with its AWS identity. Measure the work before you plan more.
- **Done when:** one agent, one API, one refused call and one log ID seen on both sides.
- **Order:** do this trial early if leadership picks AgentCore. It does not need Waves 2 and 3.

### B26. Fill the evidence sheet, then invite a reviewer
- **Size:** M.
- **Problem:** `docs/VISION_ACCEPTANCE.csv` has 79 tests, and all 79 say NOT_TESTED. The 21 of 21 score came from a test setup on one machine.
- **Change:** Run the 79 on a clean Windows machine with a release build. Record the date, build, person and proof. Leave failures in the sheet.
- **Then:** ask someone who did not write BAP to review it. Give them this file and the results.
- **Done when:** no row says NOT_TESTED, and the reviewer's serious findings are closed.

---

# Order on one page

| Step | Items | Why now |
|---|---|---|
| 1 | B01, B02, B03, B06, B11 | Small, and no dependencies |
| 2 | B04, B05, B07, B08 | Close the doors that are open today |
| 3 | B09, then B10 | New machines must get a role before rules go on |
| 4 | B12 design, then B12, then B13 | The biggest identity weakness |
| 5 | B14, B15, B16, B17 | Independent of each other |
| 6 | B18 | Stage 3, the missing stage |
| 7 | B19, then B20, then B21 | Each needs the one before |
| 8 | B22, B23 | Independent of each other |
| 9 | B24, B26 | Proof for leadership |
| Any time | B25 | Only if AgentCore is chosen |

**Ready to show leadership** after steps 1 to 3, plus B24 on one resource. **Ready for a real pilot** only after step 4 and an outside review.

# Not in this list

These are already in `docs/BACKLOG.md`, and I did not repeat them: the database proxy, grant speed, `bap run` for other agents, expiry warnings, the resource catalog, cloud key storage, and the sandbox work.
