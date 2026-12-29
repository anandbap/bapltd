# Passkey Approval Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Approvals need a passkey that signs the exact action, on a control plane page by default and with Windows Hello when the control plane is down.

**Architecture:** One signed record (request, nonce, WebAuthn assertion) is verified by the control plane and again by `bapedge`, using public keys delivered in the signed policy bundle. The existing signed policy lease is the offline window. Everything ships behind an organization setting that defaults to `typed_code`.

**Tech Stack:** Go 1.27, `github.com/go-webauthn/webauthn` (pin the version added in Task 1), Windows `webauthn.dll` through `golang.org/x/sys/windows`.

**Spec:** `docs/superpowers/specs/2026-12-29-passkey-approval-design.md`

## Global Constraints

- Modes are exactly `typed_code` (default) and `passkey`. A local setting cannot change the mode.
- Offline window: default 10 minutes, 1 minute to 4 hours. After it, every agent decision is denied, reads included.
- History: exact match, no older than 30 days from the signed creation time.
- WebAuthn: user verification required; presence and verification flags checked; RP ID is a host name (HTTPS or `localhost`), never an IP.
- Any passkey provider that reports user verification is accepted. Enrollment and assertion never set `authenticatorAttachment`, nothing is refused for being synced, and no attestation is required. The backup-eligible and backed-up flags are written to the audit record.
- The shared administrator token cannot enroll a passkey or approve.
- A grant or decision that cannot be verified is denied.
- In this workspace a person runs `go`, `git add`, `git commit`, dependency installs and anything networked (`CLAUDE.md`). Every "Run" and "Commit" step below is handed over in PowerShell and its output checked.
- Dependencies come through the approved mirror.
- Never alter `policy.cedar`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` or `.bap/pins.json`.

## Review Focus

1. The control plane answers but refuses (401, 403, explicit deny): expect deny, never the offline path. Offline applies only to transport errors and 5xx. Test in Task 11.
2. The sign-in email and the workstation credential email differ only in case: expect a match. Test in Task 3.
3. A command with non-ASCII text, `<>&` or U+2028: both modules must compute the same challenge. Test in Task 1.
4. `zsp approve` over SSH or with no window for Windows Hello: expect a clear message and the request still pending. Test in Task 11.
5. The person denies on the page, then the control plane goes down: history must not allow that action. Test in Task 10.

---

## Phase 1: trial

### Task 0: Browser-enrolled passkey used from `webauthn.dll`

Throwaway. Nothing here is committed or reused.

**Files:**
- Create: `spikes/passkey-hello/go.mod`, `spikes/passkey-hello/server.go` (serves `index.html` on `http://localhost:8765`), `spikes/passkey-hello/index.html`, `spikes/passkey-hello/native_windows.go`

**Interfaces:**
- Produces: a yes or no, recorded in the spec under "Build order", item 1.

- [ ] **Step 1: Write the page.** `navigator.credentials.create` with `rp.id` `localhost`, `userVerification: "required"`, `authenticatorAttachment: "platform"`, `residentKey: "required"`, `pubKeyCredParams` ES256 (`-7`) and RS256 (`-257`). Show the credential ID in base64url and keep the public key (`getPublicKey()`).
- [ ] **Step 2: Write the native caller.** `go run . assert <credential-id>` calls `WebAuthNAuthenticatorGetAssertion` with window `GetForegroundWindow()`, RP ID `localhost`, client data `{"type":"webauthn.get","challenge":"<base64url 32 random bytes>","origin":"http://localhost:8765"}` with hash `SHA-256`, user verification required, a 60000 ms timeout and the credential in the allow list.
- [ ] **Step 3: Verify the result.** Check the signature over `authenticatorData || SHA256(clientDataJSON)` with the public key from Step 1, and print `UP`, `UV` and `signature OK`.
- [ ] **Step 4: Run it.** `Set-Location spikes/passkey-hello; go run . serve`, enroll in the browser, then in a second terminal `go run . assert <id>`. Expected: one Windows Hello prompt, then `UP=true UV=true signature OK`.
- [ ] **Step 5: Run it again** with a host name other than `localhost` on HTTPS, since `localhost` is a special case.
- [ ] **Step 6: Record the result and decide.** Pass: continue. Fail: add to Task 11 a `bapedge passkey enroll` that creates a second, native credential, registered through the Task 3 routes. Stop and tell the owner before Task 1 either way.

---

## Phase 2: shared record and control plane

### Task 1: The signed record

**Files:**
- Create: `bap-controlplane/internal/passkey/record.go`, `verify.go`, `record_test.go`, `testdata/vector.json`
- Create: the same four in `bap-edge/internal/passkey/` (kept in sync, as the bundle encoders are)
- Modify: both `go.mod` files

**Interfaces:**
- Produces:

```go
type Request struct {
	Version     int      `json:"version"` // 1
	RequestID   string   `json:"request_id"`
	Workstation string   `json:"workstation"`
	User        string   `json:"user"` // lower-cased email
	Agent       string   `json:"agent"`
	Project     string   `json:"project"`
	Session     string   `json:"session"`
	Scope       string   `json:"scope"` // once|session|remember|autoapprove|authorize|policy-sign|dev-override|boundary|trust
	Actions     []string `json:"actions"`
	Resources   []string `json:"resources"`
	Command     string   `json:"command"`
	CreatedAt   string   `json:"created_at"` // RFC3339 UTC
	ExpiresAt   string   `json:"expires_at"`
}
type Record struct {
	Request           Request `json:"request"`
	Nonce             []byte  `json:"nonce"`
	CredentialID      []byte  `json:"credential_id"`
	AuthenticatorData []byte  `json:"authenticator_data"`
	ClientDataJSON    []byte  `json:"client_data_json"`
	Signature         []byte  `json:"signature"`
	Offline           bool    `json:"offline,omitempty"`
}
type Key struct {
	User         string `json:"user"`
	CredentialID []byte `json:"credential_id"`
	PublicKey    []byte `json:"public_key"` // COSE
	RPID         string `json:"rp_id"`
	Origin       string `json:"origin"`
}
func Canonical(r Request) ([]byte, error)          // RFC 8785
func Challenge(r Request, nonce []byte) ([]byte, error) // SHA-256("bap-approval-v1\n" || nonce || Canonical(r))
func Verify(rec Record, keys []Key) error          // signature and ceremony; does not check expiry
func Expired(rec Record, now time.Time) bool
var ErrInvalidRecord = errors.New("passkey approval record is not valid")
```

- [ ] **Step 1: Write the failing tests** in both modules. `vector.json` holds one request (its command contains `é <&> \u2028`), a 32-byte nonce and the expected challenge; the two copies are byte-identical.

```go
func TestChallengeMatchesVector(t *testing.T)      // Challenge(v.Request, v.Nonce) == v.Challenge
func TestVerifyAcceptsSoftwareAuthenticator(t *testing.T) // Verify == nil
func TestVerifyRefuses(t *testing.T)               // each is errors.Is(err, ErrInvalidRecord):
// changed command, changed resource, changed nonce, UV flag clear, UP flag clear, wrong RP ID hash,
// wrong origin, type "webauthn.create", unknown credential ID, key of another user, flipped signature byte
```

- [ ] **Step 2: Run** `go test ./internal/passkey/` in each module. Expected: FAIL, undefined symbols.
- [ ] **Step 3: Implement.** Assertion parsing and signature checks use the library's `protocol` package; a software authenticator for tests lives in `record_test.go`.
- [ ] **Step 4: Run** the same commands. Expected: PASS.
- [ ] **Step 5: Commit** `Add the passkey approval record`.

### Task 2: Control plane passkey store

**Files:**
- Create: `bap-controlplane/internal/passkey/store.go`, `store_test.go`
- Modify: `bap-controlplane/internal/api/durability.go` (`checkpointStores`, add `"passkeys"`)

**Interfaces:**
- Produces: `NewStore() *Store`; `Add(c Credential) error`; `KeysFor(user string) []Key`; `List() []Credential`; `Revoke(credentialID []byte, by string) error`; `ResetUser(user, by string) error`; `Pending(r Request, nonce []byte) error`; `Get(requestID string) (PendingRequest, bool)`; `Complete(rec Record) error`; `Deny(requestID, by string) error`; `MarshalCheckpoint() ([]byte, error)`; `RestoreCheckpoint([]byte) error`. `Credential` is `Key` plus `CreatedAt`, `LastUsedAt`, `RevokedAt`, `SignCount`, `BackupState`. `PendingRequest` is `{Request Request; Nonce []byte; Status string; Record *Record}`.

- [ ] **Step 1: Failing tests:** `TestRevokedKeyIsNotReturned`, `TestUserMatchIgnoresCase`, `TestPendingCompletesOnce` (second `Complete` fails), `TestExpiredPendingCannotComplete`, `TestCheckpointKeepsPasskeys`, `TestOlderCheckpointWithoutPasskeysLoads`.
- [ ] **Step 2: Run** `go test ./internal/passkey/ ./internal/api/`. Expected: FAIL.
- [ ] **Step 3: Implement**, following `internal/writeapproval/store.go`.
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** `Store passkeys and pending approvals`.

### Task 3: Enrollment and administration

**Files:**
- Create: `bap-controlplane/internal/api/passkey_enroll.go`, `passkey_enroll_test.go`
- Modify: `handlers.go` (register beside `registerWriteApprovalRoutes`), `durability.go` (the `writes` condition includes `/my/passkeys`)

**Interfaces:**
- Consumes: Task 2 store; `s.signedIn(r)`, `s.signInProviders()`.
- Produces: `GET /my/passkeys`; `POST /my/passkeys/register/begin` and `/finish`; `GET /api/v1/admin/passkeys`; `POST /api/v1/admin/passkeys/revoke`; `POST /api/v1/admin/passkeys/reset`; `s.passkeyRP() (rpID, origin string, err error)` from `BAP_PUBLIC_URL`.

- [ ] **Step 1: Failing tests:** `TestEnrollNeedsNamedSignIn` (no session and admin bearer token both 401); `TestEnrollStoresKeyUnderSignedInEmail`; `TestSecondKeyNeedsExistingPasskey` (403 without a fresh assertion); `TestRPRefusesIPAddress`; `TestEnrollMatchesWorkstationEmailIgnoringCase`; `TestAdminRevokeAndResetAreAudited`; `TestEnrollNeedsSameOrigin` (cross-origin POST 403).
- [ ] **Step 2: Run** `go test ./internal/api/ -run "Enroll|Passkey|RPRefuses|AdminRevoke"`. Expected: FAIL.
- [ ] **Step 3: Implement** with the library's registration ceremony, user handle a random 32 bytes per user, and a page in the style of `myPage`. Every enrollment, revocation and reset is written to the audit store.
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** `Enroll passkeys at the control plane`.

### Task 4: Approval page and routes

**Files:**
- Create: `bap-controlplane/internal/api/passkey_approve.go`, `passkey_approve_test.go`
- Modify: `handlers.go`, `durability.go` (`writes` includes `/approve/`)

**Interfaces:**
- Produces: `POST /api/v1/passkey/requests` (workstation credential; body `Request`; returns `{"url": "<public>/approve/<id>"}`); `GET /api/v1/passkey/requests/{id}` (same workstation; returns `{"status":"pending|approved|denied|expired","record":Record?}`); `GET /approve/{id}`; `POST /approve/{id}/finish`; `POST /approve/{id}/deny`.

- [ ] **Step 1: Failing tests:** `TestCreateTakesWorkstationAndUserFromCredential` (body values ignored); `TestOtherWorkstationCannotRead`; `TestOnlyTheRequestUserCanApprove`; `TestPageShowsExactCommand` (HTML-escaped); `TestApprovalReturnsVerifiableRecord`; `TestDenyNeedsNoPasskey`; `TestRevokedKeyCannotApprove`.
- [ ] **Step 2: Run** `go test ./internal/api/ -run "Passkey|CanApprove|ExactCommand|Workstation"`. Expected: FAIL.
- [ ] **Step 3: Implement.** The challenge sent to the browser is `passkey.Challenge(request, nonce)`. Every approval and denial is written to the audit store.
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** `Approve requests with a passkey at the control plane`.

---

## Phase 3: signed bundle and offline window

### Task 5: Mode and keys in the signed bundle

**Files:**
- Modify (control plane): `internal/policy/store.go` (`Bundle`, `SyncRequest`, `Sync`), `signer.go` (canonical payload), `settings.go`, `checkpoint.go`, `internal/api/handlers.go` (`handlePolicySync`, `handlePolicySettings`)
- Modify (edge): `internal/policystore/store.go` (`Bundle`, `PolicyState`, `asBundle`, `Accept`), `trust.go` (`verifyBundleAgainstPin`)
- Test: `internal/policy/approval_mode_test.go`, edge `internal/policystore/approval_mode_test.go`

**Interfaces:**
- Produces: `Bundle.ApprovalMode string` (`json:"approval_mode,omitempty"`), `Bundle.ApproverKeys []passkey.Key` (`json:"approver_keys,omitempty"`), the same two on edge `PolicyState`; `SyncRequest.User string` (`json:"-"`, set from the workstation credential); setting `{"approval_mode": "passkey"}` on `POST /api/v1/admin/policy/settings`.
- Signed order, after `sensitive_paths=` and before `valid_until=`, only when set: `approval_mode=<mode>\n`, then `approver_keys=<JSON array sorted by credential_id>\n`.

- [ ] **Step 1: Failing tests:** `TestSyncSendsOnlyThisUsersKeys`; `TestModeDefaultsToTypedCode`; `TestModeSurvivesRestart`; edge `TestTamperedApproverKeyIsRefused` (`ErrPolicyTampered`); `TestTamperedModeIsRefused`; `TestBundleWithoutFieldsStillVerifies`.
- [ ] **Step 2: Run** `go test ./internal/policy/ ./internal/api/` and, in `bap-edge`, `go test ./internal/policystore/`. Expected: FAIL.
- [ ] **Step 3: Implement** as `SensitivePaths` is carried today.
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** `Sign the approval mode and approver keys into the bundle`.

### Task 6: Offline window limits

**Files:**
- Modify: `internal/policy/lease.go`, `cmd/server/main.go` (`--policy-max-age`), edge `internal/policystore/refresh.go`, `internal/config/bootstrap.go`, `cmd/policy_settings.go`, `cmd/status_sections.go`
- Test: `internal/policy/lease_test.go`, edge `internal/policystore/lease_test.go`

**Interfaces:**
- Produces: `SetMaxPolicyAge` accepts `0` (library default, used by tests) or 1m to 4h; the flag defaults to `10m` and refuses `0`; edge `func (s *Store) CurrentOrRenew(serverURL string, timeout time.Duration) (cedarPath, schemaPath string, st PolicyState, err error)`.

- [ ] **Step 1: Failing tests:** `TestMaxPolicyAgeRefusesOverFourHours`; `TestExpiredLeaseRenewsWhenServerAnswers`; `TestExpiredLeaseDeniesWhenServerIsDown` (`ErrPolicyExpired`); `TestRenewNeedsNoLogin`.
- [ ] **Step 2: Run** both test packages. Expected: FAIL.
- [ ] **Step 3: Implement**, renew timeout 5 s. Replace the `bapedge login` advice in `status_sections.go` with "reconnect; bapedge renews on the next command".
- [ ] **Step 4: Search** for `policy-max-age` and `BAP_POLICY_MAX_AGE` and lower any value above 4h in deployment files and docs.
- [ ] **Step 5: Run.** Expected: PASS. **Commit** `Bound the offline window to four hours, ten minutes by default`.

---

## Phase 4: edge online

### Task 7: Grants carry and need the record

**Files:**
- Modify: `bap-edge/pkg/types/types.go` (`TaskGrant`), `internal/authz/zsp_store.go` (`verifyGrantChecks`), `pending_approval.go`
- Create: `internal/authz/passkey_grant.go`, `passkey_grant_test.go`

**Interfaces:**
- Produces: `TaskGrant.Approval *passkey.Record` (`json:"approval,omitempty"`); `var ApprovalPolicy func() (mode string, keys []passkey.Key)` (installed by `cmd`, like `AutoApproveActive`); `func checkGrantApproval(g *types.TaskGrant, checks []ZSPActionCheck, command string, needsApproval bool, now time.Time) error`; `DecidePendingApprovalWithRecord(zspDir, id string, rec passkey.Record, by string) (*PendingApproval, *types.TaskGrant, error)`; `var ErrPasskeyRequired`.
- Rule: in `passkey` mode, whether a record is needed comes from evaluating the action under current policy, never from the grant's `DelegationType`.

- [ ] **Step 1: Failing tests:** `TestForgedGrantWithoutRecordIsRefused` (valid HMAC, approve-tier action); `TestGrantClaimingPolicyAllowForApproveTierIsRefused`; `TestRecordForAnotherCommandIsRefused`; `TestExpiredRecordIsRefused`; `TestAllowTierNeedsNoRecord`; `TestTypedCodeModeUnchanged`; `TestDecideWithoutRecordFailsInPasskeyMode`.
- [ ] **Step 2: Run** `go test ./internal/authz/`. Expected: FAIL.
- [ ] **Step 3: Implement.** A record covers a check when every action and resource is in the request and, if the request has a command, the command is equal.
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** `Require a passkey record to use approved grants`.

### Task 8: `zsp approve` through the control plane

**Files:**
- Create: `bap-edge/cmd/passkey_approve.go`, `passkey_approve_test.go`
- Modify: `cmd/zsp_approval.go` (`runZSPDecideReviewed`), `cmd/zsp_inbox.go`

**Interfaces:**
- Produces:

```go
// obtainApproval returns a record already verified against the bundle's keys.
func obtainApproval(ctx context.Context, req passkey.Request) (passkey.Record, error)
var errControlPlaneDown = errors.New("control plane unreachable") // transport error or 5xx only
var openApprovalURL = func(url string) error { ... }              // replaceable in tests
```

- [ ] **Step 1: Failing tests:** `TestApproveOpensPageAndMakesGrant`; `TestApproveStillRefusedInAgentContext`; `TestDeniedOnPageDeniesRequest`; `TestTimeoutLeavesRequestPending` (wait `approvalPromptTimeout`, shortened in the test); `TestRecordFailingLocalVerificationIsRefused`; `TestNoEnrolledKeySaysWhereToEnroll`; `TestTypedCodeModeAsksForCode`.
- [ ] **Step 2: Run** `go test ./cmd/ -run "Approve|DeniedOnPage|Timeout|Enrolled|TypedCode"`. Expected: FAIL.
- [ ] **Step 3: Implement.** `--session` and `--remember` set `Scope`; print the URL as well as opening it; poll every 2 s. Send with `sendStepUpRequest`'s credential handling (`cmd/stepup.go`).
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** `Approve with a passkey from the terminal`.

### Task 9: Every other approval path

**Files:**
- Modify: `cmd/zsp.go` (`authorize --oob-approve` and the interactive prompt near line 526; `policy-sign`), `cmd/zsp_autoapprove.go`, `cmd/zsp_coach.go`, `cmd/exec.go` (`promptHumanStepUpApproval`), `cmd/trust.go` (`RunTrust`, `RunPermissions`), `cmd/boundary.go` (`recordBoundaryApproval`), `cmd/dev_override.go`, `internal/authz/approval_coach.go`, `approval_session.go`, `zsp_autoapprove.go`
- Create: `cmd/passkey_paths_test.go`, `docs/security/approval-paths.md`

**Interfaces:**
- Consumes: `obtainApproval`.
- Produces: `RememberedRule.Approval` and `autoApproveRecord.Approval` of type `*passkey.Record`, checked wherever the rule or window is read.

- [ ] **Step 1: List the paths.** Search `cmd` and `internal/authz` for `refuseAgentContext`, `humanApprovalChallenge`, `GrantPermission`, `ApproveForSession`, `RememberApproved`, `SetAutoApprove` and `headlessStepUpDecision`. Write every one to `approval-paths.md` with "needs passkey", "removes access only" or "maintenance, not an approval". **The owner reviews this list before Step 2.** Trust, egress and policy boundary approvals and the in-line step-up prompt are paths the spec's table does not name.
- [ ] **Step 2: Failing tests:** one `Test<Path>RefusesTypedCodeInPasskeyMode` for each "needs passkey" row; `TestForgedRememberedRuleIsIgnored`; `TestForgedAutoApproveWindowIsOff`; `TestTurningOffNeedsNoPasskey`.
- [ ] **Step 3: Run** `go test ./cmd/ ./internal/authz/`. Expected: FAIL.
- [ ] **Step 4: Implement.** In passkey mode the in-line step-up prompt raises a pending request and returns it instead of prompting. Headless decisions stay limited to builds where `version.HeadlessStepUpAllowed()`.
- [ ] **Step 5: Run.** Expected: PASS. **Commit** `Require a passkey on every approval path`.

---

## Phase 5: offline

### Task 10: History reuse

**Files:**
- Create: `bap-edge/internal/authz/passkey_history.go`, `passkey_history_test.go`
- Modify: the place that raises a pending request (caller of `ApprovalNoticeFor` for a new request), `cmd/zsp_approval.go` (deny and `revoke` remove history)

**Interfaces:**
- Produces: `SaveHistory(zspDir string, rec passkey.Record) error`; `FindHistory(zspDir string, want passkey.Request, keys []passkey.Key, now time.Time) (passkey.Record, bool)`; `HistoryEligible(d PermissionDecision, p PendingApproval) bool`; `ForgetHistory(zspDir string, want passkey.Request) error`; `var Offline func() bool`.

- [ ] **Step 1: Failing tests:** `TestExactMatchAllowsOneUse`; `TestOtherProjectAgentOrArgumentsMisses`; `TestOlderThan30DaysMisses`; `TestEditedHistoryMisses`; `TestRevokedKeyMisses`; `TestIneligible` (each of `no_auto_approve` rule, policy/grant/admin/governance action, sensitive path, CI file, `approve-interpreters-and-unknown-exec`, scope `session`, scope `remember`); `TestOnlineNeverUsesHistory`; `TestDenialRemovesHistory`; `TestSessionRulesAndAutoApproveIgnoredOffline`.
- [ ] **Step 2: Run** `go test ./internal/authz/`. Expected: FAIL.
- [ ] **Step 3: Implement.** A hit mints a single-use grant carrying the old record; `checkGrantApproval` accepts an expired record only for a grant marked `DelegationType: "offline_history"` whose record passes `FindHistory`.
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** `Reuse exact past approvals while offline`.

### Task 11: Windows Hello when the control plane is down

**Files:**
- Create: `bap-edge/internal/passkey/native_windows.go`, `native_other.go`, `cmd/passkey_offline_test.go`
- Modify: `cmd/passkey_approve.go`

**Interfaces:**
- Produces: `func NativeAssert(rpID, origin string, challenge []byte, credentialIDs [][]byte, timeout time.Duration) (passkey.Record, error)` (fills the four assertion fields); `var ErrNoNativeAuthenticator`; `native_other.go` always returns it.

- [ ] **Step 1: Failing tests** (with `NativeAssert` replaceable): `TestServerDownUsesHello`; `Test5xxUsesHello`; `Test401And403AndDenyDoNotUseHello`; `TestOfflineRecordIsMarkedAndVerified`; `TestActionPrintedBeforePrompt`; `TestNoAuthenticatorLeavesRequestPending` (message names SSH and remote sessions); `TestExpiredLeaseRefusesHello`; `TestOfflineRefusesAutoApproveRememberAndSessionScopes` (only scope `once` may be approved offline).
- [ ] **Step 2: Run** `go test ./cmd/ -run "Hello|Offline|401|Prompt|Authenticator"`. Expected: FAIL.
- [ ] **Step 3: Implement** from the trial's findings. The nonce is 32 bytes from `crypto/rand`; the RP ID and origin come from the signed `ApproverKeys`.
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Check on real hardware:** stop the control plane, ask an agent to `git push`, approve with Windows Hello, then wait past the window and see `git status` refused.
- [ ] **Step 6: Commit** `Approve with Windows Hello while offline`.

### Task 12: Report offline decisions

**Files:**
- Create: `bap-edge/cmd/passkey_report.go`, `bap-controlplane/internal/api/passkey_report.go` and tests
- Modify: the edge sync path, `handlers.go`

**Interfaces:**
- Produces: `POST /api/v1/passkey/offline` (workstation credential) with `[]OfflineDecision{Record passkey.Record; UsedAt string; How "hello"|"history"}`; answer lists accepted and flagged request IDs.

- [ ] **Step 1: Failing tests:** `TestQueuedDecisionsSentOnceAfterReconnect`; `TestFailedSendKeepsQueue`; `TestForgedRecordIsFlaggedAndAudited`; `TestRevokedKeyUseIsFlagged`; `TestAnotherWorkstationsRecordIsFlagged`.
- [ ] **Step 2: Run** both packages. Expected: FAIL. **Step 3: Implement.** **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Report and re-check offline approvals`.

### Task 13: Documents and acceptance

**Files:**
- Modify: `ZSP_APPROVAL_FLOW.md`, `docs/CLI_REFERENCE.md`, `docs/VISION_ACCEPTANCE.md` (T75 evidence)

- [ ] **Step 1: Write** the two flows, the setting, the window, and the spec's "Limits" section word for word.
- [ ] **Step 2: Run** `go test ./...` in `bap-edge` and `bap-controlplane`, then the Python suites as `ci.yml` does (create `dist\windows-amd64` first). Expected: PASS.
- [ ] **Step 3: Run the real-hardware check** from Task 11 Step 5 and an online approval in passkey mode. Record both results under T75.
- [ ] **Step 4: Commit** `Document passkey approval`.
