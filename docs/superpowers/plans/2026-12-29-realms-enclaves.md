# Realms and Enclaves Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Enterprise (Realm) limits with business-unit (Enclave) policy inside them.

**Architecture:** A new module `bap-layers` holds the layer types and one evaluator, imported by the control
plane and the edge through `replace` directives. The control plane stores the tree and signs each layer.

**Tech Stack:** Go 1.27, standard library only in `bap-layers`, Ed25519.

**Spec:** `docs/superpowers/specs/2026-12-29-realms-enclaves-design.md`

## Global Constraints

- Levels, loosest first: `allow` < `typed` < `passkey` < `deny`. Unset is treated as `deny`.
- A missing, expired or unsigned layer means `deny`.
- Realm rules are `locked` unless marked `default`.
- `floor.credentials` and `floor.policy-files` are `deny` in code.
- Exceptions: at most 24h for switch controls, 90 days for others.
- No backward compatibility.
- Test first. A person runs `git add` and `git commit`; the agent hands over the commands.
- Run tests as `bapedge exec --shell bash "go -C <module> test ./..."`.

## Review Focus

- A Realm raises a `floor` after an Enclave loosened below it: the result is the new floor.
- An exception expires while a machine is offline: it stops applying at its own time, without a sync.
- One command matches several controls: the strictest wins, and the decision names that control.
- A machine moves Enclave and replays its old bundle: refused (step 3).
- A layer arrives with a level or mode this build does not know: `deny`, not ignored.

Steps 1 and 2 are detailed below. Steps 3 to 7 are outlines, to be detailed after the step 2 review.

---

## Step 1: data model

### Task 1: Layer types

**Files:**
- Create: `bap-layers/go.mod` (`module bap-layers`), `bap-layers/level.go`, `bap-layers/layer.go`
- Test: `bap-layers/level_test.go`

**Produces:**

```go
type Level uint8 // Unset=0, Allow, Typed, Passkey, Deny
func (l Level) String() string
func ParseLevel(s string) (Level, error)            // "allow"|"typed"|"passkey"|"deny"
func (l *Level) UnmarshalText(b []byte) error        // unknown text is an error
func Stricter(a, b Level) Level                      // Unset counts as Deny

type Mode string // "locked" ("" means locked), "default"
type RealmRule struct { Level Level; Mode Mode; Floor Level }
type Exception struct { ID, Control, Target string; Level Level; Reason, GrantedBy string; ExpiresAt time.Time }
type Layer struct {
    Node, Kind, Parent, Name string // Kind: "realm"|"enclave"
    Version    uint64
    ExpiresAt  time.Time
    Rules      map[string]RealmRule // realm only
    Set        map[string]Level     // enclave only
    Exceptions []Exception          // realm only
    CedarForbid string
    KillSwitch     bool
    SensitivePaths []string
    PromptCapture  string // realm only
}
func (l Layer) Check() error // shape only: kind matches fields, floor <= level, switch controls are allow|deny
```

- [ ] Write `TestLevelOrder` (`Stricter(Allow, Typed) == Typed`, `Stricter(Passkey, Deny) == Deny`,
  `Stricter(Unset, Allow) == Deny`), `TestParseUnknownLevelFails` (`ParseLevel("approve")` errors) and
  `TestCheckRejectsBadShape` (floor stricter than level; enclave layer with `Exceptions`; `audit-mode` at `typed`).
- [ ] Run; expect compile failure. Implement. Run; expect PASS.

### Task 2: Controls and shipped baseline

**Files:** Create `bap-layers/controls.go`; Test `bap-layers/controls_test.go`

**Produces:** constants for every control in the spec's table, `FloorControls []string`,
`SwitchControls []string`, `func IsFloor(id string) bool`, `func Baseline(realmID string) Layer`.

- [ ] Write `TestBaselineMatchesSpec` (table of control to level, exactly the spec's table) and
  `TestBaselineIsAllLocked`, plus `TestBaselineHasNoFloorEntries`.
- [ ] Run; fail. Implement. Run; PASS.

### Task 3: The tree and who owns what

**Files:**
- Create: `bap-controlplane/internal/tenancy/store.go`, `checkpoint.go` (same pattern as `internal/policy/checkpoint.go`)
- Modify: `bap-controlplane/go.mod` (require and `replace bap-layers => ../bap-layers`)
- Test: `bap-controlplane/internal/tenancy/store_test.go`

**Produces:**

```go
func New() *Store // creates the Realm with layers.Baseline
func (s *Store) Realm() Node
func (s *Store) AddEnclave(name string) (Node, error)        // empty signed-ready layer, version 1
func (s *Store) Chain(nodeID string) ([]Node, error)         // realm first
func (s *Store) Layer(nodeID string) (layers.Layer, bool)
func (s *Store) AssignMachine(asset, enclaveID string) error // bumps membership version
func (s *Store) Membership(asset string) (Membership, bool)  // {Asset, Realm, Enclave string; Version uint64}
func (s *Store) MarshalCheckpoint() ([]byte, error)
func (s *Store) RestoreCheckpoint(raw []byte) error
```

- [ ] Tests: `TestOnlyTwoLevels` (an enclave under an enclave errors), `TestMachineBelongsToOneEnclave`
  (reassign replaces and raises `Version`), `TestMachineCannotJoinRealm`, `TestCheckpointRoundTrip`,
  `TestUnknownAssetHasNoMembership`.
- [ ] Run; fail. Implement. Run; PASS.

### Task 4: Records carry their Realm and Enclave

**Files:**
- Modify: `bap-controlplane/pkg/types/types.go` (`RegisteredAgent`: `RealmID`, `EnclaveID`)
- Modify: `bap-controlplane/internal/audit/store.go` (`Event`: `RealmID`, `EnclaveID`; new hash version covering both)
- Modify: the audit ingest and agent registration paths to stamp both from `Membership`, never from the request body
- Modify: every SQL or checkpoint form of those two records
- Test: `internal/audit/tenancy_test.go`, `internal/api/tenancy_stamp_test.go`

- [ ] Tests: `TestAuditHashCoversEnclave` (changing `EnclaveID` fails chain verification),
  `TestIngestIgnoresCallerEnclave` (a body naming another Enclave is stored under the membership's),
  `TestAgentInheritsMachineEnclave`.
- [ ] Run; fail. Implement. Run the whole control plane suite; PASS.

## Step 2: layered evaluator

### Task 5: Evaluate

**Files:** Create `bap-layers/evaluate.go`; Test `bap-layers/evaluate_test.go`

**Produces:**

```go
type Slot struct { Layer *Layer; Problem string } // Problem: "", "missing", "unsigned"
type Stack struct { Chain []Slot; Machine string } // realm first
type Source string // floor, not-permitted, layer-missing, layer-unsigned, layer-expired, realm, enclave, exception
type Decision struct { Level Level; Control, Node string; Version uint64; Source Source; ExceptionID string }
func Evaluate(st Stack, controls []string, now time.Time) Decision // no controls means "unmatched"
```

- [ ] `TestEnclaveCannotWidenLocked`, the step's proof, over every control and every pair of levels:

```go
for _, control := range allNonFloorControls {
    for _, realm := range []Level{Allow, Typed, Passkey, Deny} {
        for _, enclave := range []Level{Unset, Allow, Typed, Passkey, Deny} {
            got := Evaluate(stack(locked(control, realm), set(control, enclave)), []string{control}, now)
            if got.Level < realm { t.Fatalf("%s: enclave %s widened locked %s to %s", control, enclave, realm, got.Level) }
        }
    }
}
```

- [ ] `TestDefaultRuleStopsAtFloor` (realm `passkey`, floor `typed`: enclave `allow` gives `typed`; `typed`
  gives `typed`; `deny` gives `deny`; unset gives `passkey`).
- [ ] `TestFloorIsAlwaysDeny` (realm rule, enclave entry and exception for `floor.credentials` change nothing).
- [ ] `TestBadLayerDenies`: table of missing, unsigned, expired (`ExpiresAt == now` is expired), and zero
  `ExpiresAt`, each for the realm and the enclave, expecting `Deny` and the matching `Source`.
- [ ] `TestNotPermittedDenies` (control absent from realm, even if the enclave sets `allow`).
- [ ] `TestKillSwitchDenies` (set on the realm or on the enclave, every control is `Deny`; add source
  `frozen`).
- [ ] `TestStrictestControlWins`, `TestDeeperLevelOnlyTightens` (three-slot chain).
- [ ] Run; fail. Implement spec "Evaluation" rules 1 to 5 in that order. Run; PASS.

### Task 6: Exceptions

**Files:** Modify `bap-layers/evaluate.go`; Test `bap-layers/exception_test.go`

- [ ] Tests: `TestExceptionLoosensLocked`, `TestExpiredExceptionIgnored`, `TestExceptionForOtherTargetIgnored`,
  `TestNarrowestTargetWins` (machine `deny` beats enclave `allow`, and the reverse), `TestEqualTargetsStricterWins`,
  `TestEnclaveExceptionsIgnored`, `TestExceptionTooLongFailsCheck` (25h on `audit-mode`; 91 days on `git-push`),
  `TestExceptionNeedsReasonAndGrantor`.
- [ ] Run; fail. Implement in `Evaluate` and `Layer.Check`. Run; PASS.

### Task 7: Writes and signatures

**Files:** Create `bap-layers/validate.go`, `bap-layers/sign.go`; tests beside each

**Produces:**

```go
func ValidateEnclave(realm, enclave Layer) error // names the first offending control
type SignedLayer struct { Payload []byte; KeyID string; Signature []byte }
func Seal(l Layer, key ed25519.PrivateKey, keyID string) (SignedLayer, error)
func Open(s SignedLayer, pub ed25519.PublicKey) (Slot) // Problem "unsigned" on any failure
```

The signature covers `"bap-layer-v1\n"` + the exact payload bytes; the payload is verified as received and
never re-encoded. Decoding rejects unknown fields.

- [ ] Tests: `TestEnclaveWriteBelowLimitsRejected` (locked looser; below floor; Cedar with a `permit`),
  `TestTamperedPayloadIsUnsigned`, `TestWrongKeyIsUnsigned`, `TestUnknownFieldIsUnsigned`,
  `TestUnknownLevelOrModeIsUnsigned` (validly signed payload with level `maybe` or mode `open`).
- [ ] Run; fail. Implement. Run all module suites; PASS.
- [ ] **Stop for review.**

## Step 3: signed bundle

Sync carries the layers beside the old bundle. Nothing enforces them yet (step 3b).

- [x] **Task 8, `bap-layers/bundle.go`:** `Membership`, `Bundle{Membership, Layers}`, `Bundle.Stack(pub, asset)`,
  `Accept(prev Marks, b, pub, asset)`. Refuses an older layer version per node, an older or dropped
  membership, another realm and another machine's membership. Membership expiry caps the enclave layer.
- [x] **Task 9, control plane:** `policy.Signer` seals layers; the realm layer carries the fleet kill switch,
  sensitive paths and prompt capture, and its version rises when they change; `/api/v1/policy/sync` returns
  `layers` to an enrolled machine.
- [x] **Task 10, edge:** `policystore` accepts, caches and reopens the bundle against the pinned key.
  Test: one table of requests gives identical decisions from the bytes as sent and as cached.

## Step 3b: enforce the layers

The edge classifies commands into controls and decides with `bap-layers`; delete the old bundle settings,
toggles, danger grants, tier bundles and local override; move the three Cedar groups to controls
(`policy.cedar` is a protected file, so a person edits it); wire `passkey` per decision into each approval
path; apply the floor in audit mode; limit developer override to developer builds; `cchook` follows.

### Step 3b tasks

A machine with no control plane has no Realm: it is held to the shipped baseline. An enrolled machine is held
to its signed layers. Until step 4 assigns machines at enrollment, the control plane puts an unassigned
machine in a `default` Enclave at its first sync, or every enrolled machine would be refused everything.

- [ ] **Task 11, levels from layers:** permission rules name a `control`, not a tier; `authz.PolicyLayers`
  supplies the stack; toggles and the local `permission-policy.json` override stop applying.
- [ ] **Task 12, tool controls:** network tools, installers and public registries become the actions of
  `exfil-tools`, `installers` and `public-registry`, detected from the command as Cedar does today.
- [ ] **Task 13, passkey per decision:** a `passkey` level needs a passkey record in every approval path; the
  fleet approval mode stops applying.
- [ ] **Task 14, switches and floor:** the five switches follow the layers instead of danger grants; audit mode
  refuses credential access and changes to BAP; developer override only in developer builds.
- [ ] **Task 15, layer settings:** sensitive paths and prompt capture come from the layers; the default Enclave.
- [ ] **Task 16, removal:** program exceptions, approved effects, toggles, danger grants, approval mode and tier
  bundles, in the edge, control plane, console and `cchook`. A person deletes whole files.

## Step 4: enrollment into one Enclave

Rules (from the spec, with the choices it left open):

- While the Realm has no Enclave other than `default`, every machine joins `default`. Once one exists, a
  machine joins only the Enclave its code names or its sign-in groups map to.
- Sign-in: the groups must map to exactly one Enclave. Google and GitHub send none, so a company sign-in is
  added to the device page.
- Re-enrolling never moves a machine. A code for another Enclave is refused, unspent. Only the admin move
  route moves it.
- A machine in no Enclave is sent the Realm layer without a membership, so it denies.

Tasks, each test first:

- **T1** `tenancy/placement.go`: `EnclaveNamed(name)`, `EnclaveForGroups(groups)`, `SetGroups(enclave, groups)`,
  `CheckPlacement(asset, enclave)`, `Enrol(asset, enclave)`, `Enclaves()`; `ErrUnplaced`.
- **T2** codes: `PreRegisterRequest.Enclave`, `DevOTCRequest.Enclave`, the code remembers it; register
  checks placement before spending the code.
- **T3** sign-in: resolve groups in `authorizeDeviceSession`; company sign-in from `/device` via
  `/admin/callback`.
- **T4** admin routes under `/api/v1/tenancy`: list, add an Enclave, map groups, move a machine.

Not in step 4: managed workload hosts receive no layers, so they are given no Enclave.

## Step 5: Realm and Enclave admin roles

- Roles: `realm-admin` (`BAP_ADMIN_GROUPS`, `BAP_ADMIN_EMAILS`, or the admin token), `realm-viewer`
  (`BAP_VIEWER_GROUPS`), `enclave-admin` and `enclave-viewer` (groups a Realm admin maps to the Enclave).
  Enclave access is worked out on each request, so unmapping a group ends it at once.
- Every admin route already requires a Realm role. The Enclave-scoped ones are `GET /api/v1/tenancy`,
  `GET|POST /api/v1/tenancy/layer` and `/admin/me`. A test walks every registered route.
- Changes are patches: a control set to null is inherited (Enclave) or no longer permitted (Realm). An
  Enclave write is checked against the Realm's limits and refused naming the control.
- An Enclave admin may turn their kill switch on and add sensitive paths. Only a Realm admin may turn
  it off or remove a path.
- Exceptions: Realm admin only, with target, reason and expiry; revocable.
- `cedar_forbid` cannot be written: machines do not evaluate layer Cedar yet.

Tasks, each test first: **T1** `layers.Controls()` and `tenancy/edit.go`; **T2** roles and sign-in;
**T3** layer, exception and admin-group routes; **T4** the route walk.

## Step 6: Explain

Every decision names the level, control, deciding node or exception or floor, layer version and next step.

Tasks, each test first:

- **T1** `bap-layers`: `func (d Decision) Next() string`, worked out from `Level` and `Source`; empty for
  `allow`. It is a method, so nothing new is signed or stored with the layers.
- **T2** Audit events carry the decision (level, control, source, node, version, exception, next), covered
  by a new hash version.
- **T3** `bapedge policy what-if "<command>"`: the decision for each effect, using this machine's layers.
- **T4** `POST /api/v1/tenancy/what-if`: the decision per control for a node (and optionally a machine),
  including with a proposed layer change, without saving it. It takes controls, not a command: the
  classifier is on the machine. Proposed exceptions are not covered. Enclave roles may ask only about
  their own Enclave.

## Step 7: Console

7. **Console.** A "Policy layers" view in `dashboardui/web` (`layers.js`): tree, effective levels with source,
   exceptions, what-if. It reads only; layers are still edited through the API. What-if changes one control
   level; kill switch changes are API only. An Enclave role sees this view and no other. The dashboard now
   refuses remote `/api/v1/tenancy` requests when remote admin is off.
