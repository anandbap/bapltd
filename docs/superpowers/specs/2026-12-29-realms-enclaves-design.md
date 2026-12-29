# Realms and Enclaves

Status: for review. Nothing is built.

## Intent

An enterprise (Realm) sets the limits. Its business units (Enclaves) run inside them and write their own
policy without being able to widen those limits. BAP is not live, so nothing here keeps old behaviour or
old data for compatibility.

## What exists today

Found by reading the code, not by running it.

| Area | Today | Where |
|---|---|---|
| Tenancy | No Realm, Enclave or organisation concept. | whole tree |
| Policy | One store, one signed bundle and one version for the fleet, plus per-machine extras. | `bap-controlplane/internal/policy` |
| Signing | The bundle is signed per machine as text lines that both sides rebuild by hand. | `signer.go` `CanonicalBundlePayload` |
| Levels | `allow`, `approve`, `deny`. Unmatched actions get `approve`. Typed code or passkey is one fleet-wide switch. | `authz/permission_policy.go`, `policy/approval_mode.go` |
| Admin changes to levels | Eight toggles that replace a rule's level. | `policy/permissions.go`, `authz/permission_toggles.go` |
| Loosening | Five per-machine "danger" switches; program exceptions; approved effects; a locally signed `permission-policy.json`. | `policy/danger.go`, `permission_policy.go` |
| Fixed refusals | Cedar `forbid` rules, mixing credential protection with network tools, installers and registries. | `bap-edge/policy.cedar` |
| Audit mode | Refuses nothing, including credential reads and changes to BAP's files. | `authz/shadow_floor.go` |
| Admins | One admin token, and `admin` or `viewer` from identity-provider groups. No scope. | `api/admin_signin.go` |

## Approaches

| Approach | Trade-off |
|---|---|
| **A. A levels evaluator shared by control plane and edge (recommended)** | One function decides for online, offline and what-if, and can name the layer. Adds a Go module both import. |
| B. Each layer as a Cedar policy set | Reuses the engine, but Cedar has no levels, and a `forbid` cannot be loosened, which rules out Default rules. |
| C. The control plane merges the layers into one bundle per Enclave | Smallest edge change, but the edge cannot name the layer or version, and the bundle would not carry all layers. |

## Model

**Nodes** form a tree: `{id, kind, parent, name}`. Version 1 ships exactly two levels: one Realm per control
plane, and Enclaves directly under it.

**Ownership.** Machines and agents belong to one Enclave. Policy, settings and exceptions belong to a
node. Audit events record both the Realm and the Enclave. Grant rules and agent approvals belong to the
Realm only in version 1.

**Settings in a layer:** the kill switch (any layer in the chain can freeze, none can unfreeze a higher
one), sensitive paths (union), and prompt capture (Realm only).

**Levels**, loosest first: `allow` < `typed` < `passkey` < `deny`. An unset value is invalid and is treated
as `deny`. A `passkey` action with no enrolled passkey is refused. A passkey also satisfies `typed`.

**Controls** are the things a level is set on:

| Control | Shipped Realm level |
|---|---|
| `inspect`, `git-local`, `git-sync`, `workspace-edit`, `build-test` | allow |
| `git-rewrite`, `git-push`, `interpreters`, `network-egress`, `destructive-admin` | typed |
| `unmatched` (no other control matches) | typed |
| `exfil-tools`, `installers`, `public-registry` (today Cedar `forbid`) | deny |
| `hooks-disabled`, `audit-mode`, `dev-override`, `insecure-tls`, `auto-approve` (`allow` or `deny` only) | deny |
| `floor.credentials`, `floor.policy-files` | deny, fixed in code |

Every shipped Realm rule starts `locked`.

## Evaluation

Each action maps to one or more controls. Each control gets a level, and the strictest result wins.

1. A floor control is `deny`. No layer or exception changes it.
2. Any layer in the machine's chain that is missing, expired or not validly signed: `deny`.
3. No Realm entry for the control: `deny` (not permitted).
4. `locked`: the stricter of the Realm level and the Enclave level.
5. `default`: the Enclave level if set, never looser than the Realm's `floor`; otherwise the Realm level.
6. A live exception replaces the result for its target. It never lifts a denial from rules 1 to 3, or a
   kill switch.

An Enclave layer must exist and be signed, but a control it does not mention inherits the Realm's result.
An Enclave entry for a control the Realm does not list permits nothing. In a deeper tree, only the Realm's
direct children may loosen a `default` rule; lower levels only tighten.

**Exceptions** are written only by a Realm admin and are part of the signed Realm layer:
`{id, control, target (node or machine), level, reason, granted_by, granted_at, expires_at}`. The narrowest target
wins (machine, then Enclave, then Realm); between equals, the stricter level. They last at most 24 hours
for the five switch controls and 90 days for others.

**What they replace:** the per-machine danger switches, program exceptions and approved effects. The local
`permission-policy.json` override and per-risk-tier bundles are removed, because both sit outside the layers.
Sensitive paths become the union of all layers, so a lower level can only add.

**Cedar.** The floor, outside-workspace writes, anti-tamper, encoded commands, credential dumping and
disabling antivirus stay as Cedar `forbid` in the shipped base. Network tools, installers and public
registries move to controls. An Enclave may add Cedar `forbid` rules only.

## Signed bundle (step 3)

One response per machine carries the Realm layer, the Enclave layer and a signed membership record
`{asset, realm, enclave, membership_version}`. Each has its own version and expiry. Rollback is refused per
node, and an older membership version is refused, so a moved machine cannot replay its old Enclave.
The control plane evaluates the same bytes with the same function, so offline matches online. One control
plane key signs all layers: a signature proves the control plane issued a layer, not which admin wrote it.

## Enrollment and roles (steps 4 and 5)

- An enrollment code is created for one Enclave. Sign-in enrollment maps identity-provider groups to an
  Enclave; no match, or more than one, refuses enrollment. Only a Realm admin moves a machine.
- Agents take their machine's Enclave. Server workloads are assigned at registration.
- Roles are `realm-admin`, `realm-viewer`, `enclave-admin`, `enclave-viewer`. The admin token is a
  break-glass Realm admin. Every admin route requires a Realm role unless it is listed as Enclave-scoped.
- An Enclave admin edits only their own Enclave's layer, within Realm limits. A write that would loosen a
  locked rule or go below a floor is rejected and names the rule.

## Decisions and console (steps 6 and 7)

Every decision names the level, control, deciding node (or exception or floor), layer version and next step.
`bapedge policy what-if "<command>"` and a control plane endpoint answer "what would happen", including for a
proposed change. The console shows the tree, each control's effective level and source, and exceptions.

## Out of scope

More than two levels in the product, several Realms per control plane, per-Enclave signing keys, and
layering the gateway's and Copilot interceptor's own checks.

## For you to decide

1. **Audit mode and the floor.** You asked for credential and policy-file protection to be always Locked.
   Today audit mode refuses nothing. **Proposed:** the floor blocks even in audit mode. This also means
   changing the wording in `CLAUDE.md` that says nothing is blocked there.
2. **Unmatched actions.** "Not permitted is denied" could mean unknown programs are refused outright.
   **Proposed:** the shipped Realm permits `unmatched` at `typed`, visibly, and a Realm can set it to `deny`
   or delete it.
3. **Developer override** suspends policy-file protection today. **Proposed:** it works only in developer
   builds (the existing `devoverrides_on` build tag), so a release build keeps the floor always.
