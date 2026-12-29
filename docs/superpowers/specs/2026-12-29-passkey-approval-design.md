# Passkey approval in the control plane and edge

Date: 2026-12-29. Status: for review. No code has been changed.

Lines marked **(my call)** were not decided by the owner. Check those.

## Intent

An agent on a developer's machine must not be able to approve its own requests. Today
`bapedge zsp approve` rests on a one-time code typed in a terminal and on checks of the calling
process. A program that gets its own terminal can answer the code
(`bap-edge/cmd/zsp_approval.go`), and local approval records are signed with a secret on disk
(`pepper.key`, `bap-edge/internal/authz/zsp_store.go`).

This meets acceptance item T75 in `docs/VISION_ACCEPTANCE.md`: a fresh human proof bound to
session, effect, resource and expiry, with replay rejected.

## Decisions from the owner

1. The control plane is the default. Approval happens on a control plane page with a passkey.
2. If the control plane is unreachable, edge decides from past approvals, then Windows Hello.
3. Offline tolerance is 10 minutes, configurable up to 4 hours. After that, deny.
4. Offline: reuse exact past approvals; ask Windows Hello for anything new or risky.
5. Any passkey provider that reports user verification is accepted: Bitwarden, a phone, Windows
   Hello or a security key. This widens decision 4: offline, "Windows Hello" means the Windows
   passkey prompt with whichever provider answers it.

## Goals

- Every way of granting approval needs a passkey once the organization turns it on.
- Edge checks the signature itself, at approval and each time the grant is used.
- Offline is never more permissive than online.

## Not in scope

Mobile approval, several approvers, authenticator attestation, FIDO certification, macOS and
Linux native prompts, changes to the token service, and passkeys for gateway write approvals
(ADR-011) or administrator actions. The last two can reuse the same control plane code later.

## Not goals

- Proving the person understood what they approved.
- Protection against a modified `bapedge`, a compromised operating system or a stolen PIN.

## Approaches

| Option | What you get | Cost | Verdict |
|---|---|---|---|
| Control plane page only | One code path on every OS; the page shows the real action | No offline approval | Rejected: offline is required |
| Native Windows Hello only | Works offline | Windows only; the prompt does not show the action; another program can raise its own | Rejected as the default |
| **Page by default, Windows Hello offline** | Safer path normally, offline still works | Two ceremonies to build and test | **Chosen** |

Within the chosen option, offline decisions could use history only, Hello only, or **history
then Hello** (chosen).

## The signed approval

One record is used online, offline and in history.

- `request`: version, request ID, workstation, user, agent, project, session, actions,
  resources, exact command or tool arguments, creation time, expiry.
- `nonce`: 32 random bytes.
- `challenge`: SHA-256 of a version label, the nonce and the canonical JSON (RFC 8785) of
  `request`.
- The WebAuthn assertion over that challenge.

Edge recomputes the challenge from the request it is about to run and checks the challenge,
ceremony type, origin, RP ID, user presence, user verification and signature. A record for one
action is useless for another.

Online, the control plane makes the nonce. Offline, edge makes it and is the verifier. That
offline use follows the WebAuthn data formats but is not a standard relying party ceremony
**(my call)**.

The grant stores the record. A grant without a valid record is refused when passkey mode is on.

## Public keys and settings

The signed policy bundle carries the approval mode, the offline budget and the public keys of
this workstation's user. Edge already pins the control plane's policy signing key and verifies
the bundle (`bap-edge/internal/policystore/trust.go`).

## Enrollment

- On a control plane page, after a named sign-in (company provider, Google or GitHub). The
  shared administrator token cannot enroll a passkey.
- The first passkey needs only that sign-in. Adding or replacing one needs an existing passkey
  or an administrator reset **(my call)**.
- Without an identity provider (one-time-code enrollment), `bapedge passkey enroll` asks for a
  one-time link with the workstation credential. A program on that machine could ask too, so the
  first passkey added this way approves nothing until an administrator confirms it, comparing a
  short code with its owner. The link's pass opens neither the history nor the approval page.
- The RP ID is the control plane's host name. It needs HTTPS or `localhost`, not an IP address.
  Changing it means enrolling again.
- Administrators can list and revoke passkeys. Every change is audited.

## Online approval

1. An action needs approval. Edge refuses it and records the request, as today.
2. The person runs `bapedge zsp approve <id>` in their own terminal.
3. Edge sends the request to the control plane and opens its page.
4. The page shows the exact action. The person confirms with a passkey or cancels.
5. The control plane verifies it. Edge fetches the record, verifies it again and makes the grant.

Cancel, timeout or a failed check leaves the request pending. Deny needs no passkey.

## Offline approval

The window is the signed policy lease that already exists (`ValidUntil`,
`bap-controlplane/internal/policy/lease.go`). It starts at the last successful sync.

| Case, inside the window | Result |
|---|---|
| Policy allows without approval | Runs, as today |
| Policy denies | Denied |
| Needs approval, eligible, exact match in history | One execution, logged as offline |
| Needs approval, anything else | `zsp approve` raises Windows Hello and prints the action first |
| No Hello, cancelled or failed | Denied |

After the window every agent decision is denied, reads included. Edge already refuses every
command on an expired lease. A person's own terminal is not affected.

**Exact match** means the same user, workstation, agent, project, actions, resources and command
or arguments, with a valid stored record no older than 30 days **(my call)**. Age is counted from
the signed creation time. The record's expiry limits its use as a grant, not as history.
Approvals made online or by Windows Hello both count. A later denial or `zsp revoke` of the same
action removes it **(my call)**.

Session approvals, remembered rules and auto-approve windows do not apply while offline
**(my call)**.

**Not eligible for history** (Windows Hello each time):

- rules marked `no_auto_approve` (push, delete, network egress, administrative and similar);
- policy, grant, admin and governance actions, sensitive paths and CI files;
- interpreters and unknown programs, because the same command line can run changed code
  **(my call; this is the one most likely to feel strict)**;
- approvals given for a whole session or as a remembered rule **(my call)**.

A security key also works in the native prompt. A machine with neither can still use history.

### Lease changes

- `--policy-max-age` defaults to 10 minutes and accepts 1 minute to 4 hours. Today it defaults
  to off, accepts up to 168 hours and is required in production. A deployment set above 4 hours
  would fail to start **(my call: BAP is not live, so no migration)**.
- When the lease has expired, edge tries one longer sync before denying, so a slow control plane
  does not cause a false refusal **(my call)**.
- Reconnecting restores work without `bapedge login` **(my call)**.

### On reconnect

Edge uploads each offline decision with its record. The control plane verifies it again, audits
it and flags any that fail or used a revoked passkey.

## Other approval paths

With passkey mode on, the typed code is refused everywhere **(my call for each row)**.

| Path | Rule |
|---|---|
| `zsp approve`, `approve --session` | Passkey; the signed request states the session scope |
| `approve --remember`, `zsp coach` rules | Passkey to create a rule; removing one needs none |
| `zsp autoapprove on` | Passkey, online only; the window length is signed. Turning it off needs none |
| `zsp authorize --oob-approve` | Passkey |
| `zsp policy-sign` | Passkey |
| `dev-override on` | Passkey where the build allows overrides at all |

Planning found more paths than this table: the in-line step-up prompt, `trust` and `permissions`,
and the egress and policy boundary approvals. They need a passkey too **(my call)**. The plan's
Task 9 lists every path for the owner's review before changing any.

## Turning it on

An organization setting, `typed_code` (default) or `passkey`, delivered in the signed bundle.
A local setting cannot change it. A user with no enrolled passkey is told where to enroll, and
approvals are refused until then. An install with no control plane keeps the typed code
**(my call)**.

## Limits

- The pinned key and the grant files are writable by the same user. A forged grant alone fails.
  A program that can also replace the pinned key and the bundle gets past this design. A
  machine-wide, administrator-only location for the pin would close that; it is not included.
- Use counts are local, so restoring old files can replay an approved action until the grant
  expires.
- A revoked passkey or changed rule is not seen offline, for at most the window.
- Expiry relies on the machine clock, which a standard Windows user cannot change by default.
- The native prompt does not show the action.
- The provider decides what counts as user verification. If a password manager counts an already
  unlocked vault, software that controls the desktop might approve with a click. The owner chose
  to accept any provider (decision 5). The synced flag is recorded in the audit trail.
- A phone may not work without internet access. Not tested.

## Build order

1. **Trial first:** a passkey enrolled in the browser with Windows Hello can be used from
   `webauthn.dll` under the same RP ID. If it fails, edge enrolls a second, native passkey and
   the rest of the design holds.

   Result, 2026-12-29, on `localhost`, as the owner reported it: **passed with Bitwarden, not yet
   tried with Windows Hello.** Bitwarden took the enrollment in the browser. The native call was
   then answered from the phone, and the signature and user verification checked out. A real
   host name over HTTPS is also untried.

   The owner then chose to accept any provider (decision 5), and reported that with Bitwarden
   as the default, choosing another option offers Windows Hello too.
2. Control plane: registration, assertion, storage, pages.
3. Signed bundle: mode, budget, keys. Lease limits.
4. Edge: record verification, online approval, every other path.
5. Offline: history match, Windows Hello, upload on reconnect.

## Tests

- A software authenticator drives automated tests. Real Windows Hello is checked by hand on
  real hardware.
- Refused: changed command or resource, replayed or expired record, missing user verification,
  wrong RP ID or origin, revoked passkey, another user's passkey, forged grant, typed code in
  passkey mode, history match for each ineligible class, any decision after the window.

## Left to the builder

Route names, storage tables, page layout, the WebAuthn library (`go-webauthn` is the candidate,
installed through the approved mirror) and how edge learns that the page was completed.
