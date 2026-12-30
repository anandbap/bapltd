# Approval paths

Every way something gets permitted, and what passkey mode should do about it. **For the owner's
review before Task 9 changes any of them.**

Classes: **needs passkey**, **removes access only**, **maintenance, not an approval**.

Done already: `zsp approve` (and `zsp inbox`, which calls it) asks for a passkey in passkey mode.

## Needs passkey

In the spec's table:

| Path | Code | Guard today | Change |
|---|---|---|---|
| `zsp approve`, `--session` | `cmd/zsp_approval.go` | agent refusal, typed code | Done |
| `zsp approve --remember` | `cmd/zsp_coach.go`, `authz/approval_coach.go` | agent refusal, typed code | The rule stores the record and it is checked on every use |
| Session rules | `authz/approval_session.go` | created by `zsp approve` | Same |
| `zsp autoapprove on` | `cmd/zsp_autoapprove.go` | agent refusal, danger-zone gate, typed code | Passkey signs the window length; the window stores the record |
| `zsp authorize --oob-approve` | `cmd/zsp.go` | agent refusal, typed code | Passkey |
| `zsp policy-sign` | `cmd/zsp.go` | `BAP_IN_BROKER` only | Passkey |
| `dev-override on` | `cmd/dev_override.go` | environment variable checks only | Passkey, where the build allows overrides |

**Not in the spec's table. Each one needs your decision.**

| Path | Code | Guard today | Proposed |
|---|---|---|---|
| Inline step-up prompt (once, session, project, global) | `cmd/exec.go` `promptHumanStepUpApproval` | a typed letter on the terminal | No prompt in passkey mode: raise a pending request for `zsp approve` |
| Session trust recorded by that prompt | `cmd/exec.go` `recordSessionTrust` | a file on this machine | Not written and not read in passkey mode |
| `trust` (session, project, global folder access) | `cmd/trust.go`, `authz/permissions.go` | `BAP_IN_BROKER` and the agent hook | Passkey; the permission stores the record |
| `egress allow` | `cmd/boundary.go` | agent hook only; records "human approved" with no check | Passkey; the profile stores the record |
| `learn apply` | `cmd/boundary.go` | same | Same |
| `heal --apply` hook and config changes | `cmd/heal.go` | agent refusal, typed code | Passkey |

## Removes access only (no passkey)

`zsp deny`, `zsp revoke`, `zsp autoapprove off`, `zsp coach forget`, `untrust`, `dev-override off`,
kill switch and revocations.

## Maintenance, not an approval (left as they are)

These change BAP's own files. None permits an agent action, and each keeps its agent refusal.

| Path | Code |
|---|---|
| `pin add/update/scan/unpin/clear`, `scan --fix` | `cmd/pin.go`, `cmd/scan.go` |
| `doctor` re-pinning `policy.cedar` | `cmd/doctor.go` |
| `sync` updating the workspace policy from the signed bundle | `cmd/sync.go` |
| `config` changing who runs approval-tier commands | `cmd/config.go` |

**Question:** re-pinning and `sync` accept a changed policy file. If you count that as an approval,
move these two rows up to "needs passkey".

## Decided on the control plane (outside this change)

Escalation resolve, managed approvals, policy approvals, agent approvals, endpoint step-up and write
approvals are decided on the control plane with an administrator credential or OIDC. The spec leaves
passkeys for gateway write approvals out of scope. Policy exceptions an administrator signs reach the
machine in the signed bundle and need no passkey here.

## How passkey mode reads what was saved

A rule, auto-approve window, developer override, trusted folder, allowed host or installed policy
keeps the signed record. Each use verifies it and compares it with what is saved, so one that was
written by hand, or made before passkey mode, is ignored.

Also in passkey mode:

- `BAP_DEV_OVERRIDE`, `BAP_DEV_MODE` and `dev_override` in `bap-config.json` do nothing.
- Writable folders saved in a boundary profile (`extra_write`) are ignored: no command approves them.
- Rules, trust, hosts and policies approved before the switch must be approved again.

## Not covered by any of the above

- The record does not sign a rule's shell or the script contents it pins, or a session trust's
  session.
- Test builds tagged `headlessstepup` let `BAP_STEPUP_DECISION` answer for a person. Released builds
  do not.
- A passkey record can be copied into another permit on the same machine until it expires, by someone
  who holds the machine's local signing secret.
