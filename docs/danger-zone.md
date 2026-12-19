# Danger zone

Some options loosen enforcement on one machine. Every one is **off by default** and can be switched on
only by the control plane the machine enrolled with. An environment variable, a file or a command-line
flag on the machine is ignored.

| Option | What it allows |
|---|---|
| `hooks-disabled` | `BAP_HOOKS=false` and its relatives stop the agent hook from governing a session |
| `audit-mode` | Violations are recorded but not blocked |
| `dev-override` | Suspends anti-tamper and task-grant checks for a time-boxed window |
| `insecure-tls` | Enroll without verifying the control plane's certificate |
| `auto-approve` | Approve-tier requests are granted without asking, until the window ends |

## How it works

An administrator opens **Danger zone** in the dashboard, picks one enrolled machine and one option, gives a
duration of at most 24 hours and a reason (both pre-filled, changeable), ticks **I accept the risk**, and
presses **Switch on**. It is never fleet-wide. The **Events** tab shows each machine's next policy sync and
the options it was sent.
Each change is recorded in the audit trail.

The control plane signs a small grant for that option and machine. It is bound to the control plane's
address, its key, the machine and an expiry. A grant lasts at most 2 hours and is renewed at each policy
sync while the switch is on, so switching it off here takes effect at the machine's next sync, and a machine
that cannot reach the control plane loses the option when its grant runs out. The machine re-verifies the grant
every time the option is used.

## What a machine accepts

A grant counts only if all of these hold:

- the machine is enrolled, and the grant names the control plane's address and key that the machine pinned
  when it enrolled;
- it names this machine's asset id, has not expired and does not claim to last more than 24 hours;
- the control plane has an `https` address that is not on this machine. A control plane running on the machine
  itself can never switch anything on;
- if an administrator locked the machine to one control plane in the managed config, the pinned address
  matches the lock.

A grant from another control plane, another machine or another domain is ignored. Moving a machine to
another control plane requires an administrator to remove the enrollment: `BAP_ALLOW_REPIN` no longer exists.

Setting `BAP_POLICY_DIR` or `BAP_STATE_DIR` makes a distribution build refuse every danger option, because
whoever sets them could point the check at an enrollment and a grant they made themselves.

## Developer builds

A build made from source with developer overrides (`-tags devoverride` in bap-edge,
`AllowDevOverrides=true` in the hook) keeps the local switches on a machine that has **no control plane**.
Once the machine is enrolled the control plane decides, whatever the build.

## Setting it up

Set `BAP_PUBLIC_URL` on the control plane to the `https` address machines enroll with. On Render it defaults to
`RENDER_EXTERNAL_URL`; set it only if machines enroll through a custom domain. Without it no grant can be issued,
and the dashboard says why.

After switching an option on, run `bapedge sync` on the machine. The dashboard lists machines by the name they
registered with and their machine id.

A control plane without persistent storage (Render's free plan) forgets its switches and machine list on every
restart. A machine reappears at its next sync; switch the option on again.

## Limits

- A user who can delete or rewrite files in their own profile can remove or forge the pin. Only managed mode
  (an administrator-owned trust anchor and a locked control plane address) closes that.
- A public look-alike control plane that someone stands up is excluded only by managed mode's locked address.
- The same operating-system user can read the workstation's keys and the agent's environment. Run the broker
  and key store as a separate service account (BAP-1719); the checks here stop agents that follow the protocol,
  not a deliberately hostile local process.
- Unenrolled workstations on distribution builds can no longer use audit mode or `BAP_HOOKS=false`
  until a control plane switches them on.
