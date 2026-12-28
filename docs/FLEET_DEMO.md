# Fleet demo: 150 agents, zero standing privileges

```powershell
python scripts/fleet_demo.py
```

It installs a throwaway, portable BAP into `%TEMP%\bap-fleet-demo` (control plane with a SQLite database, gateway,
and a stand-in business API), starts 150 Python agents, and deletes the folder when you press Enter.
No LLM and no model key: each agent picks its work at random from fixed sets. No two agents share a
person, host or mission, and no call repeats a record number.

Needs Python 3.9+, `python -m pip install cryptography`, and Go. 150 separate programs need about 5 GB of
free memory; `--agents 30` is enough to see everything. Your installed BAP and `~/.bap` are not used.

## What each agent does

| Step | What happens | Zero-trust point |
|---|---|---|
| 1. Enroll | Its workstation trades a one-time code for a credential bound to its own key | A copied credential is useless without the key |
| 2. Session | Says what it is there to do (a case number) | Every action is tied to a purpose |
| 3. Register | The agent process makes a second key and registers. A new kind of agent waits for approval | Unknown code gets nothing |
| 4. Work | For each call: ask for one grant, present it at the gateway, it is spent | No standing access |
| 5. Misbehave, sometimes | Asks to delete, spends a grant twice, or presents it with another key | Refused each time |
| 6. Subagent, sometimes | Registers a helper that may only read | A child never gets more than its parent |

Five kinds of agent, each with its own rules: `support-bot` (orders, tickets), `billing-bot` (invoices, order
reads), `care-bot` (patients), `release-bot` (deploys, ticket reads), `triage-bot` (tickets).

## What you will see

The terminal prints the addresses and an admin token, then a running count every few seconds.

**Roles page** (`/agents`, paste the admin token). Start here.
- `release-bot` is waiting under **Needs decision**. Approve it and about 30 agents start working.
  (`--auto` approves it for you.)
- The running agents, with their subagents. **Kill** stops one agent; its program says so and exits.
- Calls, filterable by **Refused** and **Allowed**, each refusal with its reason.
- The roles that approvals created, with their expiry.

**Dashboard** (`/dashboard/`, unlock with the same token).
- The counters: agent sessions, risky actions stopped, waiting for you, and the tamper-proof record.
- **What agents did**: the live feed, allowed and refused.
- **Needs you**: a few agents (at most one in ten, once each) that were refused a delete and asked a person.
  Approve or deny them; the decision is recorded, and the agent does not wait for it.
- **Where agent sessions are protected**: the sessions and their workstations, with session control.
  Freezing a workstation stops its agent's grants; the freeze-all button stops the whole fleet at once,
  and the terminal shows agents being held until you lift it.

## Options

`--agents N` (up to 180), `--auto`, `--keep` (leave the folder, to open `cp.db` or the logs), `--seed X`
(the same people and missions again), `--bin-dir DIR` (use built binaries instead of Go), `--no-browser`.

## If something fails

The terminal shows the first failing agent's error. Full logs are in the install folder's `logs` directory;
run with `--keep` so they survive.
