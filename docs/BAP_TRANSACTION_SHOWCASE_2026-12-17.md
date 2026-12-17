# What went through BAP, and what it missed: a real day, 2026-12-17

This is real output from one developer workstation (Windows, enforce mode, enterprise managed) after a day of heavy
agent work. The corporate email and the admin token are redacted. Nothing was edited except the redactions and a
few unchanged lines removed for length. Reproduce it with:

```powershell
bapedge status
bapedge history --review --since 24h
```

The point is not that the numbers look good. The point is that you can see what flowed through, and where BAP was
blind or wrong, instead of trusting it.

## 1. What `status` said, before and after we fixed it

The first run, on the build that read only the pending ledger:

```
PROTECTION CONTROLS - WHICH CHECKS RAN (C1-C5, last 24h):
  C2 Broker policy               NOT_OBSERVED
  C3 Content pinning             NOT_OBSERVED
  Local Ledger:   0 event(s) retained on this machine
```

That was **wrong**. The machine had run hundreds of governed commands. The daemon uploads each event within seconds
and moves it into a recovery archive file, so the file `status` read was nearly always empty. After the fix:

```
Layer 4 (Broker): AVAILABLE - OS-wide enforcement is not attested here (356 event(s), 4 blocked, last 19:20:01Z)

C1 Hook block                  NOT_OBSERVED - no check of this kind reported in the last 24h
C2 Broker policy               OBSERVED     - 208 event(s), 4 blocked, last 19:20:06Z
C3 Content pinning             OBSERVED     - 414 event(s), last 19:20:02Z
C4 Anomaly risk                OBSERVED     - 4 event(s), last 17:59:20Z
C5 Control-plane attestation   NOT_OBSERVED - no check of this kind reported in the last 24h
```

Lesson: a status screen that reports "nothing" is as dangerous as one that reports "all good". Both were blind trust.
`NOT_OBSERVED` now always means "no evidence reached the ledger", never "it is off".

## 2. What the review found

```
Totals (real sessions only): 207 event(s), 127 allowed, 4 blocked; 4 real and 28 fixture session(s)

Refusals by cause:           other 3, policy_expired 1
Events by reporting layer:   broker 206, discovery 1

Allowed actions by how they were authorised:
  policy                 73
  manual_human           29
  session_pattern        25
```

127 allowed actions, and the review can say who or what allowed each: 73 by signed policy, 29 by a human at the
terminal, 25 by a session pattern a human approved once for that session.

## 3. What BAP missed or got wrong (the useful part)

| # | Finding | Evidence | Status |
|---|---------|----------|--------|
| 1 | **Layer 1 (native hooks) never reported for Claude Code.** C1 is NOT_OBSERVED, the review raises `hook_silent` for all four real sessions, and `status` shows the Claude Code plugin as `Degraded`, enforcement `Unverified`. File edits and reads made with the agent's native tools are therefore **not in the ledger**. Only shell commands through the broker are. | `hook_silent` x4; plugin State: Degraded | **Open. Biggest gap.** |
| 2 | **No prompts recorded.** 63, 90 and 53 actions in three sessions have no prompt, so the cause of those actions cannot be reviewed. | `no_prompts` x4 | Open |
| 3 | **Control-plane attestation (C5) never ran.** | C5 NOT_OBSERVED | Open |
| 4 | **`status` counted 356 broker events where the review counted 207.** Each control-plane address keeps its own archive copy and `status` counted all of them. | 356 vs 207 | Fixed, tested |
| 5 | **`status` reported nothing at all** (section 1). | 0 events | Fixed, tested |
| 6 | **`history --review --since 24h` was refused**: the flag parser did not know `--since` takes a value. | usage error | Fixed, tested |
| 7 | **Replay bookkeeping files were listed as ledgers** (`*.cursor`), inflating "13 ledgers". | ledger list | Fixed, tested |
| 8 | **The ledger is spread across 13 files** in four directories, so a review of one file hides events in the others. | `ledger_fragmented` | Open: pick one state directory per machine |
| 9 | **28 test sessions share the ledger with 4 real ones.** They are excluded from the totals, but they should not be there. | `fixture_in_ledger` | Open |
| 10 | **A refusal was blamed on the wrong thing.** One denial was an expired signed policy, not a violation. The review flags it so nobody "fixes" it by widening an allowlist. | `policy_expired` | Working as intended |
| 11 | **`status` said "Scan Receipt: PENDING upload (7 observations spooled)" while also saying "Spool Backlog: 0 pending entries (all audit logs ingested)".** Eight discovery receipts were never uploaded. Both lines cannot be true; the spool line covers only audit events. | status | Open |
| 12 | ~~A stale approval request sat pending all day.~~ **Retracted.** Requests live 30 minutes and `status` already hides expired ones; `req-0ced6a87` was a recent request. Requests that do expire undecided stay on disk, so `bapedge heal` sets those aside (HEAL-004). | Pending Human Approvals: 1 | Corrected |
| 13 | **The approver was not recorded on 41 approvals** (`approval_approved` with no name). The installed `bapedge` is an older build; the build in this repo records `by=<username>` and says `user-unknown` when no name can be found. | approvals list | Fixed in the new build; installing it is the remaining step |
| 14 | **The control plane was unreachable for several seconds at a time** (cloud cold start), so session registration timed out while work continued locally. Enforcement held; central visibility lagged. | CLI notice | Expected, but it is why two-way sync exists |

## 4. How to read this

- **Allowed does not mean safe.** It means BAP let it run.
- **Blocked does not mean attack.** Three of four refusals were ordinary "needs approval" outcomes.
- **A quiet layer is a question, not an answer.** Finding 1 is the example: hooks looked fine in the settings, but no
  hook event ever arrived. Only the ledger could say so.
- Fix the biggest gap first: with Layer 1 silent, every native read and edit by the agent is unobserved. That is
  where the next engineering effort goes, ahead of new features.
