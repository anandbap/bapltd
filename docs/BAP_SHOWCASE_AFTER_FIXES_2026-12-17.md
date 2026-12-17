# BAP transaction showcase: after the fixes (2026-12-17, evening)

Companion to [BAP_TRANSACTION_SHOWCASE_2026-12-17.md](BAP_TRANSACTION_SHOWCASE_2026-12-17.md). Same workstation, run
from the rebuilt development binary (`bap-edge\dist\bapedge-dev.exe`). The installed `bapedge` and its daemon (v1.15.14)
are unchanged on purpose, so anything the daemon does still follows the old code.

## What changed between the two runs

| Question | Before | After |
|---|---|---|
| Is Layer 1 (native hooks) seeing anything? | NOT_OBSERVED, 4 sessions flagged `hook_silent` | **OBSERVED: 77 events, 4 blocked, last seen within the minute** |
| Do the registered hook commands point at files that exist? | Not checked; `interceptor.exe` was missing | **Checked by `status`: every hook command in 2 settings files resolves** |
| Anything BAP can repair itself? | Not a concept | **`bapedge heal`: "Nothing to heal: every check passed."** |
| Are layers and controls separate? | One mixed table | **L1-L5 (where an action can be intercepted) and C1-C5 (which check ran) are separate** |
| Controls, last 24h | C1 and C5 NOT_OBSERVED | **C1 38 events (9 blocked), C2 249 (4 blocked), C3 444, C4 4**; C5 still NOT_OBSERVED |
| Do status and review count the same events? | 356 against 207 | Both read the recovery archives and count an event once |
| Who approved? | Blank on every approval | **Approvals made after the rebuild carry `by=User method=human_interactive_oob req=<id>`**; older ones stay blank because the old build never wrote the name |
| Allowed actions by how they were authorised | policy 73, manual 29, session pattern 25 | policy 153, manual 35, **session pattern 43** |

The review window is a rolling 24 hours, so the totals are larger than before: 362 events, 231 allowed, 8 blocked,
from 4 real and 28 fixture sessions.

## What this run still shows BAP has not solved

1. **C5, control-plane attestation, was never observed.** Nothing in the last 24 hours reported an attestation check.
2. **Scan receipts: the three newest are still PENDING** (26 observations each); the older ones with 1 observation were
   acknowledged. The daemon that uploads them is the installed v1.15.14, which still uses the old 2-second upload limit
   and does not record why an upload failed. The fix (15 seconds, and the error shown by `status`) is in the source
   and only takes effect in a daemon built from it. Larger reports failing while tiny ones succeed fits a timeout; it
   is not yet proven.
3. **Ten ledger files** are read for one workstation (NEW-30, `ledger_fragmented`). Events in one are invisible to a
   review of another; keeping one state directory per machine is still advice, not enforcement.
4. **`hook_silent` still lists three older sessions.** They ran before the hooks were repaired; the current session is
   not in the list. It will age out of the 24-hour window.
5. **28 fixture sessions share the ledger with 4 real ones.** They are excluded from totals but still make the ledger
   harder to read (NEW-30 follow-up).
6. **14 ledger fields never reach the control plane** (NEW-31), so the console cannot show the caller binary, its
   hash, the process tree or linked sessions.

## What was not tested in this run

The two-way sync between the daemon and the control plane needs the daemon built from source. Until it runs, the
control plane's Sync panel will list this workstation only from the check-ins the installed daemon does not send.
