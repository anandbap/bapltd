# Jira drafts: agent identity, roles and fewer needless approvals

Drafted 2026-12-20. No Jira connector was available in the authoring session, so these are written to be pasted or
imported. Ticket keys are placeholders, continuing from `2026-12-17-status-layers-audit-tickets.md`. "Done" means
committed on `develop` with its tests; nothing has been run through the installed `bapedge`, which is deliberately
older than the source. Commits from `c49e2d62` to `5191e3b6` may not be pushed yet.

## Epic NEW-44: every agent has its own identity, and an admin decides which roles exist

Design: `docs/adr/ADR-015-Identity-Following-SPIRE.md`, `docs/adr/ADR-016-One-IAM-Model-For-Every-Identity.md`.
Acceptance (epic): the steps in `docs/TRY_IDENTITY_AND_ROLES.md` give the stated results.

## Done

| Key | Type, priority | Summary | Acceptance | Commit |
|---|---|---|---|---|
| NEW-45 | Security, High | A reused process number could inherit an agent's identity | Process start time is checked; reuse ends the instance | `c49e2d62` |
| NEW-46 | Security, High | Agent processes shared an identity and outlived their process | One instance per process; ended and grants revoked on exit; workload rules refuse interpreters | `0a4d777e` |
| NEW-47 | Feature, Medium | Agent session IDs named by role, inside the SPIFFE character set | `spiffe://TD/role/<name>/session/<random>`; no percent-encoding | `a9ad0db2` |
| NEW-48 | Bug, High | A sandboxed Linux agent was refused its own identity | The boxed agent is accepted; its children are not | `99a98573` |
| NEW-49 | Security, High | A redirect to a file needed only a read permit | `cat a > b` also needs `fs:file:write` on `b` | `2d3cebdf` |
| NEW-50 | Improvement, Medium | Too many approvals for ordinary work | One-file sibling reads need none; approving `go test`/`go vet` covers the session | `4be6c329` |
| NEW-51 | Bug, Medium | Refusals nobody can approve still suggested approving | The text says so and gives no command | `82448b21` |
| NEW-52 | Bug, Low | An agent could not withdraw its own task card | `dismiss_task` needs no permit | `730dd84e` |
| NEW-53 | Feature, High | An admin creates a role before anything can ask for it | Unknown roles are refused and not recorded; deleting a role removes approvals; blocking a parent stops subagents | `83bc3cb6`, `f1428579` |
| NEW-54 | Feature, Medium | Roles and approvals page, linked from the admin dashboard | Same port, look and sign-in as the dashboard | `f1428579`, `5191e3b6` |
| NEW-55 | Task, Low | Script and guide to try identity and roles safely | Runs without touching the real enrollment | `445f77ed`, `f1428579` |

## Open

### NEW-56 (Feature, High) A workstation has its own role before it can ask for anything
ADR-016 step 4: derive the machine ID from the enrolled key and assign it a role.
Acceptance: an enrolled machine with no role can request nothing. Old workstation IDs still join audit history.
Needs sign-off: it changes IDs and the installed binary.

### NEW-57 (Feature, High) Prove Claude, Copilot and Codex sessions
Start them through the identity service (ADR-016 step 5). Today their sessions are labels, so roles do not apply.

### NEW-58 (Decision, High) Turn program approval and grant enforcement on by default
Both are off. With approval required, every program without one loses its identity, and approvals last at most 30
days (ADR-015 phase 3, ADR-016 step 6).

### NEW-59 (Improvement, Medium) Check all permission layers in one place
ADR-016 step 2: one function for the five layers, logging which layer refused.

### NEW-60 (Improvement, Medium) Issue enrollment codes from the web page
Done 2026-12-27: **Enroll a laptop** on `/agents`. Go tests pass; not yet tried in a browser.

### NEW-61 (Improvement, Low) One place to edit grant rules
Both the dashboard's admin tab and `/agents` edit the same list. The two pages also keep separate copies of the
styles.

### NEW-62 (Feature, Medium) Publisher signature as a role condition
The identity service does not send a signature. It is the only condition that survives a program upgrade.

### NEW-63 (Task, Low) Run what has not been run
`scripts/spiffe_envoy_demo.py` after its role changes (needs Docker); the Linux and macOS paths of NEW-45 and
NEW-46; the standalone dashboard's `/agents` forwarding on a live pair (unit-tested only).

### NEW-64 (Improvement, Medium) Rest of the softening plan
`PENDWORK.md`: build and other languages' test approvals, shorter command receipts, listing every action of a
command in its receipt, and counting approvals per session.
