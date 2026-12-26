# Quieter approval prompts: say less

Status: built 2026-12-25; Go tests and the HITL and ZSP Python tests passed. Left out: the quoting part of item 5 (no quoting refusal was found). `bapedge exec` JSON keeps its full `reason` field.

## Why

People and agents stop reading long, repeated text.

- About 200 words of permit guidance are added at session start and again with every prompt
  (`emitPluginZSPContext`).
- A Claude refusal carries its reason twice (`permissionDecisionReason` and `additionalContext`), with
  the internal permit error and the agent's long ID inside it, then the approval notice.

Goal: the same decisions, said once and short. Nothing that is allowed or refused changes.

## Approaches

| Approach | Trade-off |
|---|---|
| **Say less (chosen)** | Shorter text; the same number of prompts. |
| Ask less too: more checks approvable per session | Fewer prompts, but widens what runs without asking. |
| Measure first: count approvals accepted unchanged | Informs later choices; nothing gets quieter. |

## Behaviour

1. **Guidance once.** The full text is added at session start (which also covers a compacted
   conversation). A prompt adds it only if this session has not had it yet, as in clients that send no
   session start. It is also cut to what an agent acts on: submit commands normally; when BAP asks for
   approval, give the person the command it shows and wait; never approve or authorize yourself; and,
   with handoff on, the handoff rule.
2. **A refusal is at most three lines**, said once:
   - Approval needed:
     `HUMAN APPROVAL REQUIRED: Action(s) <actions> require verified human approval.`
     `Run: bapedge zsp approve <id>` (plus one line saying what a session approval would cover, when it
     applies)
     `AGENT: stop and ask the developer. Do not approve it yourself.`
   - Policy denied: what is denied, and `AGENT: do not retry or work around this.`
   - No request raised: what was refused, why in one sentence, and `AGENT: stop and tell the developer.`
3. **Detail moves, it is not lost.** The rule, permit error and agent ID stay in the audit record and in
   `bapedge zsp approvals`, not in the agent's text.
4. **Each action is listed once** (NEW-12).
5. A refusal for quoting says how to quote and not that the command is forbidden; a nested `bapedge` says
   "do not nest".

## Modes

- Audit: nothing is refused, so no refusal text is shown; the audit record keeps the full reason.
- Enforce with handoff (default): a shell command goes to a person, with the handover notice. File and
  connector tools still raise approval requests.
- Enforce with ask: the approval notice.

## Unchanged

Decisions, permits, approval requests, audit fields, invariant refusals (credentials, tampering) and the
handoff list.

## Tests

- A second prompt in a session adds no guidance; a first prompt with no session start adds it once.
- An approval refusal, per client: the request ID once, the reason once, no `spiffe://`, three lines.
- The audit record of that refusal still holds the rule and the permit error.
- Existing tests that match the old wording are updated, not removed.

## Not in this change

More session approvals (NEW-22), approval counts, how compound commands are recorded (NEW-13), making
`bapedge version` and `status` read-only (it changes what is allowed), and the order of command output and
receipts.
