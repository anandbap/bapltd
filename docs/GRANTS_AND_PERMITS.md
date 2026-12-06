# Grants and permits

BAP uses two words for two different things. Keep them apart and the rest of the design is easy to read.

| | **Grant** | **Permit** |
|---|---|---|
| What it is | A signed credential (a JWT, [ADR-012](adr/ADR-012-Standards-Based-Grants.md)) bound to one agent instance's key | A one-time local pass the broker issues for one command |
| Who checks it | **The resource**: a gateway or any service that verifies the signature, the key binding and the scope | **The broker on this workstation**, before it runs the command |
| Who issues it | The control plane | The workstation broker, under the signed policy |
| Where it goes | Over the network, presented with proof of the agent's key | Nowhere: it never leaves the machine and is not a credential |
| Lifetime | Short TTL, revocable, key-bound | Single use. Automatic permits last at most 30 seconds and are bound to the exact command, workspace and policy version |
| Protects | Resources the agent reaches: APIs, data, gateways | Actions the agent takes on the workstation: shell commands, file edits, git |
| CLI | `bapedge grant ...`, `bapedge identity ...`, `bapgateway` | `bapedge exec`, `bapedge zsp ...`, `bapedge policy test` |

Rule of thumb: **if something other than this machine verifies it, it is a grant. If only the broker on this machine uses it, it is a permit.**

## How a command becomes a permit

1. The broker splits the command into effects (read a file, commit, run tests, push).
2. The **signed permission policy** decides each effect: `allow`, `approve` or `deny`. This is the only place allow versus approve is decided. Administrators change it on the control plane (`bapcontrolplane policy ...`); workstations only read it.
3. If every effect is `allow` and the broker can see the whole command, it issues a single-use permit by itself and runs it. No human, no round trip.
4. If any effect is `approve`, the broker raises a numbered request (`req-...`). A human approves it in their own terminal with `bapedge zsp approve <request-id>`. Agents never approve, and never request permits themselves.
5. If any effect is `deny`, nothing can approve it.

A command is "simple enough to see completely" unless it has a backtick, `$`, a subshell, group or line break outside quotes, an interpreter or script, a publish, delete or network effect, or a flag that hides an effect (`--output`, `--ext-diff`, `rebase --exec`, ...). Those stay with a human even when policy would otherwise allow them. This is the only code-level limit; everything else is policy.

To see the answer for any command, without running it:

```
bapedge policy test "git commit -m 'fix(x): y'"
```

It prints the rule for each effect and a final line: `AUTO-PERMIT`, `NEEDS-APPROVAL` or `DENIED`, with the reason.

## Names that did not change

The command line says "permit" in its messages, and `bapedge zsp permits` lists them (`zsp grants` still works). The code, wire formats and stored records still say "grant" for local permits (`TaskGrant`, `grant_id` in receipts and JSON output, `--grant-id`, `/api/v1/sts/tokens`, dashboard fields, audit entries). Renaming those would break parsers and history, so they follow later behind aliases. When you read "task grant" in an older document or a receipt, read "permit".

`bapedge zsp authorize` is a human command. Agents do not run it: they run their command, and BAP issues a permit or raises a request.
