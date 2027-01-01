## Summary

Adds Realm and Enclave policy layers, passkey approvals and clearer audit records.

**Realm and Enclave policy layers**
- A new `bap-layers` module holds the data model and the layered evaluator. Each control resolves to allow, typed approval, passkey approval or deny.
- The control plane signs Realm and Enclave layers and sends them to each machine, which enforces them. The old settings are removed, with no backward compatibility.
- Each machine is enrolled into one Enclave.
- Realm and Enclave administrator roles. Only a Realm admin can loosen an Enclave kill switch or sensitive paths.
- Each decision says which layer set it and what a person can do about it.
- `bapedge policy what-if` and a control plane what-if endpoint, including proposed changes. `policy test` now judges the same checks the broker makes.
- A read-only Policy layers view in the console.

**Passkey approvals**
- Passkey records for permits, approval through the control plane, command-line enrollment and Windows Hello while offline.
- Every approval path requires a passkey in passkey mode.

**Audit records**
- Events carry the layer decision, covered by a new hash version.
- Native tool calls (Read, Write, WebFetch and so on) record the layer decision and the action they are judged as, in both `bapedge`'s record and the hook's, including refusals at startup.

**Also**
- Claude hooks start without a shell.
- Company sensitive paths; changing CI files asks a person first.
- The dashboard recognises a control plane sign-in on its own port and forwards only its own origin.
- S3 read through AWS token trust; hook verdicts and held calls in session reports.

**Version and config**
- Version 1.16.5.
- The repository `bap-config.json` now points at `http://localhost:8080` and no longer sets `enforcement_mode` or `developer_features`.

## Known gaps

- A shell command refused at startup is recorded with a blank command, and its layer control is not meaningful.
- The plugin adapter's audit-mode and handoff records carry no layer decision.
- The console's layers view cannot edit.
- Sign-in through an identity provider and with an Enclave role has not been tried end to end.

## Testing

Run on Windows for the layer and audit-record work: tests for `bap-layers`, `bap-controlplane`, `bap-edge` and `cchook`. A portable sandbox allowed a real Write and recorded `workspace-edit` on both records.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
