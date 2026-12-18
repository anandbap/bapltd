# Pending work: where things stand (2026-12-18)

Tickets: `docs/jira/2026-12-17-status-layers-audit-tickets.md` (NEW-26, NEW-34 to NEW-38 cover this work). Design and
layer doc: `docs/DEFENSE_IN_DEPTH_AND_POLICY_PROTECTION.md`.

## Commits not pushed (branch `develop`)

Local commits ahead of `origin/develop`, newest first:

- Jira: NEW-38 key store regression, NEW-36 and NEW-37 updates
- Fix the SVID subject, sweep demand and ES256 load checks in the performance test (NEW-37)
- Detect whether the version under test has the new endpoints before passing their flags (NEW-37)
- Keep sandboxed runs out of the credential store; one store entry per state directory (NEW-36)

Check with `git log origin/develop..develop --oneline`. Your version bump (version.go in three modules, `bap/__init__.py`,
`pyproject.toml`, `setup.py`, packaging scripts) is uncommitted in the working tree; I did not make it.

## First thing tomorrow (in this order)

1. `git push origin develop`, then watch CI. **Python tests 05 and 06 in `test_bap_epic32_agent_auth` are the check for the
   key store fix** (they failed with `FileNotFoundError: proof_key.json`). Not rerun since the fix.
2. Run `gofmt -l bap-edge bap-controlplane perf` and `gofmt -w` anything listed. gofmt was never run on any new code.
3. Deploy the control plane and publish `.17`, then start the **Performance test** workflow by hand with that version.
   Expect: SVID subject check passes, sweep check passes, ES256 appears in the SVID load table. The workflow now detects
   whether the version has the new endpoints, so an older version runs the old stages only.
4. Rebuild the dev binary (`bap-edge\dist\bapedge-dev.exe`), restart the daemon, run a few commands, then
   `bapedge-dev.exe status`: C4 should be OBSERVED and a PROOF KEY line should show where the key is.

## Open problems (not fixed)

- **One gateway 403 in 106,055 calls** in the 100-agent nonstop stage: "central grant consumption unavailable; access
  denied". Not diagnosed. Get `controlplane.log` from the run's artifacts, search for `consumption`, read the lines around
  it. It makes "No workflow fails under load" fail. Do not loosen the check without deciding it is acceptable.
- **Layers 2, 3 and 5** show no evidence in `status`. L3 needs the launcher (`bap claude`); L5 needs a call through the gateway.
- **C5 verdict** is not shown per workstation in the console.
- The old installed bapedge v1.15.14 still runs next to the dev build, on purpose. New code must read what old builds wrote.

## Documentation to fix

- **5-layer doc, install step 4** says to "approve the hooks in the agent client's own review UI". The pilot demo does not
  mention that step. Check whether Claude Code needs it for user-level hooks; fix the doc either way.
- **Add a section: how a Claude Code session is protected, exactly.** Missing from the doc: `bap install` writes the hooks
  automatically (Codex: repo `.codex/hooks.json` registering `interceptor.exe`; Claude: its settings file), you never edit
  or approve them by hand; `bap claude` / `bap codex` add the L3 shims; the broker and its restricted token cover only
  commands sent through `bapedge exec`; native Edit/Write have no OS boundary, only the hook. Write the Claude half only
  after seeing the real settings (run the command below and read the output).
  `Select-String -Path "$HOME\.claude\settings.json","$HOME\.claude\settings.local.json" -Pattern 'interceptor|bapedge|disableAllHooks' -ErrorAction SilentlyContinue | Select-Object Path,LineNumber,Line`
- Jira has no tool here: paste NEW-38 and the NEW-36/NEW-37 updates from the ticket doc into Jira by hand.

## Design to do: protecting an agent that has no hooks (MCP and more)

Nothing here is built. Start by reading `bapmcp.exe` and `.claude/mcp.json` (not yet opened) to see what BAP's MCP server
offers today, then write a short design. MCP alone cannot cover everything: the model chooses which tool to call, and the
client's built-in tools (Read, Edit, Write, Bash, web fetch, subagents) never reach an MCP server. Without hooks only
`bapedge exec`, the L5 gateway and (with the launcher) the L3 shims protect, and the first depends on the model
following CLAUDE.md. Build in this order:

1. **MCP proxy for every other MCP server.** The client config lists only BAP; BAP starts the real servers behind it and
   passes `tools/list` and `tools/call` through policy, grants and receipts. Needs a config guard so the model cannot add
   a server.
2. **Locked mode in the launcher.** BAP offers `bap_read`, `bap_write`, `bap_edit`, `bap_exec`, `bap_fetch` (grant-gated,
   with receipts) and the launcher starts the client with its built-in tools disabled. Claude Code has tool allow/deny
   flags and a strict-MCP-config option; Codex has sandbox and approval settings. Check these against the installed
   versions; the design is per client.
3. **Keep the L5 gateway** as the resource-side check; it needs no hooks.
4. **OS containment of the client** (restricted token, container or VM) so an agent with a shell cannot edit its own
   client config for the next session.
5. **Detect misses:** compare BAP's ledger with the client's own record (transcript, OS process events); anything in the
   client record but not in the ledger is something BAP missed.

Limits to state in the design: nothing sees the model's own output, content injected through tool results, or client
features that cannot be switched off; native tools lose editor integration and may be slower; each client differs.
Then add a "what protects an agent that has no hooks" table to the defense doc next to "assume any layer can be absent".

## Not built (decided or deferred)

- **AWS KMS signer** for control-plane keys: documented only. Whether KMS offers Ed25519 and ML-DSA-65 key specs is
  unchecked; ES256 maps to ECC_NIST_P256.
- X.509-SVIDs and the SPIFFE Workload API socket. No SPIRE for now. No TPM for now.
- Retiring the legacy one-year workstation tokens.
- `go-keyring` library backend (needs the approved mirror; the store interface allows it).
- Key file is still written by default because the old bapedge reads only the file. Set `BAP_PROOFKEY_FILE=off` once no
  old build needs it.

## Never tested

- macOS Keychain and Linux Secret Service key store paths.
- Migration of the real enrolled key: a key stored under the old shared name is not looked up by the per-directory entry;
  the key file takes over and the key moves to the new entry. Try it on the enrolled workstation.
- The sandbox rule for the key store has no Go unit test (always on under `go test`); the Python tests are its check.
- Nothing has run against a deployed control plane from the new code yet.

## Housekeeping

- `Remove-Item docs\scratch-*.txt` if any are left (they held the corporate email and paths; never commit them).
- Rotate the admin token the old `status` once printed.
- Optional: add a `go.work` at the repo root to cut approval prompts for Go commands.

## How to work with BAP here

- Run shell as `bapedge exec --shell bash "<one command>"`; one batched command per approval, a changed command needs a
  new approval. Never run `bapedge zsp authorize` or `bapedge dev-override on`; the human approves with
  `bapedge zsp approve <req-id>`.
- Never edit CLAUDE.md, policy.cedar, `.bap/pins.json`. Commit by explicit file path, never `git add -A`.
- Commit trailer: `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
