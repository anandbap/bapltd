# Design: Protecting an Agent That Has No Hooks (MCP Proxy & Locked Mode)

> Status: **Design / Not Yet Built** (requested in `PENDWORK.md`).
> Grounded in current `bap-edge/internal/mcp/server.go` and `.claude/mcp.json`.

---

## 1. Current Baseline (Observed Today)

Today, `.claude/mcp.json` registers `bap-zero-trust` pointing at `bapmcp.exe` (`bapedge mcp --stdio`), which exposes (`bap-edge/internal/mcp/server.go`):
- `bap_execute` (workspace-inspection commands only; mutations are refused and routed to `bapedge exec`)
- `bap_explain_policy`, `bap_status`, `bap_zsp_status`
- `bap_read_file`, `bap_write_file`, `bap_edit_file`, `bap_list_dir`
- `bap_request_task_grant` (4-tuple ZSP envelope)

**Why MCP alone is insufficient without hooks:**
The model decides which tool to call. Built-in client tools (`Read`, `Edit`, `Write`, `Bash`, web fetch, subagents) and third-party MCP servers never pass through `bapmcp.exe`. Without L1 hooks, only `bapedge exec` (if called), L3 PATH shims (if launched via BAP), and the L5 gateway enforce policy.

---

## 2. Five-Part Architecture

### 1. MCP Proxy for Every Other MCP Server
- The client's MCP config lists **only** `bap-zero-trust` (`bapedge mcp --stdio`).
- `bapmcp` reads an operator/user-approved upstream server manifest (pinned via `pins.json` / `.bapstate`), spawns the real third-party MCP servers as child processes, and proxies `tools/list` and `tools/call` through Cedar policy, ZSP task grants, and the cryptographic audit ledger.
- **Config guard:** Protect `.claude/mcp.json`, `.mcp.json`, and client MCP config files with C3 content pinning + OS read-only permissions inside the sandbox so the agent cannot register an unproxied MCP server.

### 2. Locked Mode in the Launcher (`bap claude` / `bap codex`)
- Start the client with its built-in file/shell tools disabled so every file/command action must go through BAP's grant-gated MCP tools (`bap_read_file`, `bap_write_file`, `bap_edit_file`, `bap_execute`) or `bapedge exec`:
  - **Claude Code:** `--strict-mcp-config` + `--disallowedTools` (blocking native `Bash`, `Edit`, `Write`, `Read`, `WebFetch`, etc.) combined with `--settings` / `--setting-sources` already enforced in `RunClaude`.
  - **Codex:** Restrictive sandbox/approval flags + `bapmcp` as the sole tool surface.
  - Exact flag availability must be verified against the installed client CLI version at launch (fail closed if locked mode is requested and flags are unsupported).

### 3. Keep the L5 Gateway (`bap-gateway`)
- Resource-side PEP requires zero hooks: every backend API/DB/LLM call requires a short-lived RFC 9068 grant bound to the agent instance (`cnf.jkt`), DPoP (`RFC 9449`), `RFC 9421` message signature, Token Status List check, and central `/oauth2/introspect` spend.

### 4. OS Containment of the Client (`bapedge agent` / `--sandbox`)
- Launch the agent CLI inside `bapedge agent` (AppContainer on Windows, Seatbelt `sandbox-exec` on macOS, `bubblewrap` on Linux) so:
  - Client config files outside the workspace (`.claude/`, `.codex/`, `~/.ssh`, `~/.aws`) are unreachable or read-only.
  - Direct internet access is blocked at the kernel/network-namespace level; only `identityd`, `gateway.sock`, and the allowlisting `egress.sock` are reachable.

### 5. Miss Detection (Ledger vs. Client Record)
- Compare BAP's local/central audit ledger (`audit.jsonl`) against the client's own session transcript and OS process/file telemetry after or during a session.
- Any tool invocation or child process recorded by the client/OS that has no matching `bapedge` ledger receipt is flagged as an ungoverned miss (`hook_silent` / `bypass_detected`) in `bapedge history --review` and the control-plane dashboard.

---

## 3. Explicit Limits

- **Model output & prompt injection:** Neither MCP proxying nor OS sandboxing inspects the model's raw reasoning/text output or sanitizes untrusted content returned inside tool results.
- **Un-disableable client features:** Client-specific features that cannot be turned off via CLI flags (e.g., built-in telemetry or internal web search) must be blocked at network egress (`bapedge agent --allow`).
- **UX & performance trade-off:** Replacing native editor-integrated `Edit`/`Read` tools with MCP calls loses IDE diff previews and adds IPC round-trip latency; locked mode should therefore be an explicit profile for hookless clients or high-assurance workspaces.
