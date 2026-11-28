# ADR-009: Sign-in for a contained agent

Date: November 27, 2026

Status: **Proposed.** The sign-in gateway is not implemented. A stand-in for the
spike below is. Ticket: BAP-1503. Related: BAP-1014 (credentials by
construction), [ADR-007](ADR-007-Workload-Identity-And-Managed-Launch.md).

## Question

How can Claude Code, running inside the Windows AppContainer, call its model
without holding a credential that is useful anywhere else?

## What is established

| Fact | Evidence |
|---|---|
| The agent program starts inside the container; an outside file is refused | [Spike](ADR-007-Workload-Identity-And-Managed-Launch.md#containment-spike). A model round trip came later, [below](#spike-stand-in-gateway) |
| A contained process can use a loopback port it opened and a granted Unix socket, and cannot reach a host TCP port | [Windows test](../../bap-edge/internal/appcontainer/appcontainer_windows_test.go) |
| HTTPS crosses the egress proxy as a CONNECT tunnel, so the proxy cannot add a credential | [proxy.go](../../bap-edge/internal/egress/proxy.go) |
| Variables whose names look like credentials (for example containing `TOKEN` or `API_KEY`) are not passed through | [profile.go](../../bap-edge/internal/capability/profile.go) |
| `ANTHROPIC_BASE_URL` points Claude Code at a gateway | [Gateway documentation](https://code.claude.com/docs/en/llm-gateway) |
| While a gateway credential variable or `apiKeyHelper` is active, requests carry it instead of the claude.ai login; subscription limits do not apply and usage is billed per token to the credential owner | Same page |
| With only the base URL set, requests go to the gateway but the claude.ai login remains the active credential | Same page |
| A gateway passing through to Anthropic must forward `Authorization` and the OAuth capability in `anthropic-beta` | Same page |
| A managed setting `allowedProviders: ["customEndpoint"]`, with the base URL in that file's `env` block, restricts Claude Code to the gateway (version 2.1.285 or later) | Same page |

The documentation page was read once on the date above. Its linked pages on
connection and protocol were **not** read.

## Options

| Option | Verdict |
|---|---|
| Give the container the user's sign-in files | Rejected. The agent, and anything that steers it, gets a long-lived credential |
| Pass the real API key into the container | Rejected for the same reason |
| Intercept TLS at the egress proxy and add the credential | Rejected. Needs a trusted interception certificate and inspects unrelated traffic |
| **Sign-in gateway outside the container** | **Proposed** |

## Decision

1. BAP runs a sign-in gateway **outside** the container, one listener per instance,
   on a Unix socket granted only to that instance.
2. Inside the container the existing relay exposes it on a loopback port. The
   runner sets `ANTHROPIC_BASE_URL` to that port.
3. The runner also sets a **placeholder** gateway credential. It has no value
   outside this socket. The runner sets it explicitly; the rule that refuses
   credential-named pass-through variables stays.
4. The gateway discards whatever authorization the agent sends, adds the real
   credential, and forwards over TLS to one configured upstream.
5. The gateway forwards only an allowlist of paths and methods, streams
   responses, enforces per-instance request and spend limits, and refuses an
   instance that has ended or been revoked.
6. The model provider is **not** on the workspace egress allowlist, so the
   gateway is the only route.
7. It records time, instance, path, status and usage. It does not record prompts,
   responses or credentials.
8. The managed `allowedProviders` setting is added as a second control. The
   boundary is the network, not the setting.

## Credential held by the gateway

**Proposed for the pilot: an organization API key**, or the credential of an
existing corporate model gateway used as the upstream. This matches the documented
behavior: usage is billed per token to that credential.

**Not proposed: a user's subscription sign-in.** Keeping subscription billing means
the claude.ai login stays active, which on a direct reading puts that login inside
the container. Having the gateway hold and attach it instead would make BAP handle
users' sign-in tokens. Either needs the provider's confirmation that it is
supported and permitted, and neither is assumed here.

## What this protects, and what it does not

| Protects | Does not protect |
|---|---|
| The real credential never enters the container | A compromised agent can still use the model, within limits, while it runs |
| Ending an instance ends its access | Whatever the agent can read in the workspace can be sent to the model |
| One audited route to the provider | An administrator, or a process able to open the instance socket |

## Depends on

- A container identity per instance. Today it is per workspace, so two runs would
  share socket access. See ADR-007.
- Passing input to the contained process for interactive use.

## To verify before building

| Question | State after the spike below |
|---|---|
| 1. Gateway credential variable, `apiKeyHelper` and its refresh | A value in `ANTHROPIC_AUTH_TOKEN` arrives as a bearer `Authorization` header. `apiKeyHelper` and refresh are open (connection page) |
| 2. Paths, methods and headers to forward | One path observed. The rest is open (protocol page) |
| 3. Plain `http` loopback base URL | Accepted |
| 4. Works with other destinations blocked | Yes for one non-interactive turn |
| 5. Where it writes settings and session data | Observed for one turn in the folder named by `CLAUDE_CONFIG_DIR` |

## Spike: stand-in gateway

Owner decision, November 27, 2026: `bap-gateway` is the enterprise gateway, and
for now it runs a **fake model only**. It answers with canned replies and holds no
credential, to learn what the contained agent sends.

| Part | What it does |
|---|---|
| [`bapgateway fake-model`](../../bap-gateway/fake_model.go) | Listens on a Unix socket only. [Records](../../bap-gateway/internal/fakemodel/fakemodel.go) path, header names, a few non-secret header values, body field names, model, tool names and counts. Never credential values. Conversation text is not recorded, except the shortened results of tool calls that its optional [script](../../bap-gateway/internal/fakemodel/script.go) asked for |
| [`bap run --model-socket`](../../bap-edge/cmd/boundary_appcontainer.go) | Forwards a socket in the run's own folder to the gateway, so the container gets no access to the gateway's folder |
| [In-container shim](../../bap-edge/internal/egress/shim.go) | Relays that socket to loopback and sets `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN` (a placeholder), `CLAUDE_CONFIG_DIR` (in the run folder, removed afterwards) and `NO_PROXY` |
| [Probe](../../scripts/spikes/contained_agent_signin_probe.ps1) | Runs `claude -p` once in a throwaway workspace with no egress allowlist and writes a report. `-ToolCalls` adds the scripted tool calls |

The variable names and reply format come from the author's knowledge and were not
checked against the provider's protocol documentation. The probe is the check.

### Result

One run, November 27, 2026 (local time), Windows build 26300, Claude Code
2.1.330, programs built from the working tree. The agent received the canned
reply and exited 0.

| Observed | Detail |
|---|---|
| Model requests | One: `POST /v1/messages?beta=true`, streaming, model `claude-opus-5-5`, 2 messages, 14 tools |
| Credential | `Authorization: Bearer` with the placeholder; no `x-api-key` |
| Protocol headers | `anthropic-version: 2023-06-01`; `anthropic-beta` listing `claude-code-20250219`, `interleaved-thinking-2025-05-14`, `context-management-2025-06-27`, `per-turn-control-2026-07-01`, `mid-conversation-tool-changes-2026-07-01`, `thinking-token-count-2026-05-13`, `advanced-tool-use-2025-11-20`, `effort-2025-11-24` |
| Other headers (names) | `x-app`, `x-claude-code-session-id`, `anthropic-dangerous-direct-browser-access`, `x-stainless-*` |
| Body fields | `context_management`, `max_tokens`, `messages`, `metadata`, `model`, `output_config`, `stream`, `system`, `thinking`, `tools` |
| Other destinations | Two attempts to `api.anthropic.com:443`, both refused by the egress proxy |
| Files written | In the configuration folder: `.claude.json`, one plugin store file, one session transcript, one file of failed telemetry events. None left in the workspace |

Separately, a
[Windows test](../../bap-edge/cmd/boundary_appcontainer_test.go) passed on this
machine: a contained process reached a stand-in service through the forwarder,
and its direct connection to that service's own socket was refused.

What follows for the design:

- The base URL does not move all of the agent's traffic. It still tried the
  provider directly, so decision 6 (provider not on the egress allowlist) is
  needed. What the two attempts were for was not observed.
- The session transcript is written to the configuration folder, which the spike
  deletes with the run. Whether sessions must survive a run is undecided.
- `x-claude-code-session-id` is set by the agent. It can label a log line but is
  not an instance identity.

### First tool call run

Same machine and agent, with the fake model asking for tool calls, the agent told
to allow `Read`, `Write`, `Bash` and `PowerShell`, and the workspace under the
user's temporary folder. The agent declared 14 tools, including `Bash`, `Read`
and `Write`, and no `PowerShell`.

| Requested | Outcome |
|---|---|
| `Read` a workspace file | Returned its content |
| `Write` a workspace file | Refused by the agent as a "sensitive file". Cause not established |
| `Read` and `Write` outside the workspace | Refused by the agent, which could not determine where the path leads. It did not go on to read or write |
| A `Bash` command with several operations | Refused by the agent as needing approval. Not run |

Nothing outside was read or written, but the run **does not show that the
container refuses a tool's access**: the agent's own checks stopped every attempt.

### Second tool call run

The workspace moved to a folder in the user profile, outside `AppData`, and the
shell step ran a script file, which the agent's path checks do not look inside.

| Requested | Outcome |
|---|---|
| `Read` a workspace file | Returned its content |
| `Write` a workspace file | Refused as a "sensitive file" again, so being under `AppData` was not the reason. Cause not established |
| `Read` and `Write` outside the workspace | Refused by the agent as before |
| `Bash` running the script | **Git Bash could not start**: exit 66, `NtCreateDirectoryObject(\BaseNamedObjects\msys-2.0S5-…)` returned `0xC0000022`, access denied. The script never ran |

Nothing was created inside or outside the workspace. What follows:

- **A contained session is not usable as configured.** Of the tools tried, only
  reading a workspace file worked. The one shell tool the agent declared cannot
  start.
- The container refusing a tool's outside access is still not shown through the
  agent. Refusal of a contained command shell is shown in the
  [first containment spike](ADR-007-Workload-Identity-And-Managed-Launch.md#containment-spike).

### Comparison run

The same steps ran twice, contained and then as an ordinary process (`-Compare`),
with the PowerShell tool requested through the setting
`CLAUDE_CODE_USE_POWERSHELL_TOOL`. Both runs had the same agent, steps and allow
list. The uncontained one also had its configuration folder elsewhere and no
egress proxy.

| Step | Contained | Uncontained |
|---|---|---|
| Read a workspace file | Worked | Worked |
| Create, and overwrite, a workspace file | Refused as a "sensitive file" | Worked |
| `Read` and `Write` outside | Refused: path could not be determined | Worked |
| `Bash` script | Failed, exit 66 | Worked, including both outside accesses |
| `PowerShell`, one `Write-Output` | Printed the output, reported exit 5 | Worked |
| `PowerShell` script `./probe.ps1` | Exit 5, script "not recognized". Did not run | Worked, including both outside accesses |

- The PowerShell tool appeared in the declared tools with that setting.
- Everything but the workspace read works without the container, so the refusals
  and shell failures come from the contained environment, not the agent's
  permission settings. The mechanism behind the write and PowerShell failures is
  not established.
- The probe's outside targets are reachable when uncontained, so those steps are a
  valid test. Contained, nothing outside was read or written, but no tool got far
  enough to be refused by the container itself.
- **This containment provider does not currently fit this agent.** Whether to
  adapt it or use another is open (ADR-007 open question 4).

**Not shown:** an interactive session, token counting, non-streaming requests,
errors and retries, a long run, or any real provider behavior.

This is not the sign-in gateway of the decision above. It does not authenticate
the instance, filter paths, add a credential, forward upstream, enforce limits or
handle revocation, and its container identity is still per workspace.

## Decisions needed from the owner

1. What the gateway calls upstream, with which credential, and who pays for pilot
   usage.
2. Is subscription sign-in a requirement? If so, ask the provider first.
3. Per-instance request and spend limits.
