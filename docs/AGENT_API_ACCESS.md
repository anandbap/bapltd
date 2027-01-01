# Giving an AI agent access to your APIs through BAP

This guide shows how to put an existing API behind BAP and let an agent use it: Codex, another
MCP client, or an agent with no MCP support at all. Nothing is written in the API itself.

## How it works

```
 agent (Codex)                 on the machine                  server side
+--------------+   MCP   +------------------------+      +-----------+      +---------+
|  bap_request | ------> | bapedge identity mcp   | ---> | gateway   | ---> | your    |
|  GET /orders |         | 1. what operation?     |      | verifies, |      | API     |
+--------------+         | 2. one-use grant       |      | adds the  |      |         |
                         | 3. sign the request    |      | API token |      +---------+
                         | 4. send it             |      +-----------+
                         +-----------+------------+            |
                                     |  grant request          |  grant check
                                     v                         v
                              +-------------------------------------+
                              | control plane: rules, revocation    |
                              +-------------------------------------+
```

The agent makes one tool call. It never sees the grant, the signing key or the API's token.

## 1. Describe the API

`apis.json`, read by the gateway:

```json
{
  "apis": [{
    "name": "orders-api",
    "url": "http://orders.internal:8080",
    "token_env": "ORDERS_API_TOKEN",
    "actions": {
      "orders.read":   ["GET /orders", "GET /orders/*"],
      "orders.refund": ["POST /orders/*/refund"]
    }
  }]
}
```

- `actions` names what can be done. A request that matches no pattern is refused.
- `*` matches exactly one path segment.
- `token_env` is the environment variable, on the gateway only, that holds the API's own token.
  `token_header` is optional; the default is `Authorization: Bearer <token>`.

```sh
# Set BAP_GRANT_AUDIENCE=urn:local:orders on the control plane.
ORDERS_API_TOKEN=... bapgateway serve --apis apis.json --host 127.0.0.1 --audience urn:local:orders --public-url http://127.0.0.1:9090
```

## 2. Say which agents may do what

Grant rules live in the control plane and take effect without a restart:

```json
{"grant_rules": {"enforce": true, "rules": [
  {"agent_type": "codex", "action": "orders.read", "resource": "/orders/*", "months": 1}
]}}
```

`POST /api/v1/admin/policy/settings` with the admin token. The enrolled machine's permitted scopes
must also cover the action and the resource.

## 3. Connect the agent

Once per machine: `bapedge login`.

### Codex, or any agent that speaks MCP

Codex talks to BAP as an MCP server. That is the whole integration:

```sh
codex mcp add bap -- bapedge identity mcp --gateway https://your-gateway
```

It gives the agent two tools: `bap_list` (what is available) and `bap_request` (call it).

The agent has to be started through BAP, so that it has an identity:

```sh
bapedge identity run --definition codex -- codex --no-daemon
```

`--no-daemon` matters. Codex's shared background server runs outside this process tree, and a tool
started by it has no identity.

### An agent without MCP

MCP is a convenience. There are three cases:

1. **It should not have access.** Do nothing. It has no grant and no API token, so it is refused.
2. **It should have access and can run commands.** Start it with `bapedge identity run`, and from
   inside it:
   - `bapedge identity grant --action orders.read --resource /orders/1001 --max-uses 1` returns a grant;
   - `bapedge identity present` signs the request for that grant and returns the headers to send;
   - send the HTTP request to the gateway with those headers.
3. **It should have access and cannot be changed at all.** This needs a local proxy that performs
   step 2 on its behalf. That is not built yet.

### Running the agent in a sandbox (Linux)

`bapedge identity run` gives the agent an identity. It does not limit what the process can touch on
the machine. `bapedge agent` does both:

```sh
cd ~/code/my-project
bapedge agent --name support-bot --gateway http://127.0.0.1:8081 -- python3 agent.py
```

Inside the sandbox:

| | The agent gets |
|---|---|
| Files | the current folder, plus system programs read-only. Not the home folder. `--read PATH` adds a folder, read-only |
| Network | the BAP gateway at the same address. Nothing else, unless a host is named with `--allow api.example.com` (ports 80 and 443; name any other port as `host:port`) |
| Environment | a short list of ordinary variables. `--env NAME` adds one; names that look like secrets are never passed |
| Programs it starts | the same sandbox and the same identity, including ones that detach themselves |
| Kill in the dashboard | the agent and everything it started are stopped, within a few seconds |

It needs [bubblewrap](https://github.com/containers/bubblewrap). Without it the agent is not started.

Current limits: Linux only; the gateway must listen on `127.0.0.1`; a sandboxed agent cannot register
subagents; `--allow` uses `HTTPS_PROXY`, so it works for programs that honor that variable. Files
inside the folder you give the agent are visible to it, so do not start it in a folder that holds
secrets.

`scripts/agent_box_check.py` runs a real agent against these rules, and CI runs it.

## 4. The shortcut, so nobody types `bapedge`

Make the word `codex` mean "start Codex through BAP".

Linux, in `~/.bashrc`:

```sh
codex() { bapedge identity run --definition codex -- "$(type -P codex)" --no-daemon "$@"; }
```

Linux, company-wide, as `/usr/local/bin/codex` with the real binary moved off `PATH`:

```sh
#!/bin/sh
exec bapedge identity run --definition codex -- /opt/codex/bin/codex --no-daemon "$@"
```

Windows, in the PowerShell `$PROFILE`:

```powershell
function codex { $real = (Get-Command codex -CommandType Application)[0].Source; bapedge identity run --definition codex -- $real --no-daemon @args }
```

The shortcut is for convenience. An agent started without it has no identity and is refused at the
gateway.

## 5. Try it

The demo starts a fake orders API, a control plane, a gateway and an identity service on
`127.0.0.1`, and removes them afterwards. No BAP installation is needed.

| | Windows | Linux |
|---|---|---|
| Scripted agent, no model, about 15 seconds | `.\start_codex_api_demo.bat --no-codex` | `sh start_codex_api_demo.sh --no-codex` |
| Real Codex, scored automatically | `.\start_codex_api_demo.bat` | `sh start_codex_api_demo.sh` |
| Real Codex, you type the prompts | `.\start_codex_api_demo.bat --ui` | `sh start_codex_api_demo.sh --ui` |

It needs Go and Python 3 (plus the `cryptography` package on Linux). The real-Codex modes need Codex
CLI installed and logged in; on WSL that means Codex installed inside Linux, not the Windows one.

With `--ui`, the terminal you run it in is the administrator's console: press `1` to allow refunds,
`2` to take them away, `3` to revoke Codex. On Windows Codex opens in a new window; on Linux the
script prints the command to run in a second terminal.

### With a LangChain agent, free and local

[scripts/langchain_agent.py](../scripts/langchain_agent.py) is an ordinary LangChain agent with one
tool. It uses no MCP: the tool asks BAP for a grant, asks BAP to sign the request, and sends it. The
model is Llama 3.1 running locally on [Ollama](https://ollama.com), so no API key is needed.

On Linux, with Go and Ollama installed:

```sh
ollama pull llama3.1:8b
python3 -m venv .venv
. .venv/bin/activate
pip install cryptography langchain langgraph
sh start_codex_api_demo.sh --langchain
```

| | |
|---|---|
| Scored automatically, a couple of minutes | `sh start_codex_api_demo.sh --langchain` |
| You type the prompts | `sh start_codex_api_demo.sh --langchain --ui` |
| No model at all, which is what CI runs | `sh start_codex_api_demo.sh --langchain --scripted-model` |

### The dashboard, watch mode and OpenAPI import in one run

```sh
python scripts/agent_dashboard_demo.py
```

It protects a test API from its OpenAPI file, starts an agent that calls it every few seconds, and
opens the dashboard. It prints the admin token and the four things to click. It needs Go and
`pip install cryptography langchain langgraph`, and no model. Add `--check` to run the same steps
automatically, which is what CI does.

## 6. The dashboard and watch mode

The control plane serves a dashboard at `/agents`, for example `http://127.0.0.1:8080/agents`. Sign in
with the admin token. It shows:

- **Agents**, with a **Kill** button that revokes an agent and everything it started.
- **Calls**, newest first: each grant an agent asked for, allowed or refused, and why. A request the
  gateway has no operation for never becomes a grant request, so it is not listed here.
- **Rules**, and **suggested rules**.

You don't have to write rules before you know what your agents do:

1. Leave rules off. This is **watch mode**: nothing is refused by grant rules, and BAP notes which
   agent type used which action on which resource.
2. After a while, open the dashboard. It proposes rules from what it saw, for example
   `support-bot may orders.read on /orders/*`. An ID in a path becomes `*`.
3. Untick anything you don't want, and click **Approve selected and start blocking**. From then on,
   whatever no rule allows is refused.

Read the suggestions before approving them. They describe what agents did, which is not always what
they should be able to do.

## 7. Protect an API from its OpenAPI file

```sh
bapgateway import-openapi -url http://orders.internal:9000 -token-env ORDERS_API_TOKEN -out apis.json openapi.json
bapgateway start --apis apis.json --host 127.0.0.1 --audience urn:local:orders --public-url http://127.0.0.1:9090
```

Actions are named from the path and method: `orders.read`, `orders.create`, `orders.update`,
`orders.delete`, and `orders.refund` for `POST /orders/{id}/refund`. Review the file before you use it.

The command prints any operation it could not include. The gateway refuses those until you add them
by hand. This happens when:

- two operations match the same requests, such as `GET /orders/{id}` and `GET /orders/export`
- a parameter is only part of a path segment, such as `/files/{name}.json`
- the path starts with a parameter, or with a name the gateway uses itself, such as `/api`

The file must be JSON. Convert a YAML document first.

## 8. Platform notes

| | Windows | Linux |
|---|---|---|
| The agent runs only after it is registered | Created suspended | Waits on a pipe, then execs |
| A process that detaches is still the same agent | Job object | Child subreaper |
| Additional process hardening | Job object | Landlock, on kernels that support it (recommended: Linux 6.12 or later) |
| When the agent exits, what it left running | Stays attributed to it and is refused | Is stopped |

On Linux the agent runs with `no_new_privs` when Landlock is applied, so `sudo` does not work inside
it. macOS is not supported for agent identity yet.

The Linux behavior is tested against real processes by `scripts/identity_linux_check.py`, which runs
in CI.

## 9. How the defense mechanism works (no hooks, no `.md` files)

The API protection path (`bapedge identity run` + `bapedge identity mcp` + `bapgateway`) does **not** rely on agent hooks, plugins, or prompt/instruction files (`AGENTS.md`, `GEMINI.md`). Even if the agent ignores MCP completely, enforcement holds at the **resource-side gateway (Layer 5)**:

1. **OS process-tree identity (`bapedge identity run`):** The agent starts held (`CREATE_SUSPENDED` on Windows; pipe-gated on Linux) until the local identity service (`identityd`) wraps its PID in an OS container (Windows Job Object / Linux `PR_SET_CHILD_SUBREAPER` + Landlock `SCOPE_SIGNAL`), generates a fresh per-instance Ed25519 keypair held **only in `identityd`'s memory**, and registers that public key with the control plane (`assurance: "process"`).
2. **Zero-credential MCP bridge (`bapedge identity mcp`):** Spawned as a child process of Codex, so `identityd` attributes its local calls to Codex's registered instance via the OS process/TCP table (`GetExtendedTcpTable` + SID check on Windows; `/proc/net/tcp` + UID check on Linux). The MCP server holds no secrets and makes no policy decisions.
3. **Per-call grant + proof-of-possession + atomic burn:** For each `bap_request`, `identityd` requests a single-use (`max_uses=1`) Ed25519 JWT grant bound to the instance key (`cnf.jkt`), signs the HTTP request (RFC 9449 DPoP + RFC 9530 `Content-Digest` + RFC 9421 HTTP Message Signature for bodies), and sends it to `bapgateway`. The gateway verifies the JWT via JWKS, verifies the signature, **atomically consumes the grant** at `/oauth2/introspect`, strips all BAP/override headers, and injects the backend's real credential (`token_env`)—which only the gateway holds.

## 10. Threat model: how safe is it, and how hard is it to break?

Distinguish two modes—`bapedge identity run` (identity attribution only, **not** a filesystem/network sandbox) vs. `bapedge agent` (Linux `bubblewrap` OS sandbox)—and two adversaries:

| Adversary | Mode | Target | Difficulty to Break | Why |
|---|---|---|---|---|
| **Prompt-injected / rogue agent** | `bapedge identity run` (Windows/Linux) | **Protected API behind `bapgateway`** | **Hard** (unless agent escapes to host memory) | Backend secret exists only in `bapgateway`. Direct calls to backend return `401`; unlisted routes (`DELETE`) return `403`; grants are single-use and key-bound (`cnf.jkt`). |
| **Prompt-injected / rogue agent** | `bapedge identity run` (same OS user, no sandbox) | **Host files, `credentials.json`, or `identityd` memory** | **Moderate** (if agent has shell/code execution) | `identityd` runs as the same OS user. Without an OS sandbox, a same-user process with arbitrary code execution can read host files, read `.bapstate/credentials.json`, or inspect same-user process memory (`ReadProcessMemory` / `ptrace`). |
| **Prompt-injected / rogue agent** | `bapedge agent` (Linux `bwrap` sandbox) | **Host files, `identityd` memory, arbitrary network** | **Very hard** (requires Linux kernel/userns escape) | Isolated PID, mount, and network namespaces: the agent cannot see `$HOME`, `.bapstate`, or `identityd`'s PID, and can only reach Unix sockets for `identityd` (boxed handler), `bapgateway`, and `--allow` hosts. |
| **Malicious human user** (owns the OS account) | Either mode | **Local sandbox / `identityd`** | **Trivial** (they own the OS account) | A local user can skip `bapedge` or inspect their own processes. **However**, they still **cannot** perform unauthorized API actions (`orders.refund`, `DELETE`) because `token_env` lives on `bapgateway` and grant rules + revocation are enforced server-side on `bap-controlplane`. |

### What this does and does not cover

BAP decides whether an agent may perform an operation on an API behind the gateway. It does not by itself stop an unboxed agent from editing local files or calling a service that accepts the agent's traffic directly. Put the credential for a protected system only in the gateway, and restrict the agent's own network and shell access where that matters.

## 11. Hardening ladder (stronger isolation options)

To raise assurance beyond `"process"` (same-user host execution):

1. **Privilege-separated `identityd` + hardware-backed keys:** Run `identityd` under a dedicated OS service account (Windows service / Linux `bap-identityd` user) so the agent's OS user cannot read `credentials.json` or attach to `identityd` memory, and back workstation/instance keys with **TPM / CNG / PKCS#11**.
2. **OS sandboxing on Windows & macOS:** Extend `bapedge agent` beyond Linux `bwrap` using **Windows AppContainer** (`bap-edge/internal/appcontainer`) and **macOS Seatbelt** so agents on developer laptops cannot read `%USERPROFILE%`/`$HOME` or open direct sockets.
3. **MicroVM / ephemeral remote sandbox (`isolated` / `attested`):** For untrusted or high-risk agents, run the agent inside a **Firecracker / Kata / Hyper-V microVM** (no shared host kernel with `identityd`) and verify workload identity with **TPM / SPIRE / cloud confidential-VM attestation**.
4. **Network-isolated backends (VPC / mTLS):** Ensure protected backend APIs only accept connections from `bapgateway` (private VPC security group or mTLS), so workstations and agents cannot route packets directly to backends even if a backend route is misconfigured.

## 12. All Ways to Start & Showcase (Normal, Sandbox, UI, CLI)

`scripts/codex_api_demo.py` starts a throwaway local Control Plane, Gateway, Orders API, and `identityd` and prints the live **Workstation SPIFFE ID**, **Agent Instance SPIFFE ID**, **Control Plane UI URLs**, **Gateway `/health`**, `curl` test commands, and **`bapedge history`** / CP audit output:

### 1. Normal (Process Identity via `bapedge identity run`)
```powershell
# LangChain with scripted model (no Ollama/API key needed)
python scripts\codex_api_demo.py --langchain --scripted-model

# LangChain with real local Ollama model
python scripts\codex_api_demo.py --langchain --model llama3.1:8b

# Scripted MCP agent (no Codex or LangChain needed)
python scripts\codex_api_demo.py --no-codex

# Real Codex CLI (must already be logged in)
python scripts\codex_api_demo.py
```

### 2. OS Sandbox (`--sandbox` via `bapedge agent`: AppContainer / Seatbelt / `bwrap`)
Runs the agent in a kernel-enforced sandbox with zero access to `$HOME`, `.bapstate`, or direct internet (traffic routes only through `--gateway` and `identityd`'s Unix socket):
```powershell
# LangChain inside OS sandbox (Windows AppContainer / macOS Seatbelt / Linux bwrap)
python scripts\codex_api_demo.py --langchain --scripted-model --sandbox

# Keep Control Plane + Gateway open after the run for live curl & browser inspection
python scripts\codex_api_demo.py --langchain --scripted-model --sandbox --keep-open
```

### 3. Interactive UI (`--ui`)
Opens an interactive chat/agent session while this terminal acts as the live admin console (add/remove rules, revoke the agent mid-session):
```powershell
# Interactive LangChain chat + live admin console
python scripts\codex_api_demo.py --langchain --ui --model llama3.1:8b

# Interactive Codex window + live admin console
python scripts\codex_api_demo.py --ui
```

### 4. Direct CLI (`bap` / `bapedge` on a workstation or server)
```powershell
# Launch coding agents directly inside BAP's OS sandbox
bapedge agent --name codex --gateway http://127.0.0.1:8081 --allow api.openai.com --allow auth.openai.com --allow chatgpt.com -- codex
bapedge agent --name claude --gateway http://127.0.0.1:8081 --allow api.anthropic.com --allow claude.ai --allow console.anthropic.com --allow platform.claude.com -- claude

# Launch any Python/LangChain script or executable inside the OS sandbox
bapedge agent --name langchain --gateway http://127.0.0.1:8081 -- python .\your_agent.py

# Run without OS sandbox (process-level identity attribution only)
bapedge identity run --definition langchain -- python .\your_agent.py

# Inspect identity, SVID, and history
bapedge identity whoami
bapedge identity svid --audience http://127.0.0.1:8081
bapedge status
bapedge history --remote
```
