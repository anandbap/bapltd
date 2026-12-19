# Production Architecture: Running Codex & Claude Code Inside the BAP Sandbox

> How to deploy `bap codex --sandbox` and `bap claude --sandbox` (`bapedge agent`) as a production-grade, zero-trust product.

---

## 1. Core Principle: Isolate the Agent, Keep Authority Outside

Codex and Claude Code are **untrusted workloads** (prompt-injectable, able to run arbitrary code and shell commands). In production, **only the coding agent** runs inside the OS sandbox; **Control Plane, Gateway PEP, `identityd`, and real credentials stay outside**:

```
  ┌─────────────────────────────────────────────────────────────────────────┐
  │  OS Sandbox: AppContainer (Win) / Seatbelt (macOS) / bwrap (Linux)      │
  │                                                                         │
  │   Codex / Claude Code                                                   │
  │     • Writable: ONLY project workspace + isolated agent-home            │
  │     • Blocked:  real $HOME / %USERPROFILE%, ~/.ssh, ~/.aws, .bapstate   │
  │     • Network:  NONE (CapabilityCount=0 / --unshare-all / deny default) │
  │     • Bridges:  1) AF_UNIX -> identityd (SPIFFE ID, grants, signing)    │
  │                 2) AF_UNIX -> bapedge __shim -> bap-gateway / --allow   │
  └──────────────────────────┬─────────────────────────┬────────────────────┘
                             │                         │
                             ▼                         ▼
  ┌──────────────────────────────┐     ┌────────────────────────────────────┐
  │  Host OS (Privilege-Sep)     │     │  Enterprise / Corp Perimeter       │
  │  • identityd (Windows Svc /  │────►│  • bap-controlplane (SSO, Cedar,   │
  │    dedicated bap user)       │     │    JWKS, SVIDs, RevokeSubtree)     │
  │  • TPM / CNG workstation key │     │  • bap-gateway (API/DB/LLM PEP)    │
  │  • bap-daemon (audit spool)  │     │    --min-assurance=isolated        │
  └──────────────────────────────┘     └────────────────────────────────────┘
```

---

## 2. Launching Codex & Claude Code Today

BAP provides one-command sandboxed launchers (`bap-edge/cmd/agent_sandbox_launcher.go`):

```powershell
# Codex inside AppContainer / Seatbelt / bwrap
bap codex --sandbox --gateway http://127.0.0.1:8081

# Claude Code inside AppContainer / Seatbelt / bwrap
bap claude --sandbox --gateway http://127.0.0.1:8081

# Or enable by default for all launches in a shell/MDM profile:
$env:BAP_AGENT_SANDBOX = "1"
bap codex
bap claude
```

### What `bap codex --sandbox` / `bap claude --sandbox` Sets Up Automatically
1. **Least-privilege filesystem:**
   - **Read-write:** Only the project `--workspace` and a dedicated per-agent persistent home (`%LOCALAPPDATA%\BAP\agent-homes\<agent>` on Windows) for `CODEX_HOME` / `CLAUDE_CONFIG_DIR` so OAuth/CLI logins persist across runs without exposing `%USERPROFILE%`, `.ssh`, `.aws`, or `.bapstate`.
   - **Read-only:** Only the agent binary, Node/toolchain dirs explicitly passed via `--read`, and `bapedge`.
2. **Zero direct network egress:**
   - Direct sockets are blocked by the OS kernel.
   - Only `--gateway` and explicit `--allow` hosts (defaulted to `api.openai.com`/`auth.openai.com`/`chatgpt.com` for Codex, `api.anthropic.com`/`claude.ai`/`console.anthropic.com` for Claude) are reachable via `bapedge __shim` + host-side Unix socket proxies (Linux). On macOS there is no relay: the proxy listens on a host loopback port that the Seatbelt profile names. A host without a port covers ports 80 and 443 only.
3. **Per-instance SPIFFE identity & instant kill switch:**
   - Starts suspended, registers `spiffe://<td >/host/<h>/agent/<codex|claude>/i-<hex>` with its own in-memory Ed25519 key in `identityd`, verifies `agentUsable`, then resumes.
   - Polls `/v1/status` every 1s; if revoked from the Control Plane dashboard, kills the entire Job Object / process group / namespace immediately.

---

## 3. What Makes It Product-Grade & Rogue-Agent Proof

To guarantee **no unsandboxed or rogue agent** can bypass BAP in production, enforce these 6 controls together:

### Control 1: Never Put Raw LLM or API Keys Inside the Sandbox
- **Problem:** If `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, AWS Bedrock credentials, or GitHub tokens sit in the developer's environment or `~/.codex`, an unsandboxed script can steal them and call the LLM/API directly.
- **Production rule:**
  - Route LLM calls (OpenAI, Anthropic, AWS Bedrock) and internal APIs through **`bap-gateway`** (or an LLM Proxy PEP) where **only the gateway** holds the upstream API/IAM credentials.
  - Inside the sandbox, `bapagent` uses `bapedge identity mcp` / `bap-gateway` (no upstream secret in env).

### Control 2: Require `assurance: "isolated"` at Gateways & LLM Proxies
- **Problem:** If `identityd` runs as the same OS user, a rogue same-user process outside the sandbox could read `credentials.json` or `identityd` memory.
- **Production rule:**
  - Run `bapedge identity serve` as a **Windows Service / `systemd` system unit / `launchd` daemon** under a dedicated service account (separate from the developer's UID/SID).
  - Store the workstation proof key in **TPM / CNG / Keychain** (`BAP_PROOFKEY_FILE=off`).
  - Only grant `assurance: "isolated"` when `identityd` verifies the caller is inside an OS sandbox (AppContainer SID / Seatbelt / `bwrap` namespace).
  - Configure `bap-gateway --min-assurance isolated` (and require it on your Bedrock/LLM proxy) so unsandboxed rogue processes are rejected with `403`.

### Control 3: Enforce Hooks + Locked Tool Surface Inside the Sandbox
- **Claude Code:** `bap claude` enforces `--settings` / `--setting-sources` process-only overlays and rejects `--dangerously-skip-permissions`. For hookless or high-assurance workspaces, pair with locked MCP mode (`--strict-mcp-config` + `--disallowedTools` routing file/exec tools through `bapmcp`; see [DESIGN_HOOKLESS_AGENT_PROTECTION.md](DESIGN_HOOKLESS_AGENT_PROTECTION.md)).
- **Codex:** Combine `.codex/hooks.json` (`bap-hook-adapter`) with `bapmcp` (`bapedge mcp --stdio`) and pin config files with C3 content pinning (`bapedge pin scan`).
- **Linux:** Enable `--bapsh --confine` to intercept `/bin/sh`, `/bin/bash`, and arbitrary binaries with Landlock + ZSP approval.

### Control 4: Per-Instance JWT-SVIDs + DPoP + RFC 9421
- Every sandboxed agent presents its own **instance JWT-SVID** (`POST /api/v1/svid/jwt` with `instance_id` + `DPoP`) and **RFC 9068 Grants** (`cnf.jkt`, `DPoP`, `RFC 9421` HTTP Message Signatures).
- Gateways verify locally via `/.well-known/spiffe-bundle.json` / `/.well-known/jwks.json`, check `statuslist+jwt` revocation, and atomically burn single-use grants at `/oauth2/introspect`.

### Control 5: Network-Level Backend Isolation
- Corporate APIs, Git servers, databases, and Bedrock/LLM endpoints must accept traffic **only** from `bap-gateway` (VPC security groups, PrivateLink, or mTLS), never directly from developer laptops.

### Control 6: Central Control Plane Hardening
- Run `bap-controlplane` with **PostgreSQL** + persistent disk, **KMS/HSM** signing keys (or `BAP_SECRET_KEY` rotation with `BAP_PREVIOUS_SECRET_KEY`), distributed Redis/DB DPoP replay cache across gateway replicas, and MDM-managed enrollment (`bap login` OIDC).

---

## 4. Current Status vs. Remaining Production Gaps

| Control | Status Today | Next Step for Full Enterprise Rollout |
|---|---|---|
| `bap codex --sandbox` / `bap claude --sandbox` | **Built** (Win AppContainer, macOS Seatbelt, Linux `bwrap`) | Enable `BAP_AGENT_SANDBOX=1` as default in MDM/CLI profile. |
| Persistent isolated agent homes (`CODEX_HOME`, `CLAUDE_CONFIG_DIR`) | **Built** (`agent_windows.go`) | Add same persistent home mapping in `agent_darwin.go` / `agent_linux.go` if needed. |
| Per-instance SPIFFE ID + JWT-SVID + 1s kill switch | **Built** (`identityd`, `svid_handlers.go`) | Privilege-separate `identityd` service + `BAP_PROOFKEY_FILE=off` to unlock `assurance: "isolated"`. |
| Gateway PEP (`DPoP`, `RFC 9421`, `StatusList`, `MinAssurance`) | **Built** (`bap-gateway`) | Add Redis-backed `dpopSeen` for multi-replica gateways + `--model-socket` LLM proxy. |
| Hookless locked mode & MCP proxy | **Designed** ([DESIGN_HOOKLESS_AGENT_PROTECTION.md](DESIGN_HOOKLESS_AGENT_PROTECTION.md)) | Implement `bapmcp` upstream proxy + `--strict-mcp-config` launcher flags. |
