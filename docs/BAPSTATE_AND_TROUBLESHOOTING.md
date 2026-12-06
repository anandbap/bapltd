# BAP State Directory (`.bapstate`) & Troubleshooting Guide

This guide covers the **Unified `.bapstate` Architecture**, day-to-day CLI command operations, and comprehensive troubleshooting playbooks across all BAP Zero-Trust modules.

---

## 1. Unified State Directory (`.bapstate`) Architecture

Historically, runtime artifacts (credentials, policy bundles, session markers, and audit logs) were scattered across multiple disparate locations (`~/.ltd`, `.bap/`, and local working directory `ltd-audit.jsonl`). 

All BAP modules (`bap-edge`, `bap-controlplane`, `bap-gateway`, and the Python SDK) now standardize on a single, clean directory: **`.bapstate`**.

### Discovery & Resolution Precedence

When any BAP module initializes, it resolves the active `.bapstate` directory using the following strict precedence:

1. **Environment Variable Override (`BAP_STATE_DIR`)**:
   - If set, BAP strictly uses the specified directory path.
   - *Use Case*: Isolated CI/CD test runners, multi-tenant developer environments, or automated sandbox execution.
2. **User Home Directory (`~/.bapstate`)**:
   - If `~/.bapstate` exists in the user's home directory (`$HOME/.bapstate` on Linux/macOS, `%USERPROFILE%\.bapstate` on Windows), it is used as the global developer state directory.
3. **Current Working Directory (`./.bapstate`)**:
   - If `./.bapstate` exists in the active workspace root, it is used for local workspace isolation.
4. **Default Order**:
   - In standard operation, BAP creates and initializes `~/.bapstate`.
   - If the user's home directory is read-only or unavailable (e.g. restricted containers or ephemeral sandboxes), BAP automatically falls back to `./.bapstate` in the current working directory.

### Directory Layout

```text
.bapstate/
├── audit.jsonl             # Append-only SHA-256 hash-chained audit & offline resilience spool
├── credentials.json        # Enrolled agent identity, session tokens, SPIFFE ID, OIDC/OTC claims
├── config.json             # Central endpoints (control plane URL, gateway PEP, Envoy proxy)
├── pins.json               # Cryptographic content pinning manifest (SHA-256 hashes of skills, prompts, MCP tools)
├── daemon.json             # Active bap-daemon loopback IPC endpoint, port, capability matrix, and state
├── bap-daemon.pid          # Process ID marker for background edge supervisor
├── policy/                 # Cached Cedar policy bundle
│   ├── policy.cedar        # Authoritative Cedar policy rules
│   ├── schema.json         # Cedar entity schema
│   └── policy-state.json   # Policy version, rules digest, kill-switch flag, and revoked sessions
├── sessions/               # Active session and process tracking
│   ├── pid-<pid>.json      # Per-PID process tracking markers
│   ├── <hash>.json         # Isolated per-session metadata markers
│   └── session.json        # Primary workspace active session fallback
├── prompts/                # Captured prompt hash caches and semantic classifications
├── revoked.json            # Emergency local revocation cache
└── risk_state.json         # Local anomaly detection and risk-scoring telemetry
```

### Automatic Backward Compatibility & Legacy Migration

BAP includes automated migration logic (`state.MigrateLegacy()`):
- **Credentials**: Automatically detects historical `~/.ltd/credentials.json` and copies it into `.bapstate/credentials.json`.
- **Policy Cache**: Automatically migrates `~/.ltd/policy/` into `.bapstate/policy/`.
- **Session & Prompts**: Automatically migrates historical `.bap/sessions/` and `.bap/prompts/` into `.bapstate/`.
- **Audit Spool**: If `.bapstate/audit.jsonl` does not exist, any existing `ltd-audit.jsonl` in the workspace is seamlessly ingested and preserved.
- **Environment Overrides**: If `BAP_CREDENTIALS`, `BAP_CONFIG`, `BAP_AUDIT_LOG`, or `LTD_AUDIT_LOG` are explicitly set, they continue to take precedence.

---

## 2. CLI Command Operations Reference

All commands are executed using the unified edge daemon binary `bapedge` (or `bapedge.exe` on Windows).

### 2.1 `bapedge status`
Inspects developer workstation health, authentication claims, active agent sessions, policy bundle version, layer compliance, and audit spool backlog.

```bash
bapedge status
```

**Key Fields in Output**:
- **Control Plane**: Live connectivity probe and latency (with automatic fallback to `http://localhost:8080` if primary endpoint is down).
- **Operating Mode**: Detects `STANDALONE_USER_SPACE` (Degraded: zero admin rights required) vs `ENTERPRISE_MANAGED` (with attached `bap-daemon`).
- **State Directory**: Path to active `.bapstate` directory (e.g. `C:\Users\User\.bapstate`).
- **Auth Mode**: Authentication mechanism (`One-Time Code (OTC)` or `OIDC Federated (Entra/Okta)`).
- **Active Sessions**: Lists running agent processes, PIDs, uptime, and flags dead/orphaned processes.
- **Policy Bundle**: Version number, rules SHA-256 digest, and emergency kill-switch status.
- **5-Layer Defense-in-Depth**: Status across Layer 1 (Process Interception Hooks), Layer 2 (Model Context Protocol MCP), Layer 3 (Terminal Interceptor Shims), Layer 4 (OS Kernel Boundary Sandbox & Local Broker), and Layer 5 (Authoritative Network Gateway PEP & Perimeter Backstop).
- **Auto-Sync / Spool Backlog**: Automatically triggers a clean sweep & flush if pending offline entries exist, the control plane is reachable, and no other `bap-edge` process is actively executing (concurrency-guarded).

```bash
# Standard status inspection with auto-sweep
bapedge status

# Read-only status inspection without auto-syncing spool
bapedge status --no-sweep

# Machine-readable JSON output
bapedge status -json
```

---

### 2.2 `bapedge sweep`
Executes crash recovery and garbage collection routines:
1. Scans `.bapstate/sessions/` and detects orphaned session markers where the agent process died.
2. Informs the Central Control Plane to close abandoned sessions and reclaim idle resources.
3. Purges stale PID locks and abandoned temporary files.
4. Flushes the offline audit backlog (`.bapstate/audit.jsonl`) in batched chunks to the central ledger.
5. Verifies the workstation is in a clean state to rejoin the fleet.

```bash
# Standard sweep (cleans dead processes and flushes spool)
bapedge sweep

# Force sweep (purges all session markers regardless of PID status)
bapedge sweep --force
```

---

### 2.3 `bapedge login` & `bapedge register`
Authenticates and enrolls the developer workstation.

- **OIDC Corporate Login (Recommended)**: Initiates RFC 8628 Device Flow with Microsoft Entra ID or Okta MFA:
  ```bash
  bapedge login
  ```
  Follow the on-screen browser URL and enter the verification code. Credentials are automatically saved to `.bapstate/credentials.json`.

- **One-Time Code (OTC) Registration**: Used for automated provisioning, dev mode, or CI/CD pipelines:
  ```bash
  # Production enrollment with admin-issued OTC:
  bapedge register --server https://bap-controlplane.onrender.com --code BAP-FLEET-XXXX

  # Development control plane only (--mode dev) and needs BAP_ADMIN_TOKEN.
  # The hosted plane runs in production mode and refuses this.
  bapedge register --server http://localhost:8080 --dev
  ```

A machine holds one enrollment. See [Three ways to enroll](ONBOARDING.md#three-ways-to-enroll) for which to use and what `logout` leaves behind.

---

### 2.4 `bapedge why "<command>"`
Evaluates any shell command or tool call against active Cedar policies in real time and explains the authorization decision directly in the terminal without executing the command:

```bash
bapedge why "git status"
bapedge why "rm -rf /"
bapedge why "curl http://169.254.169.254/latest/meta-data/"
```

**Output**: Reports decision (`ALLOW` / `DENY`), matched Cedar policy IDs, and the exact invariant triggered.

---

### 2.5 `bapedge exec -- <command>`
Executes a command through the complete BAP Zero-Trust pipeline:
1. Intercepts arguments and evaluates against local cached Cedar policies (Layer 1 / Layer 4).
2. Spawns process inside an OS kernel-isolated sandbox (Layer 4: Windows Restricted Token / Linux Landlock / macOS sandbox-exec).
3. Routes all network egress through Gateway PEP with single-use ZSP grant burning (Layer 5).
4. Injects corporate on-behalf-of identity credentials.
5. Appends tamper-evident SHA-256 hash-chained entry to `.bapstate/audit.jsonl` and streams telemetry to control plane.

```bash
bapedge exec -- git commit -m "Update"
bapedge exec --source=claude-code -- python run_analysis.py
```

---

### 2.6 `bapedge verify-log`
Validates the local cryptographic Merkle chain in `.bapstate/audit.jsonl`. Recalculates every SHA-256 hash $H_n = \text{SHA256}(H_{n-1} \parallel \text{EventData})$ sequentially from genesis:

```bash
bapedge verify-log
```

**Output**:
- `[+] SUCCESS: Audit log is cryptographically valid! (X entries verified, 0 tampering detected)`
- If any line or byte has been altered, the exact line number and hash mismatch are reported.

---

### 2.7 `bapedge endpoints`
Displays all configured central endpoints and indicates whether they were resolved from environment variables, `.bapstate/config.json`, or `.bapstate/credentials.json`.

```bash
bapedge endpoints
```

---

### 2.8 `bapedge daemon` (Background Supervisor & Local IPC Hub)
Manages the background edge supervisor process (`bap-daemon`), providing low-latency loopback IPC (`127.0.0.1:<port>`), background audit spool flushing, agent session tracking, and privilege-level capability matrix detection (BAP-533).

#### Two-Tier Capability Modes:
- **`DEGRADED` (Standard Non-Elevated User)**: Automatically detects when running without administrator / root privileges (`TokenElevation` on Windows, `UID != 0` on Unix). Disarms kernel eBPF and driver packet filtering while maintaining full user-mode containment (Windows Job Objects / Landlock, IPC hub, and background spooling). **Zero admin rights required.**
- **`OPTIMAL` (Elevated Administrator / Root)**: Activates full OS-level telemetry and kernel probes.

#### Commands:
```bash
# Launch background supervisor (detached)
bapedge daemon start

# Launch in foreground for interactive debugging
bapedge daemon start -foreground

# Inspect daemon health, PID, loopback port, capability matrix, and IPC metrics
bapedge daemon status

# Output daemon status in machine-readable JSON
bapedge daemon status -json

# Stop the background supervisor cleanly
bapedge daemon stop
```

---

### 2.9 `bapedge pin` (Content Pinning & Dynamic Tool Attestation - AIR Model)
Implements the AI Incident Response (AIR Model - BAP-531) core insight: an agent approved under an initial skill definition or prompt must never execute if the underlying file (`SKILL.md`), prompt instructions (`CLAUDE.md`), or MCP schema changes on disk without explicit re-attestation.

#### Fail-Closed Invalidation:
When any pinned skill or tool file is modified or tampered with on disk, `bapedge exec` and `bapedge mcp` immediately fail closed with `HashMismatchError`, revoking active grants and blocking execution.

#### Commands:
```bash
# Auto-discover and pin workspace skills, prompts, and MCP configs
bapedge pin scan

# List all cryptographically pinned assets with SHA-256 digests
bapedge pin list

# Re-verify all pinned assets against disk state (detects tampering/drift)
bapedge pin verify

# Pin an individual custom skill, prompt, or script
bapedge pin add .claude/skills/deploy/SKILL.md --id skill:deploy

# Re-attest and update hash after human approval of intentional modifications
bapedge pin update skill:deploy

# Re-attest all pinned assets across the workspace
bapedge pin update --all
```

---

### 2.10 `bapedge dev-override` (Developer Self-Development Override)
Allows developers working on BAP itself to temporarily suspend anti-tampering invariants on BAP internal binaries (`interceptor.exe`, `bapedge.exe`, `policy.cedar`) during build and compilation cycles:

```bash
# Check current override status
bapedge dev-override status

# Enable developer override (default 4 hours, capped at 12 hours)
bapedge dev-override on

# Enable developer override with custom duration and reason
bapedge dev-override on --duration 2h --reason "Rebuilding interceptor binary"

# Immediately disable developer override and restore full enforcement
bapedge dev-override off
```

**Security Guardrails:**
- **Developer Feature Flag**: Only permitted when `"environment": "development"` in `bap-config.json` or `BAP_ENVIRONMENT=development`. Completely disabled in production/staging environments.
- **Autonomous Agent Immunity**: AI agents cannot enable this command; it requires human developer authorization.
- **Secret Protection Retained**: Credential files (`.env`, AWS, SSH keys) and revocation lists remain strictly enforced.

---

## 3. Comprehensive Troubleshooting Playbooks

### Playbook 1: Spool Backlog Not Flushing (`bapedge sweep` reports 0 flushed or errors)

**Symptom**:
`bapedge status` reports:
```text
Spool Backlog: 2815 un-flushed entries pending network reconnection in .bapstate/audit.jsonl
```
Running `bapedge sweep` shows `Flushed 0 offline audit records` or an HTTP notice.

**Root Causes**:
1. **Edge WAF Rejections (HTTP 403 Forbidden)**:
   - Security audit logs often record denied attacker commands (e.g. `| curl http://...`, SQL injections, or SSRF metadata probes).
   - When transmitted across the public internet to cloud hosts (Render, Cloudflare, AWS), upstream Web Application Firewalls (WAF) inspect POST payloads and block requests matching command injection rules.
2. **Monolithic Payload Timeouts**:
   - Transmitting thousands of entries in a single HTTP request exceeds edge timeouts (> 5s).
3. **Control Plane Cold Start**:
   - Free/starter tier cloud instances (e.g. Render) spin down on inactivity and take 30–60 seconds to spin up.

**Resolution Steps**:
1. Run `bapedge sweep`. BAP automatically defangs shell pipe triggers (`| [curl] http`) and partitions entries into atomic 50-event batches.
2. Verify control plane health:
   ```powershell
   curl.exe -I https://bap-controlplane.onrender.com/health
   ```
   Ensure it returns `HTTP 200 OK`.
3. If an individual corrupted entry is stuck, you can inspect `.bapstate/audit.jsonl`:
   ```powershell
   Get-Content "$HOME\.bapstate\audit.jsonl" | Select-Object -First 5
   ```
4. Once flushed, confirm the backlog is clear:
   ```bash
   bapedge status
   ```

---

### Playbook 2: Orphaned / Stale Agent Sessions

**Symptom**:
`bapedge status` reports:
```text
• [ORPHANED/STALE (Process Dead)] Session: sess-claude-123 App: claude-code PID: 8492 Uptime: 3h 12m
⚠️ Notice: Found 1 orphaned session(s). Run 'bapedge sweep' to clean stale state.
```

**Root Cause**:
The agent terminal was closed abruptly (e.g. window closed, terminal killed with `Ctrl+C` or `taskkill`), leaving a session marker in `.bapstate/sessions/` while the control plane still registers the session as open.

**Resolution Steps**:
1. Run `bapedge sweep`:
   ```bash
   bapedge sweep
   ```
2. The sweep reconciler checks the operating system PID table, detects that PID 8492 is dead, deletes the stale marker from `.bapstate/sessions/`, and sends an authenticated crash recovery heartbeat to the Control Plane to close the remote session.
3. Verify status:
   ```bash
   bapedge status
   ```
   Output will confirm `(No local agent sessions currently active)`.

---

### Playbook 3: "Operation Not Permitted" on macOS or Linux

**Symptom**:
Executing `bapedge` returns `fork/exec: operation not permitted` or macOS Gatekeeper blocks execution.

**Root Cause**:
- On macOS, binaries downloaded from browsers or untrusted networks are tagged with the `com.apple.quarantine` extended attribute.
- On Linux/macOS, the binary may lack POSIX execute bits (`+x`).

**Resolution Steps**:
- **macOS**: Clear Gatekeeper quarantine and grant execute permission:
  ```bash
  xattr -d com.apple.quarantine ./bapedge
  chmod +x ./bapedge
  ```
- **Linux**: Grant execute permissions and ensure kernel Landlock is enabled:
  ```bash
  chmod +x ./bapedge
  # Verify Landlock support (kernel 5.13+):
  uname -r
  ```
- **Windows**: If execution is blocked by PowerShell execution policies:
  ```powershell
  Unblock-File .\bapedge.exe
  ```

---

### Playbook 4: Emergency Kill-Switch Activated or Outdated Policy

**Symptom**:
`bapedge exec` rejects all commands with:
```text
emergency kill-switch is active; all executions are blocked
```

**Root Cause**:
The CISO administrator activated the global fleet kill-switch (`kill_switch: true`), which was synchronized to `.bapstate/policy/policy-state.json`.

**Resolution Steps**:
1. Inspect the local policy state:
   ```powershell
   Get-Content "$HOME\.bapstate\policy\policy-state.json"
   ```
2. If the kill-switch was deactivated on the central server, sync the latest policy bundle:
   ```bash
   bapedge sweep
   ```
3. Check `bapedge status` to confirm `Kill Switch: false` and review the new rules digest.

---

### Playbook 5: Cryptographic Chain Tampering Detected

**Symptom**:
`bapedge verify-log` outputs:
```text
[-] TAMPER DETECTED: hash mismatch at index 42: entry_hash != computed
[-] INTEGRITY FAILURE: Log file has been altered.
```

**Root Cause**:
Lines in `.bapstate/audit.jsonl` were manually edited, deleted, reordered, or partially overwritten by an unauthorized editor.

**Resolution Steps**:
1. Never edit `.bapstate/audit.jsonl` with standard text editors.
2. The index reported (e.g. index 42) indicates the exact zero-based entry where the Merkle chain broke.
3. Compare the local receipt hash with the Central Control Plane ledger:
   ```powershell
   Invoke-RestMethod -Uri "https://bap-controlplane.onrender.com/api/v1/control/chain/verify"
   ```
4. If local corruption cannot be restored, backup the damaged file and run `bapedge sweep` to regenerate a clean local genesis block.

---

### Playbook 6: Overriding State Locations for Testing & Multi-Tenant CI

To run BAP in an isolated environment without affecting the user's primary `~/.bapstate`:

```bash
# Set a custom isolated directory:
export BAP_STATE_DIR=/tmp/bap-test-state
# Or on Windows PowerShell:
$env:BAP_STATE_DIR = "C:\temp\bap-test-state"

# Run any BAP command in full isolation:
bapedge status
bapedge exec -- git status
```

All credentials, logs, policy bundles, and session markers will be isolated to the custom directory without modifying `~/.bapstate`.

---

### Playbook 7: Resolving Spool Backlog ("Un-flushed entries pending network reconnection")

**Symptom**:
`bapedge status` outputs:
```text
  OFFLINE AUDIT STORE & RESILIENCE:
    • Spool Backlog:  2815 un-flushed entries pending network reconnection in .bapstate/audit.jsonl
                      Run 'bapedge sweep' to reconcile and flush immediately.
```

**Root Cause**:
Commands were executed while disconnected from the control plane, during high-volume testing (`pytest`, `go test`), or when the control plane was temporarily unreachable. The tamper-evident offline spool records all actions safely on disk.

**Resolution Steps**:
1. Verify the Control Plane is online:
   ```bash
   bapedge status
   ```
2. Run clean sweep to flush the entire backlog in batches to the control plane and clear local spool residue:
   ```bash
   bapedge sweep
   ```
   **Output**:
   ```text
   [✓] Flushed 2815 offline audit records to central tamper-evident ledger
   [✓] Central Control Plane reconciled: 0 idle sessions closed
   [✓] Workstation successfully rejoined fleet with clean state.
   ```
3. During active Claude Code sessions, the background daemon `bapedge watch` automatically pulses heartbeats every 2 seconds and flushes the spool every 10 seconds.

---

### Playbook 8: Agent-to-Session Liveness Coupling & De-Duplication

**Symptom**:
An agent showed as offline, but its session appeared active, or launching Claude Code multiple times created duplicate agent cards in the dashboard.

**Root Cause**:
1. **Liveness Threshold**: Agents and execution sessions must pulse heartbeats within 45 seconds. Previously, expired sessions were reported active without checking heartbeat age.
2. **Coupling Rule**: An execution session runs inside an agent. If the agent's heartbeat expires (> 45s) or the agent is closed, its attached execution sessions are now strictly coupled and immediately reported as `offline`/`closed`.
3. **Agent De-Duplication**: Multiple Claude Code launches on the same workstation now share a single, host-pinned agent identity (`agent-claude-code-<hostname>`). Individual runs are tracked as concurrent sessions within that single agent tile.

**Resolution Steps**:
1. Run `bapedge sweep` on the workstation to purge orphaned session markers from previous killed processes:
   ```bash
   bapedge sweep
   ```
2. Alternatively, trigger a remote sweep on the Control Plane:
   ```powershell
   Invoke-RestMethod -Method Post -Uri "http://localhost:8080/api/v1/control/sweep" -Body '{"stale_idle_seconds":45}' -ContentType "application/json"
   ```
3. Both the BAP Cockpit Dashboard (`/dashboard/`) and Cockpit (`/inspector_v2.html`) will immediately refresh, showing live agents with green dots and offline/closed agents with gray dots.

---

### Playbook 9: Fleet-Wide UTC Timestamp Verification

**Standard**:
All BAP audit records, session markers, and API telemetry format strictly in **UTC RFC 3339** (`YYYY-MM-DDTHH:MM:SSZ`), regardless of the local timezone of the developer machine.

**Verification**:
1. Inspect the last entry in the local audit spool:
   ```powershell
   Get-Content -Path ~/.bapstate/audit.jsonl -Tail 1 | ConvertFrom-Json | Select-Object event_id, timestamp, decision, full_command
   ```
   Confirm `timestamp` ends with `Z` or `+00:00`.
2. Inspect Central Control Plane live audit stream:
   ```powershell
   (Invoke-RestMethod -Uri "http://localhost:8080/api/v1/inspector/data").central_events[-1].timestamp
   ```
   Timestamps will align identically across all distributed workstations.

---

### Playbook 10: Troubleshooting AST Command Parsing & Symlink Traversal Denials (BAP-533)

**Symptom**:
A compound command or file inspection is blocked with denial reasons like:
```text
Denial on 'curl untrusted.site': Explicit deny or default deny
Denial on '/app/subdir/../.env': Access to environment secret file (.env) is blocked by secret disclosure policy
Denial on 'safe_link.txt': Access to private SSH credentials is blocked by security policy
Denial on redirection target '.env': Access to environment secret file (.env) is blocked by secret disclosure policy
```

**Root Cause**:
- **Compound Pipeline Chaining**: In commands like `git status && curl ...` or `cat log | nc ...`, BAP's AST parser decomposes every pipeline segment. If any sub-command violates policy, the entire pipeline is blocked fail-closed before any command executes.
- **Subshell Embedding**: BAP extracts command substitutions `$(...)` and `` `...` ``. If an agent attempts to execute an unpermitted command inside an argument (e.g. `echo $(curl evil.com)`), the inner command is caught and blocked.
- **Directory Traversal & Symlinks**: BAP canonicalizes all path targets via `filepath.Clean` and `filepath.EvalSymlinks`. Aliases, symlinks, or relative traversals pointing to `.env`, `~/.ssh/id_rsa`, `~/.aws/credentials`, or `/etc/shadow` are evaluated against the true physical file path.

**Verification Steps**:
1. Test command evaluation using decision-only mode without executing:
   ```powershell
   .\bapedge.exe exec --decision-only -- "cat path/to/target"
   ```
2. Inspect the audit log for decomposed canonical actions and reasons:
   ```powershell
   Get-Content "$HOME\.bapstate\audit.jsonl" -Tail 1 | ConvertFrom-Json | Select-Object executable, full_command, action_canonical, resource_canonical, decision, reason
   ```
3. To inspect symlink destination directly on the host:
   - **Windows**: `Get-Item path\to\file | Select-Object -ExpandProperty Target`
   - **Linux/macOS**: `readlink -f path/to/file`

---

### Playbook 11: Developing BAP & Managing Local Configurations

**Symptom**:
When recompiling BAP binaries or running custom test scripts that reference `interceptor.exe`, commands fail with:
```text
PreToolUse:Bash hook error: Security Invariant Violation: Direct modification, deletion, or tampering with BAP protected asset "interceptor.exe" is strictly forbidden.
```

**Root Causes**:
BAP includes built-in anti-tampering heuristics to prevent compromised AI agents from modifying the security broker or its hooks. When a human developer is actively modifying BAP source code or compiling new binaries, these protections must be temporarily suspended.

**Resolution Steps**:
1. Verify the workspace is set to development mode:
   ```powershell
   bapedge dev-override status
   ```
2. Enable developer override for your working session:
   ```powershell
   bapedge dev-override on --duration 4h
   ```
3. If developing in audit mode to prevent denials during test cycles, set audit mode:
   ```powershell
   bapedge config set --mode audit
   ```
4. Prevent local configuration drift from being committed to Git or breaking CI:
   ```bash
   git update-index --skip-worktree bap-config.json
   ```
5. When finished, re-enable full protection:
   ```powershell
   bapedge dev-override off
   ```

---

### Playbook 12: Troubleshooting Hook vs Dashboard Telemetry Discrepancies ("Not Evaluated" or "Allowed" when Hook Blocked)

**Symptom**:
The Claude Code PreToolUse hook (or Antigravity/Copilot hook) intercepts and blocks a tool execution (such as `New-Item -Path ..\prod-cluster` with a directory traversal error), but the Agent Watch V3 Cockpit UI shows:
- **`Not evaluated`** (yellow badge) on the prompt card.
- **`Allowed`** (green badge) on a prompt card when an action in that turn was actually denied.
- Zero blocked actions listed in the Executive Summary KPI card.

**Root Causes**:
1. **Hook vs Broker Layer Decoupling**: When a tool is blocked in `PreToolUse`, the command is stopped *before* it is ever launched on the host. Because `bapedge exec` is never invoked, broker-layer execution records are not created. The denial must be reported by the **hook layer** (`reporting_layer: "hook"`).
2. **Missing or Filtered Hook Telemetry**: If the hook interceptor does not capture the full command or skips spooling for shell tool denials, zero audit events are written to `.bapstate/audit.jsonl` or spooled to `.bapstate/hook-evidence/`.
3. **Session Turn Telemetry Gap**: If the Control Plane receives a `UserPromptSubmit` event (updating `promptTime`) but receives no corresponding hook denial event for the subsequent tool call, the session evaluator evaluates the prompt as having no recorded decision (`PolicyDecision: "UNKNOWN"`), rendering `Not evaluated`. If an earlier turn had an allowed command, it may evaluate the previous allowed event instead.

**Diagnostic Commands**:

1. **Inspect Local Audit Ledger for Recent Denials**:
   Query `.bapstate/audit.jsonl` to verify if the hook denial was recorded:
   ```powershell
   Get-Content "$HOME\.bapstate\audit.jsonl" -Tail 15 | ConvertFrom-Json | Select-Object timestamp, reporting_layer, source, decision, executable, full_command, reason | Format-Table -AutoSize
   ```
   *Expected Output*: You should see a row with `reporting_layer = "hook"`, `decision = "deny"`, and the blocked command or traversal target.

2. **Inspect Hook Evidence Spool Queue**:
   Check if uncollected spool records are waiting in `.bapstate/hook-evidence/`:
   ```powershell
   Get-ChildItem "$HOME\.bapstate\hook-evidence\*.json" -ErrorAction SilentlyContinue | ForEach-Object { Get-Content $_.FullName | ConvertFrom-Json } | Select-Object event_id, session_id, reporting_layer, decision, full_command
   ```
   *Note*: When the `bapedge daemon` is running, it automatically drains this queue every cycle.

3. **Check Active Session Trusts & Approvals**:
   Verify whether the target directory or file has an active `--session`, `--project`, or `--global` grant:
   ```powershell
   # Inspect current session approval state
   Get-Content .bap\approvals_*.json -ErrorAction SilentlyContinue
   
   # Or query active approvals via bapedge
   .\bapedge.exe trust list
   ```

4. **Simulate Cedar Authorizer Directly on Host**:
   Test how the Cedar policy authorizer evaluates a command without executing:
   ```powershell
   # Test via bapedge check
   .\bapedge.exe check "New-Item -ItemType Directory -Path ..\prod-cluster"
   
   # Test via decision-only broker
   .\bapedge.exe exec --decision-only -- "New-Item -ItemType Directory -Path ..\prod-cluster"
   ```

5. **Query Live Telemetry from the Control Plane**:
   Verify what the Control Plane currently reports for active sessions and live activities:
   ```powershell
   # Check live activities feed
   Invoke-RestMethod -Uri "http://localhost:8080/api/activity/live" | Select-Object -ExpandProperty activities | Select-Object session_id, application, policy_decision, outcome_category, action, action_status | Format-Table -AutoSize
   
   # Check session detail
   Invoke-RestMethod -Uri "http://localhost:8080/api/v1/sessions" | Select-Object -ExpandProperty sessions | Select-Object session_id, app_id, status, denied_count, prompt_count | Format-Table -AutoSize
   ```

**Resolution Playbook**:
1. **Rebuild and Update Hook Interceptor**:
   Ensure `interceptor.exe` is updated in all active hook locations:
   ```powershell
   cd cchook
   go build -buildvcs=false -o ..\interceptor.exe .
   Copy-Item ..\interceptor.exe .claude\hooks\interceptor.exe -Force
   Copy-Item ..\interceptor.exe dist\windows-amd64\interceptor.exe -Force
   Copy-Item ..\interceptor.exe bap\bin\windows-amd64\interceptor.exe -Force
   ```
2. **Force Spool Queue Drain**:
   Run `bapedge status` to trigger an automatic sweep of the spool backlog into the central ledger.
3. **Verify Dashboard**:
   Refresh the V3 dashboard. The blocked row will show `<span class="chip no">Blocked</span>` and display the sealed cryptographic receipt.
4. **Step-Up Authorization for Cross-Workspace Traversal**:
   When the hook blocks directory traversal outside the workspace, authorize the target path:
   ```powershell
   # In terminal or via chat prefix '!' inside Claude Code:
   ! bapedge trust "..\prod-cluster" --project
   ```
   Verify active authorization grants across session, project, and global scopes:
   ```powershell
   bapedge permissions
   # or: bap permissions
   ```

---

### Playbook 13: Resolving In-Use Binary Lock Errors & Version Skew (`bap` vs `bapedge`)

**Symptom**:
1. Running installer or build scripts fails with:
   ```text
   Copy-Item : The process cannot access the file 'C:\Users\User\.bap\bin\bapmcp.exe' because it is being used by another process.
   ```
2. Running version check shows conflicting versions:
   ```text
   bapedge --version  -> bapedge v1.13.24 ...
   bap --version      -> bapedge v1.13.10 ...
   ```

**Root Causes**:
1. **Windows Executable Locking**: Windows forbids overwriting running `.exe` files in place while processes (`bapmcp.exe`, `bapedge.exe`) are executing.
2. **Legacy Python Scripts Shadowing**: Stale copies of `bap.exe` or `bapedge.exe` in `AppData\Roaming\Python\Python312\Scripts` or `~/.local/bin` take precedence over `~/.bap/bin` if PATH ordering is misconfigured or if `bap.exe` was omitted from `~/.bap/bin`.

**Resolution Steps**:
1. Run the universal root installer:
   ```bat
   .\install_bap_global.bat
   ```
   *What this executes under the hood*:
   - Uses `Deploy-BinarySafe` in `scripts/install_bap_global.ps1` to rotate locked active binaries to `.old.<pid>.<timestamp>` before copying new builds.
   - Deploys both `bap.exe` and `bapedge.exe` in lockstep.
   - Scans and synchronizes any legacy Python Scripts directories (`AppData\Roaming\Python\Python*\Scripts`).
   - Ensures `~/.bap/bin` is prioritized at index 0 of the Windows User PATH.
2. Verify version alignment across both commands:
   ```powershell
   bapedge --version
   bap --version
   ```

---

### Playbook 14: Inspecting Zero Standing Privilege (ZSP) Task Grants & Burned Tokens

**Symptom**:
An agent executed a command via grant, but running `bapedge zsp status` immediately reports `Active JIT Grants: 0`, and the operator cannot determine whether the grant was automatic or manual, who acquired it, or what command consumed it.

**Root Causes**:
Under BAP Zero Standing Privilege (ZSP), all execution task grants are **single-use ephemeral tokens**. As soon as the brokered command launches, the token is atomically consumed and transitions to `1x USED & BURNED`. Standard `zsp status` displays only unspent, currently active in-memory tokens.

**Resolution Steps**:
1. Query the full grant ledger (including burned and expired tokens):
   ```powershell
   bapedge zsp status --all
   # Or using the direct alias:
   bapedge zsp grants --all
   ```
   *Expected Output*: Displays each grant's ID, acquisition mode (`AUTOMATIC` Cedar policy attestation vs `MANUAL` HITL challenge), delegator, agent principal, lifecycle status, cryptographic receipt ID, and exact consumed command line.
2. View in the BAP Cockpit UI:
   - **Session Conversation Drawer (`dConvo`)**: Click on any session; top card **Zero Standing Privilege (ZSP) Task Grants** details all task grants for that conversation.
   - **STS & OBO Inspector (`viewOBO`)**: Displays the fleet-wide ledger of task grants across Antigravity, Claude Code, and Codex.
3. Review formatted grant lineage via story verifier:
   ```powershell
   .\scripts\Show-BapStory.ps1 -Scene 1 -Detail
   ```




