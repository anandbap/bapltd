# BAP Agent Identity, OS Sandboxing & Grant Binding Reference

> Grounded directly in `bap-edge`, `bap-controlplane`, and `bap-gateway` source code as of commit `96dcf835`.

---

## 1. Overview: Why `identityd` + `bapedge agent` Exist

Without per-instance identity, any process running as the same OS user could read the workstation's shared proof key (`proof_key.json`) and present grants issued to another agent. BAP solves this in two layers:

1. **`bapedge identity` (`identityd`):** An on-host identity service that holds a **separate, in-memory Ed25519 keypair per running agent instance**. Agents never see their private key; `identityd` attributes every local request using OS-reported peer PIDs and kernel process-groupings, and signs DPoP (`RFC 9449`) + HTTP Message Signatures (`RFC 9421`) on the caller's behalf.
2. **`bapedge agent` (and `bap codex --sandbox` / `bap claude --sandbox`):** Wraps the agent process inside a kernel-enforced OS sandbox (**Windows AppContainer**, **macOS Seatbelt**, **Linux bubblewrap**) with no direct internet access, communicating with `identityd`, `bap-gateway`, and the allowlisting egress proxy solely over controlled Unix domain sockets.

---

## 2. `bapedge identity` (`identityd`) Architecture

Implemented in [bap-edge/cmd/identity_cmd.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/cmd/identity_cmd.go) and [bap-edge/internal/identityd/service.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/identityd/service.go).

### Subcommands (`bapedge identity ...`)
| Subcommand | Purpose |
|---|---|
| `serve` | Starts the loopback HTTP listener (`127.0.0.1:0`, written to `<state_dir>/identity.addr`) AND the `ListenBoxed()` Unix domain socket for sandboxed agents. |
| `run --definition NAME -- CMD` | Starts `CMD` suspended (`StartHeld`), registers it via `/v1/start` as a top-level instance, resumes it (`Release()`), and waits. |
| `spawn --definition NAME -- CMD` | Same as `run`, but called from *inside* an existing instance; calls `/v1/spawn` to register a child subagent under the caller's instance. |
| `whoami [--wait 5s]` | Calls `/v1/whoami` to return `{ instance_id, definition, assurance, jkt, root_pid, caller_pid, parent? }`. |
| `grant --action A --resource R` | Calls `/v1/grant` to acquire a grant bound to the caller's instance key. |
| `present --method M --url U < token` | Calls `/v1/present` to sign `Authorization: DPoP`, `DPoP`, `Content-Digest`, `Signature-Input`, `Signature` headers using the caller's instance key. |
| `mcp --gateway URL` | Runs an MCP server inside the agent that acquires grants and signs gateway calls through `identityd`. |

### Endpoints & Access Split
- **Loopback TCP (`Handler()`):** Serves `/v1/whoami`, `/v1/start`, `/v1/spawn`, `/v1/grant`, `/v1/present`, `/v1/socket`, `/v1/status`. Resolves `CallerPID(ca, sa)` and checks `sameUser(pid)` (`errOtherUser` if another OS account connects).
- **Boxed Unix Domain Socket (`boxedHandler()`):** Serves **only** `/v1/whoami`, `/v1/grant`, `/v1/present`. A boxed agent **cannot** call `/v1/start`, `/v1/spawn`, `/v1/socket`, or `/v1/status` over the boxed socket.

### Process Attribution (`attribute(pid)`)
When a request arrives, `identityd` identifies the calling instance in `s.attribute(pid)`:
1. Walks up `ParentOf(pid)` (up to 64 hops) to see if an ancestor PID is in `s.byRoot`.
2. Checks every active `inst.box.Contains(pid)` (and `s.ended` boxes—if a root exited but descendants remain in the box, returns `errEnded`).
3. Prefers the **box** over parent-walking (defeating process orphaning/double-forking) and picks the deepest nested subagent box.
4. Enforces `handleStart` caller isolation: a process already inside an instance **cannot** call `/v1/start` to shed its parent's subtree; it must use `/v1/spawn`.

---

## 3. Cross-Platform OS Sandbox & Identity Implementations (`bapedge agent`)

Common CLI parsing lives in [bap-edge/cmd/agent_cmd.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/cmd/agent_cmd.go) (`parseAgentArgs`), which rejects any `--workspace` containing the user's home directory (`pathContains(absWS, home)`). One-command wrappers (`bap codex --sandbox`, `bap claude --sandbox`, or `BAP_AGENT_SANDBOX=1`) are implemented in [agent_sandbox_launcher.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/cmd/agent_sandbox_launcher.go).

| Capability | Windows | macOS | Linux |
|---|---|---|---|
| **Sandbox Launcher** | [agent_windows.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/cmd/agent_windows.go) | [agent_darwin.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/cmd/agent_darwin.go) | [agent_linux.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/cmd/agent_linux.go) |
| **OS Isolation Mechanism** | **AppContainer** ([appcontainer_windows.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/appcontainer/appcontainer_windows.go)) | **Seatbelt `sandbox-exec`** (`SeatbeltProfile` in [providers.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/capability/providers.go#L123-L147)) | **bubblewrap (`bwrap`)** (`AgentBox.BwrapArgs` in [agentbox.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/capability/agentbox.go#L37-L123)) |
| **Process Grouping (`box`)** | `jobBox`: `CreateJobObjectW` + `IsProcessInJob` ([box_windows.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/identityd/box_windows.go)) | `pgidBox`: `Setpgid: true`, `Getpgid`, parent walk ([box_darwin.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/identityd/box_darwin.go)) | `subreaperBox`: child subreaper + `/proc/<pid>/stat` startTime ([box_linux.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/identityd/box_linux.go)) |
| **Unix Socket Peer PID** | `WSAIoctl(SIO_AF_UNIX_GETPEERPID)` + `sameUser` ([socket_windows.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/identityd/socket_windows.go)) | `getsockopt(SOL_LOCAL, LOCAL_PEERPID)` + `sameUser` ([socket_darwin.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/identityd/socket_darwin.go)) | `getsockopt(SOL_SOCKET, SO_PEERCRED)` + `Uid == euid` ([socket_linux.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/identityd/socket_linux.go)) |
| **Egress & Gateway Bridge** | Host `egress.ServeUnix` / `egress.ForwardTCP` + in-box `bapedge __shim` (`127.0.0.1:0`) | Host `egress.ServeUnix` / `egress.ForwardTCP` + in-box `bapedge __shim` (`localhost:*` SBPL) | Host `egress.ServeUnix` / `egress.ForwardTCP` + `--unshare-all` + `bapedge __shim` |
| **Shell / Binary Confinement** | Not yet (`--bapsh` / `--confine` return error) | Not yet (`--bapsh` / `--confine` return error) | `--bapsh` mounts `bapedge` over `/bin/sh`, `/bin/bash`, etc.; `--confine` uses PATH symlinks + Landlock |

### Platform Details

#### Windows (AppContainer) — [appcontainer_windows.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/appcontainer/appcontainer_windows.go) & [agent_windows.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/cmd/agent_windows.go)
- **Zero-privilege kernel isolation:** Creates a deterministic per-(agent + workspace) AppContainer profile (`bap.agent.<sha256[:6]>`) via `CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName`.
- **Zero network capabilities:** `SECURITY_CAPABILITIES` has `CapabilityCount = 0` (no internet/LAN capabilities); traffic must flow through `egress.sock` / `gateway.sock` via `bapedge __shim`.
- **ACL least privilege:** Grants `M` (modify) via `icacls` only on `Workspace`, `runDir`, `sandboxHome`, and `svc.Socket`; grants `RX` only on `bapedge.exe`, the resolved agent executable + directory + symlink target, `node` dir (for `.cmd`/`.bat` npm wrappers), and `--read` paths.
- **Persistent per-agent sandbox home:** `%LOCALAPPDATA%\BAP\agent-homes\<definition>` with `HOME`, `USERPROFILE`, `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `APPDATA`, `LOCALAPPDATA`, `HOMEDRIVE`, `HOMEPATH` set so CLI logins persist without exposing the user's real profile or `.bapstate`.
- **Clean environment & handle inheritance:** `envBlock()` builds a clean sorted UTF-16 block (never inherits host tokens); `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` inherits only `Stdin`/`Stdout`/`Stderr`.
- **Suspended start & kill-on-close Job Object:** Launches with `CREATE_SUSPENDED`, assigns to a Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), registers with `identityd` (`/v1/start`), verifies `agentUsable`, then calls `ResumeThread` (`Release()`). Polls `/v1/status` every 1s and calls `proc.Kill()` if revoked.

#### macOS (Seatbelt) — [providers.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/capability/providers.go#L123-L147) & [agent_darwin.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/cmd/agent_darwin.go)
- Renders an SBPL `(version 1) (deny default)` profile for `sandbox-exec -p`:
  - Allows `process-exec`, `process-fork`, `sysctl-read`, `mach-lookup`, system read paths (`/usr`, `/bin`, `/System`, `/Library`, `/private/etc`, `/dev`), `/private/tmp`, `/private/var/folders`, and `file-read* file-write*` on `Workspace`.
  - Explicitly `(deny file-read* file-write* ...)` on all `MaskedPaths` (`~/.ssh`, `~/.aws`, `~/.azure`, `~/.config/gcloud`, `~/.kube`, `~/.docker/config.json`, `~/.gnupg`, `~/.netrc`, `~/.npmrc`, `~/.git-credentials`).
  - Allows `network-outbound` **only** to exact `(remote unix-socket (literal ...))` paths for `identityd`, `gateway.sock`, and `egress.sock`, plus `localhost:*` when `__shim` is active.
- Uses `StartHeldBox`, `/v1/start`, `agentUsable`, `Release()`, and 1s `/v1/status` kill polling.

#### Linux (`bubblewrap`) — [agentbox.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/capability/agentbox.go) & [agent_linux.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/cmd/agent_linux.go)
- Runs `bwrap` with `--unshare-all --die-with-parent --new-session --clearenv` (full network, mount, PID, IPC, UTS isolation).
- Bind-mounts system binaries read-only, mounts `--tmpfs /tmp` and `/tmp/home` (`HOME`), `--bind`s `Workspace`, mounts `bapedge` at `/run/bap/bapedge` (`BAP_EDGE`), and bind-mounts `identity.sock`, `gateway.sock`, `egress.sock` under `/run/bap/`.
- `--bapsh` overlays `bapedge` over `/bin/sh`, `/bin/bash`, etc. and routes shell commands to a host-side `shellDecider` over `shell.sock`.
- `--confine` creates symlinks in `/run/bap/bin` pointing to `/run/bap/bapedge` and invokes `bapedge __confine --ask` (Landlock + policy approval per binary).

---

## 4. How BAP Provides, Verifies, and Uses SPIFFE Identity in Grants

### A. How BAP Provides a SPIFFE ID
1. **Workstation Enrollment (`bap login` / `bap register`):**
   - Control plane assigns `RegisteredAgent.SPIFFEID` using `spiffeid.AppInstance(td, app, instance)` → `spiffe://bap.internal/app/<app_id>/instance/<instance_id>`.
   - Control plane mints 5-minute JWT-SVIDs (`POST /api/v1/svid/jwt`) with `sub = RegisteredAgent.SPIFFEID`.
2. **Running Agent Instance (`bapedge identity run` / `bapedge agent`):**
   - `identityd.register()` generates a fresh in-memory Ed25519 keypair, creates a DPoP proof signed by that key over `POST /api/v1/instances/register` bound to the host bearer token (`ath`), and submits `{ definition, public_key, proof, assurance_claim: "process" }` (plus `parent_instance` + `parent_proof` for subagents).
   - Control plane (`instances.Registry.Register`) mints a unique **Host Agent Instance SPIFFE ID**:
     ```
     spiffe://<trust_domain>/host/<host_key>/agent/<definition>/i-<24-hex-random>
     ```
     (built by `spiffeid.HostAgentInstance` in [registry.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/instances/registry.go#L195)).
   - The instance ID is stored with its `JKT`, `PublicKey`, `Parent`, `Depth` (max 8), and capped `Assurance` (`Cap = "process"`).
3. **Broker Execution Receipts (`bapedge exec`):**
   - Uses `spiffeid.WorkstationPrincipal` → `spiffe://<td >/workstation/<wkstn>/principal/agent-<client>-<hash>`.

### B. How SPIFFE Identity Is Verified / Validated
1. **Syntax & Shape Validation (`spiffeid.Parse`):** Both `bap-controlplane` and `bap-edge` share an identical `spiffeid` package that rejects any ID not matching one of BAP's 8 canonical shapes.
2. **Workstation JWT-SVID Verification (`svid.Verify`):** External services (such as an LLM proxy) fetch `GET /.well-known/spiffe-bundle.json`, verify the JWS signature (`ES256`, `EdDSA`, or `ML-DSA-65`) against keys marked `use: "jwt-svid"`, and validate `exp`, `nbf`, `iat`, `aud`, `MaxLifetime <= 1h`, and `TrustDomain`.
3. **Instance Key Proof (`handleRegisterInstance` & `handleInstanceGrant`):** Control plane calls `s.proveKey` (`jose.VerifyDPoP` + `MarkDPoPUsed`) to verify the instance holds the private key matching `inst.JKT` and the host bearer token (`ath`).
4. **Revocation & Subtree Check:** Before issuing grants or answering `/api/v1/instances/status`, control plane checks `s.instances.Usable(inst.ID)` (walks every ancestor up to root; revoking a parent immediately revokes all children and all their recorded grants via `RevokeSubtree`).

### C. How Grants Use It (`issueGrant` → `bap-gateway`)
1. **No Workstation-Shared Grants ([handlers.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/api/handlers.go#L1904-L1907)):** `issueGrant` refuses to mint a grant unless `mods` are present (`authz.ForInstance(inst.ID, inst.Parent, inst.Assurance)`).
2. **Claims Embedded in the RFC 9068 Grant ([grant.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/pkg/jose/grant.go#L76-L126)):**
   - `cnf.jkt`: RFC 7638 thumbprint of the **instance's** Ed25519 key (not the workstation key).
   - `urn:bap:claims.instance`: The `spiffe://.../host/.../agent/.../i-...` instance SPIFFE ID.
   - `urn:bap:claims.parent_instance`: Parent instance SPIFFE ID (if subagent).
   - `urn:bap:claims.assurance`: Control-plane-certified assurance (`label` < `process` < `isolated` < `attested`).
   - `urn:bap:claims.spiffe_id`: Workstation SPIFFE ID.
   - `sub` / `act`: RFC 8693 user → agent delegation chain.
3. **Gateway Enforcement ([grantverify.go](file:///c:/Users/User/pyprj/bapltd/bap-gateway/grantverify.go#L384-L450), [assurance.go](file:///c:/Users/User/pyprj/bapltd/bap-gateway/assurance.go)):**
   - Rejects `token_use == "workstation"` (`403`).
   - Rejects grants missing `cnf.jkt` or `claims.Instance` (`403`).
   - Enforces `--min-assurance` (`checkAssurance(cfg.MinAssurance, claims.Assurance)`).
   - Verifies DPoP proof against `cnf.jkt` + single-use `jti` replay cache + `RFC 9421` HTTP Message Signature (`keyid == cnf.jkt`).
   - Checks Token Status List (`/oauth2/status/{epoch}`) and calls `/oauth2/introspect` (`bap_use=true`) to spend the grant.

---

## 5. Missing Items & Wishlist (Observed Gaps)

| Priority | Gap Observed in Code | Impact / Proposed Fix |
|---|---|---|
| **P0** | **`Cap = AssuranceProcess` in [registry.go](file:///c:/Users/User/pyprj/bapltd/bap-controlplane/internal/instances/registry.go#L43) & `assurance_claim: "process"` in [service.go](file:///c:/Users/User/pyprj/bapltd/bap-edge/internal/identityd/service.go#L422)** | Even when `bapedge agent` runs inside AppContainer/Seatbelt/bwrap, `identityd` runs as the same OS user and claims `"process"`, and the control plane caps at `AssuranceProcess`. Privilege-separate `identityd` (Windows Service / dedicated OS user) + hardware-backed host keys (`BAP_PROOFKEY_FILE=off`) so boxed agents can earn `AssuranceIsolated` (`isolated`). |
| **P1** | **Per-Agent Instance JWT-SVIDs Not Issued** | `handleSVIDIssue` only mints SVIDs for workstation `claims.SPIFFEID`, not for `HostAgentInstance` (`spiffe://.../host/.../agent/.../i-...`). Add an instance-authenticated SVID endpoint so LLM proxies can verify both the agent's SPIFFE ID and `assurance` without requiring full grant introspection. |
| **P1** | **Subagent `ParentProof` Not Cryptographically Bound to Child Key** | In `instances.go:106`, `ParentProof` proves the parent key over `/api/v1/instances/register` + `hostToken`, without committing to the child's `public_key` / `JKT`. Bind the parent's proof to the child JKT. |
| **P1** | **Windows & macOS Lack `--bapsh` / `--confine`** | Both `agent_windows.go:25` and `agent_darwin.go:22` return an error if `--bapsh` or `--confine` is passed; only Linux supports shell/binary interception inside `bapedge agent`. |
| **P2** | **Windows AppContainer Profile Cleanup** | `agent_windows.go:157` creates deterministic AppContainer profiles (`bap.agent.<hash>`) via `CreateAppContainerProfile`, and `appcontainer_windows.go` has no `DeleteAppContainerProfile` cleanup helper. |
| **P2** | **Gateway `--model-socket` / LLM Proxy Integration** | `bapedge agent` supports `--gateway` + `--allow` proxies, but does not yet inject `--model-socket` (ADR-009) so LLM API keys remain completely outside the agent sandbox. |
