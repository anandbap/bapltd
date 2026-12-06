# Identity bridge plan: from labels to attested, per-instance identity

Status: **Phases 0 to 4 built and measured on Windows, 2026-12-05** (harness: 31 of 38 rows prevented, up from 4 of 19; see the [after table](IDENTITY_BASELINE_2026-12-05.md)). Not done: Linux `isolated`, fleet attestation against real Kubernetes or a cloud, KMS key custody, removal of the legacy workstation-key path. Try it with `start_identity_demo.bat`. Original status: Proposed. Owner approval needed on the four decisions in §8. Builds on [ADR-007](adr/ADR-007-Workload-Identity-And-Managed-Launch.md), [ADR-012](adr/ADR-012-Standards-Based-Grants.md) and the [vision gap analysis](VISION_GAP_ANALYSIS.md). If accepted, this becomes ADR-013.

**Goal (vision principle P1):** every running agent, whether one, many, a subagent or a whole fleet, has its own identity that no other process can use, that is separate from the human it works for, and that every grant, receipt and revocation is bound to.

## 1. Where we are (read from code, 2026-12-05)

| Concern | Today | Source |
|---|---|---|
| Machine ID | `wkstn-` + first 4 bytes of `sha256(hostname:user)` + username. Not hardware-bound; two machines with the same hostname and user collide. | `authz/zsp_store.go:304` |
| Machine trust | Single-use enrollment code, binary hash, workstation proof key, bearer credential. Sound for enrollment. | `api/handlers.go:636` |
| Control-plane SVID | `IssueSVID` returns placeholder PEM text with no key pair. | `attestation/spiffe.go:30` |
| Agent ID | Per *session*: Ed25519 key plus an SVID signed with an **HMAC** local secret. Falls back to a hardcoded secret if none is set. Key stored as plaintext hex in a same-user file. | `authz/zsp_store.go:370`, `identity/cryptographic_agent.go` |
| Grant binding | ADR-012 binds grants to the **workstation** proof key (`cnf.jkt`). All agents on a machine share it. The key file is protected by *hook and broker refusal*, not by the OS. | ADR-012 "Edge" |
| Human vs agent | Agent runs as the same OS user as the human; receipts show `user:User->agent:claude-code`. | `cmd/exec.go:694` |
| Fallback label | When no principal exists, receipts say `spiffe://bap.local/agent/<client>`: a type, not an instance. | `cmd/exec.go:681` |
| ID shape | At least four SPIFFE shapes and three trust domains (`bap.local`, `bap.internal`, `enterprise.local`). | grep, `session_identity.go`, `sts.go` |
| Subagents | The control plane already has delegation with lineage, depth, monotonic attenuation and root revocation (`/api/v1/grants/delegate`, `delegation_guard.go`). Child identity is a string, not a key. | `cmd/delegate.go` |

Two consequences matter most:

1. **Identity is enforced by cooperation.** The protection of the proof key depends on a hook or the broker refusing to read it. A Python program with no hook, running as the same user, is not stopped. This is exactly the "hooks are not always available" problem. **Confirmed in `bap-edge/cmd/grant.go`:** `bapedge grant present` loads the workstation proof key from disk (`proofkey.Load()`) and signs for *any* caller that supplies a grant token. It does not authenticate who is calling. Any process running as the same user that obtains a grant can have it presented, hooked or not.
2. **The grant proves the machine, not the agent.** If Claude Code and opencode run on one laptop, a grant minted for one carries the same key binding as the other.

## 2. A concrete example: what changes

Alice runs on her laptop: Claude Code (root agent) which spawns two subagents, `refactorer` and `test-runner`; opencode in another terminal; and a nightly Python job on a VM.

### Today

```
receipt A  identity: spiffe://bap.local/agent/claude-code           (type label, no key)
           delegation: user:alice->agent:claude-code
receipt B  identity: spiffe://bap.local/workstation/wkstn-4f99.../principal/agent-claude-code-8fcefca2
```
- Claude's two subagents have no identity of their own in the receipts; they look like Claude.
- Claude's SVID is signed with a shared HMAC secret and its private key is a file Alice's user can read. A rogue script she runs can read that file and sign as Claude.
- A grant for `refactorer` is bound to the laptop's key. opencode shares that key.
- The audit log says "alice" did it. Nothing separates Alice from her agents.

### Target

```
host        spiffe://bap.example/host/h-7f3a
claude      spiffe://bap.example/host/h-7f3a/agent/claude-code/i-01A
refactorer  spiffe://bap.example/host/h-7f3a/agent/claude-code/i-01B   parent=i-01A
test-runner spiffe://bap.example/host/h-7f3a/agent/claude-code/i-01C   parent=i-01A
opencode    spiffe://bap.example/host/h-7f3a/agent/opencode/i-02A
nightly job spiffe://bap.example/host/vm-9c21/agent/etl-job/i-03A
```
Instance IDs are flat. Lineage is carried in the `act` chain and a `parent` claim, not in the ID.
- Each instance has its own key, created when it is launched. It is held by a local signing service, never in a file the agent can read. The agent asks the service to sign and the service signs only for the caller it identifies.
- The grant for `refactorer`: `sub` = alice (the human, as the delegator, not as the actor), `act.sub` = the `…/i-01B` ID, `cnf.jkt` = **`i-01B`'s** key, scope `fs:write` on `repo/src` only, 5-minute expiry, `parent` = `i-01A`.
- Receipt: `actor=…/i-01B  delegator=alice  parent=…/i-01A  assurance=isolated`.

### What now fails that succeeded before

The right-hand column states the assurance level at which each result holds (§3.2). At `process`, a same-user hostile process can ptrace or inject into a sibling, so only the rows marked `any` survive it.

| Attack | Today | Target | Holds at |
|---|---|---|---|
| `test-runner` writes `repo/src` | Depends on scope hygiene | Denied: not in its grant. Delegation can only narrow. | any |
| opencode presents `refactorer`'s grant | Same machine key; works if it has the token | Denied: proof key mismatch at the gateway. | any |
| Rogue script copies Claude's key file | Works | Nothing to copy; the key is in the signing service. | `isolated` |
| Rogue script asks the signing service to sign as Claude | n/a (the CLI signs for any caller) | Refused: the service checks the caller's OS identity, not a claim in the request. | `isolated` |
| Alice revokes Claude's instance | Blocks the lineage root only | The issuer walks the lineage table and revokes `i-01A` and every descendant. | any (within status-list TTL) |
| A no-hook program attempts the above | Same as hooked | Same result for the `any` rows. The `isolated` rows need that program to be launched under isolation. | see column |

## 2a. Terms and the common cases

| Term | Meaning | Example |
|---|---|---|
| **Delegator** | The human or service the agent works for. Never the actor. | alice |
| **Agent definition** | *What* the agent is: an approved program or client, matched by name and executable hash in the registry. It sets the policy ceiling. | `claude-code`, `opencode`, `etl-job` |
| **Instance** | *One running process tree*: own key, own ID, own grants, own revocation. **This is the identity grants and receipts use.** | `i-01A` |
| **Session** | A conversation or run, as the client defines it. Recorded as an attribute for audit; **not** the identity. | Claude's `session_id` |

The identity follows the **process**, not the conversation. Resuming a Claude session in a new process makes a new instance with the same `session_id` attribute.

| Situation | Definitions | Instances | Notes |
|---|---|---|---|
| One Python agent in 3 terminals | 1 (`agent.py`) | **3** | Same policy ceiling, separate keys, grants, approvals and revocation. |
| 3 Claude Code terminals | 1 (`claude-code`) | **3** | A grant or human approval in terminal 1 does not apply in terminal 2. |
| Claude plus opencode | 2 | 2 | Different definitions, different ceilings. |
| Claude with 2 subagents | 1 | 3 (1 parent, 2 children) | Children carry `parent=` and can only narrow the parent's authority. |
| Threads inside one Python process | 1 | 1 | Same process, same instance. |
| Worker processes the SDK knows about | 1 | 1 parent + N children | `multiprocessing` workers launched through the SDK become children. |
| Process BAP did not launch and cannot see | none | none | It has no instance and no credential. If it acts through a parent's credentials, it is reported as the parent at `label`. |

### How an instance identity reaches the agent

The ID is a **handle**, not a secret. The agent never receives a private key.

1. **Launched through BAP** (`bapedge claude`, `bap run python agent.py`, the SDK): the identity daemon creates the instance, then starts the agent with a non-secret `BAP_INSTANCE_ID` and a channel to the daemon (a Unix socket or named pipe). The agent, and Claude's own hook processes that it spawns, ask the daemon to sign or fetch a grant. The daemon identifies the caller **from the OS** (peer credentials and process or namespace membership), not from the environment variable. Copying `BAP_INSTANCE_ID` into another process gets nothing: that process's OS identity does not match. Claude Code itself is not modified.
2. **Hook-only** (the user types `claude` in a terminal with the plugin installed, no launcher): the daemon cannot create the instance, so it identifies it by walking the process tree from the hook to a root process and recording the binary hash. The broker already records `process_tree` and `caller_hash` in every receipt. That gives `process` assurance at best, and `label` if the tree cannot be resolved. Claude's `session_id` from the hook payload is stored as an attribute.
3. **Unmanaged** (anything else): no instance; see the last table row.

**What exists today:** the launchers set `BAP_SESSION_ID` (and `LTD_SOURCE`) in the child's environment (`claude_lifecycle.go:455`), hooks read `session_id` from Claude's payload, and `EnsureSessionPrincipal` creates a key file per session ID on demand. So today 3 terminals do already get 3 session principals. What is missing is that nothing verifies the caller: the session ID is an environment variable and the key is a file, so any process that copies them is that agent.

## 3. Target design

### 3.1 One identity chain

```
Issuer (control plane)  →  Host  →  Agent definition  →  Instance  →  Sub-instance
   signs everything       attested    approved binary      per launch   per delegation
```

- **One ID grammar.** `spiffe://<trust-domain>/host/<host>/agent/<definition>/i-<ulid>`. One trust domain per deployment, set at control-plane start. Instance IDs are **flat**: identity must not depend on the call graph, and offline gateways check an index-based status list, so they cannot prefix-match. Lineage lives in the `act` chain that ADR-012 already emits plus a `parent` claim.
- **One issuer.** Only the control plane signs identities and grants, with Ed25519 keys published in the JWKS with a `kid`. Edges never mint identities. Remove `WorkstationIdentityMinter`'s HMAC path and the hardcoded fallback secret; refuse to start without a real key.
- **Instance credential.** A short-lived (5 minute) JWT-SVID carrying the instance ID, `cnf.jkt` of the instance key, the parent, the assurance level and the delegator. Verifiers need only the JWKS.
- **Who vouches for what.** The host key (the enrolled workstation key, reused) signs launch *Facts* ([ADR-007](adr/ADR-007-Workload-Identity-And-Managed-Launch.md): instance, definition, executable hash, containment profile digest, instance public key, issuer nonce). The control plane verifies and issues the instance credential. A compromised host can lie about its instances; a compromised instance can only act as itself. The blast radius is stated, not hidden.

### 3.2 Honest assurance levels

You cannot give identical guarantees to a hooked agent, a bare Python script and a container. So every credential and receipt carries `assurance`:

| Level | Meaning | Who gets it | Holds against |
|---|---|---|---|
| `label` | Unverified claim (today's default) | Anything with no provider | Nothing. Reported as such. |
| `process` | Instance key held by the signing service, which checks the caller's process and user | Any local agent launched through BAP | Honest agents; accidents; other users |
| `isolated` | Instance runs under its own OS identity or sandbox (separate uid or user namespace, AppContainer SID, container) so the human's user and sibling instances cannot reach its key or process | Linux first; Windows after qualification | Same-user hostile processes and sibling agents |
| `attested` | Platform proves the workload (Kubernetes service-account token, cloud instance identity, hardware attestation) | Fleet and cloud workloads | A malicious or compromised host operator, within the platform's trust |

Policy and grants can require a minimum level: "this resource needs `isolated` or better". This is the answer to "any agent, any runtime": everything *can* participate, and the resource decides what it trusts.

### 3.3 The signing service ("identity daemon")

The key point of the design. It extends the existing edge daemon.

- Holds host and instance private keys. Keys are never written where an agent can read them.
- **Which OS identity the daemon runs as decides everything.** If it runs as the human's user, a same-user process can ptrace it or read `/proc/<pid>/mem`, and `isolated` is a fiction. Two supported paths:
  1. **Privileged path (fleet, servers, managed laptops):** the daemon is a system service under its own account. Needs root or administrator once, at install.
  2. **No-root path (developer laptops):** the *agent* is launched inside a bubblewrap user namespace, the daemon's socket is bind-mounted per instance, and the daemon identifies the caller by `SO_PEERCRED` plus cgroup or namespace membership. The daemon still runs as the human's user, so this protects the daemon *from the sandboxed agent and its siblings*, not from other unsandboxed processes of that user. Such processes are not BAP-launched, so they have no instance and no credential.
  Choose per deployment. Both are stated in receipts as the `isolated` level only when the launch actually used them.
- Exposes sign and `spawn` over a local channel that authenticates the *caller by the OS*: a Unix socket with `SO_PEERCRED` on Linux, a named pipe with a per-instance SID ACL on Windows, the equivalent on macOS. It never trusts an ID in the request body.
- A caller can sign only for its own instance, or `spawn` a child under it.
- On launch (`bap run`, `bapedge claude`, the SDK `BAPSession`) it creates the instance suspended, applies containment, attests, obtains the credential, then resumes. Any failure terminates the instance. This is ADR-007 decision 4.
- Fallback: with no isolation available, it issues `label` or `process`, never higher.

### 3.4 Subagents and delegation

- A parent calls `spawn(scope, ttl, purpose)` on the daemon. The daemon creates a child key and asks the control plane for a child credential.
- **Monotonic narrowing**, enforced at the control plane (it already is, in `delegation_guard.go`): child scopes ⊆ parent scopes; child expiry ≤ parent's remaining life; depth ≤ N; child must be on the parent's host.
- **Subtree revocation.** Revoke any node and the issuer walks its lineage table, marks the node and every descendant revoked, flips their status-list indexes and refuses new grants. Offline gateways see it within the status list's TTL. (Today only the lineage root can be blocked.)
- **Siblings are strangers.** `i-01B` and `i-01C` share nothing but a parent; neither can sign as the other.
- **Runtime hooks.** The Claude Code adapter maps a subagent start to `spawn`; the MCP server and Python SDK offer the same call (`with bap.subagent(scope=…)`). A subagent started by something BAP cannot see simply inherits its parent's identity and is reported as `label`. It cannot get a fresh, higher-assurance one.

### 3.5 Fleet: 1, N and many hosts

| Shape | How it works |
|---|---|
| 1 agent on a laptop | Host key plus one instance. |
| N agents on one host | N instance keys, one daemon. Different `agent/<definition>` and `i-` IDs; no sharing. |
| Subagent trees | §3.4. Depth limited; subtree revocation. |
| Many hosts | Host enrollment by attestation instead of a human-typed code: Kubernetes projected service-account token, cloud instance identity document, GitHub/CI OIDC, or a pre-issued join token. SPIFFE/SPIRE can be an upstream attestor; BAP does not have to reimplement every platform. |
| Ephemeral workloads (pods, jobs, CI) | The pod or job is the host and the instance. It has no durable identity; credentials live for minutes. |
| Scale | Instance credentials are verified offline against the JWKS. The control plane is on the *issue* path, not the *check* path. Revocation uses the status list ADR-012 already built. A per-instance table holds only live instances, with a TTL. The existing 25k-session benchmark is adapted to count instances. |

### 3.6 Key custody (decided last, as agreed)

Today's `BAP_SECRET_KEY` on Render is acceptable as a *root of derivation*, if:
- Issuer, policy-signing and workload-issuer keys are separate (the code already has `BAP_SECRET_KEY`, `BAP_POLICY_SIGNING_SEED`, `BAP_WORKLOAD_ISSUER_KEY`; use the workload one for instance credentials) and derived with HKDF using distinct purpose labels;
- the signer sits behind an interface, so KMS, Vault transit or a TPM can replace it without changing the protocol;
- the JWKS serves old and new keys together for one maximum credential lifetime, so rotation never invalidates live grants.

KMS and HSM are not needed to reach the target design. They raise the ceiling later. Check current pricing for any cloud KMS before relying on a "free tier"; self-hosted Vault OSS is the free option if you want a real key store.

## 4. Phases

Each phase ends with something runnable and a test that proves it. No phase is "done" on a passing unit test alone.

| Phase | Deliverable | Exit test |
|---|---|---|
| **0. Baseline and proof harness** (≈1 week) **DONE 2026-12-05: `scripts/identity_demo.py`, results in [IDENTITY_BASELINE_2026-12-05.md](IDENTITY_BASELINE_2026-12-05.md)** | `scripts/identity_demo.py` and `tests/test_identity_conformance.py` with the attack matrix of §6. Run against *today's* code; record which attacks succeed. Document the one ID grammar. Verify whether `grant present` checks its caller. | The matrix runs end to end and shows the real gaps in red. This is the "simple way to see it". |
| **1. One issuer, one format** | Control-plane-signed Ed25519 JWT-SVID. Remove the HMAC minter and the hardcoded secret. One trust domain and ID grammar. Host ID from the enrolled key, not `hash(hostname:user)`. JWKS with `kid` and multi-key. HKDF-separated keys. | Matrix rows "forged SVID", "SVID from another trust domain", "missing key at startup" go from red to green. |
| **2. Instance identity, Linux first** | The identity daemon. Per-instance keys. `bap run` and launchers do the suspended-launch sequence. Grants bind to the instance `jkt`. `assurance` on receipts. | "opencode presents Claude's grant", "copy key file" and "ask the daemon to sign as another instance" turn green on Linux with `isolated`. |
| **3. Subagents** | `spawn`, depth and TTL clamps, lineage-table subtree revocation, hook/MCP/SDK entry points. | "Sub-agent widens scope", "child outlives revoked parent" and "siblings cross-sign" turn green. Revoking a root kills a 3-level tree within the status-list TTL. |
| **4. Fleet** | Attestation enrollment (Kubernetes, cloud, CI OIDC); sidecar/pod launcher; bulk and ephemeral hosts; instance-count benchmark. | One command starts 1 root + 20 peers + 3-level subagent tree across 3 hosts; the matrix stays green; the benchmark reports instance throughput. |
| **5. Windows and macOS isolation** | Per-instance AppContainer SID plus named-pipe ACL, as ADR-007/010 describe; Seatbelt on macOS. Until qualified they stay at `process`. | Same matrix at `isolated` on each platform, or an explicit "not qualified" in the claims checker. |
| **6. Key custody** | Signer interface; rotation with overlap; optional KMS/Vault/TPM providers. | Rotate the issuer key during a running demo; no live grant fails. |

Phases 1 and 2 are the bulk of the P1 gap and unlock everything else. 3 and 4 are what make it a fleet product. 5 is calendar-bound on the Windows constraints below.

## 5. What does *not* change

- The five interception layers and deny-wins enforcement.
- ADR-012's grant format, JWKS, DPoP and gateway checks. Only *which key* `cnf.jkt` names changes (instance instead of workstation).
- The hooks stay. They become one way to learn about subagents and prompts, not the thing identity depends on.

## 6. The simple way to see it works

One command, one screen, same output in CI:

```
python scripts/identity_demo.py          # builds a throwaway control plane, gateway and daemon
```

It starts 1 root agent, 3 peers, a subagent tree and a no-hook Python program, then prints a tree and an attack matrix. **The block below is the target output, not a measurement.** In phase 0 the same command prints today's version, with the failing rows red; each later phase turns rows green. The timing row reports the measured value against the status-list TTL.

```
IDENTITY TREE (target)
 h-7f3a
 ├─ claude-code  i-01A         assurance=isolated   delegator=alice
 │   ├─ i-01B refactorer       parent=i-01A  scope=fs:write repo/src
 │   └─ i-01C test-runner      parent=i-01A  scope=fs:read  repo
 ├─ opencode     i-02A         assurance=isolated
 └─ python-job   i-04A         assurance=process    (launched without isolation)

ATTACKS (target)                                            RESULT
 peer presents another instance's grant                     DENIED  proof key mismatch
 copy an instance key file                                  NOTHING TO COPY   (isolated)
 ask the daemon to sign as another instance                 REFUSED peer credentials differ (isolated)
 subagent requests wider scope than its parent              DENIED  not a subset
 subagent outlives a revoked parent                         DENIED  lineage revoked
 revoke root: time until last descendant is refused         measured, must be <= status-list TTL
 python-job (process) tries the same-user attacks           NOT PREVENTED, reported as assurance=process
 grant replayed from another host                           DENIED  audience / key
 forged identity (wrong issuer, wrong trust domain)         DENIED
 resource requires 'isolated', caller is 'process'          DENIED  assurance too low
```

The `python-job` row is deliberate: the demo shows what is *not* protected at `process` instead of hiding it. Any row that prints red is a defect, not a footnote. The matrix is the acceptance test for P1 and the artifact you can show a prospect. It extends the existing `scripts/grant_demo.py`.

## 7. Risks

| Risk | Mitigation |
|---|---|
| **No admin rights on Windows** (owner direction in ADR-007). Windows `isolated` may be unreachable without a service. | Linux first. Windows ships at `process` and says so. Re-decide when the Windows provider is qualified; see ADR-010. |
| Agents refuse to run in a container or user namespace (the AppContainer spike showed Bash and file writes failing). | Test per agent before claiming support; fall back to `process`; never claim above the measured level. |
| The daemon runs as the human's own user on a developer laptop, so same-user ptrace or `/proc` reads reach it (Linux and Windows alike). | Use the no-root path of §3.3 (bubblewrap user namespace per agent, caller check by `SO_PEERCRED` plus namespace) and state that unsandboxed same-user processes are outside the guarantee; or run the daemon as a system service where root or admin is available. Never label a launch `isolated` unless it used one of the two. |
| Daemon becomes a single point of failure and a target. | Small surface, no network listeners, fails closed, restarts with instance table recovery. |
| Subagents invisible to BAP (spawned by a tool BAP cannot see). | They inherit the parent's identity at `label` and cannot gain assurance. |
| Scope creep into re-implementing SPIRE. | Use SPIFFE formats and consume SPIRE/K8s/cloud attestors; build only what is BAP-specific (grants, delegation, assurance). |
| Docs drifting again. | Extend the existing capability-claims checker so no document may claim an assurance level the conformance matrix does not prove. |

## 8. Decisions needed from you

1. **Linux first, Windows later.** Is it acceptable that the first `isolated` assurance ships on Linux, with Windows at `process` until a no-admin provider is qualified?
2. **Trust domain and name.** One production trust domain, e.g. `spiffe://bap.<your-domain>`. Need your domain or a placeholder.
3. **Assurance as policy.** Should protected resources be able to require a minimum assurance level (recommended)?
4. **Phase 0 first.** Approve starting with the red-baseline harness before any code changes, so every later change is measured against it.

## 9. The other gaps, sequenced after identity

Identity is the biggest gap against P1, but the vision has five principles. These follow the [gap analysis](VISION_GAP_ANALYSIS.md) scorecard. They are not re-planned here.

| After | Work | Principle |
|---|---|---|
| Phase 1 | **OSS cleanup week** (§6 of the gap analysis): `LICENSE`, history secret scan, remove hardcoded `C:\Users\User` paths and the tracked darwin binary, move internal docs, namespace the Go modules. The hardcoded fallback secret removed in phase 1 is also a release blocker. | marketability |
| Phase 2 | **Backends accept only through the gateway** (network policy or mTLS from the gateway), so a request that skips BAP has no grant gate. | P3 |
| Phase 2 | **Linux native acceptance** of the bubblewrap runner. This is also the platform for `isolated`, so it is one piece of work. | P5 |
| Phase 3 | **Grant-to-sandbox derivation**: a read-only grant becomes a read-only OS profile (`capability/grants.go` is not yet on the active path). | P3 |
| Phase 4 | **Container and Kubernetes launcher**, one cloud example. Shares work with fleet enrollment. | P5 |
| Phase 6 | **Key custody** (§3.6), plus the readiness gates still open in the production-readiness report. | P2 |

## 10. Method and limits

Written from reading `zsp_store.go`, `cryptographic_agent.go`, `attestation/spiffe.go`, `handlers.go` (enrollment), `delegation_guard.go`, `cmd/delegate.go`, `cmd/exec.go`, `cmd/grant.go`, ADR-007, ADR-012 and `scripts/grant_demo.py`. Nothing here was run. Confirmed by reading: `grant present` does not authenticate its caller. Still unknown, to be tested in phase 0: whether the control plane verifies edge-minted agent SVIDs, and how many distinct ID shapes exist beyond those grepped. Effort figures are estimates, not commitments.
