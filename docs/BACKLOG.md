# Backlog

Work agreed but not started.

## Production database proxy for PostgreSQL (`bap-dbproxy`)

Status: on hold (2026-12-25). Today's proxy is a prototype inside the control plane module
(`bap-controlplane/cmd/dbproxy`), shown in [DB_LOGIN_DEMO.md](DB_LOGIN_DEMO.md).

**Package and name**
- Its own package, `bap-dbproxy`, with a `bapdbproxy` executable, built and released like the gateway.

**Where it runs**
- Log in to PostgreSQL over verified TLS with the proxy's own credential, not only the local socket, so it
  need not be on the database host.
- PostgreSQL we run ourselves first. Keep the database login replaceable so RDS can follow.
- The database label and the database name are separate, so two environments cannot accept each other's
  certificates.

**Stateless and scaling**
- No stored state: any copy takes any new connection behind a load balancer.
- Query cancel works across copies.
- Reporting does not wait on the control plane's shared authority lock.
- Decide audit durability: confirm each record before the query runs (preferred, grouped), or buffer.

**Before production**
- Record every execution, including reused prepared statements, and its outcome.
- Each proxy has its own credential and can report only its own sessions.
- More than about 500 statements a second must not close sessions.
- From reading the code, not yet tested: after an outage under load, the report backlog can exceed what the
  control plane accepts in one call.
- Health checks, metrics and load tests.

**Checkpoint:** a Spring Boot app with no database password that reads normally, renews its certificate
under a live connection pool, loses access when the rule is removed, and has every query in the audit. It
needs a helper that fetches and renews the certificate.

**Later:** RDS, MySQL and other databases. Each database protocol needs its own adapter.

## Identity service with its own account and credential

Status: not started (2026-12-25). Today `bapedge identity serve` uses the workstation's enrollment
credential, which any program running as the same user can read.

- Run the service under its own Windows account, with a key only that account can read.
- The control plane accepts identity requests only from that credential, not from the workstation's.
- Installing it needs administrator rights.
- Design first: enrollment, upgrade from today's setup, key rotation, and macOS and Linux equivalents.

Done when a program running as the user cannot read the service's key or obtain an instance identity
without the service.

## Grant throughput target

Status: not started (2026-12-25). About 207 grant workflows a second on one node on a shared CI runner,
against a target of 500; three nodes add little because writes share one lock.

- Measure the commit and handler time under the lock before changing anything.
- Then decide on steps 2 and 3 of [ADR-017](adr/ADR-017-Signature-Work-Outside-The-Authority-Lock.md).

## `bap run` for the other agents

Status: on hold (2026-12-25). Claude is done. Codex is built and waits for a real-install proof
([JIRAStories.md](../JIRAStories.md)). Copilot is planned; OpenCode and Antigravity are not. The last three
still start from
scripts, which are removed once each has moved ([design](superpowers/specs/2026-12-25-bap-run-design.md)).

## Shadow AI and offline starts

Status: requirements only (2026-12-25, same design). `bapedge doctor` brings unregistered agents into
compliance. A signed cache per machine lets an approved agent start while the control plane is down, for
7 days after the last sync unless the company changes it.

## Expiry: what is left

Status: not started (2026-12-25).

- `permit` lines in an administrator's own Cedar text never expire.
- A session's `approved_commands` and a saved profile's read-only folders have no date.
- Nobody is warned before something expires.

## Fine-grained permission groups

Status: proposed, not approved (2026-12-25). Each company picks which kinds of command need a person.

## Access to outside services (from the Keycard comparison)

Compared on 2026-12-28 with [Keycard's docs](https://docs.keycard.ai/llms.txt): the main concept pages and a few
guides, not all of them.

**Done or started 2026-12-28**
- Done: the stand-in credential exchange refuses (501) instead of returning BAP's own token under a service's
  name.
- Cloud access: [ADR-018](adr/ADR-018-Cloud-Access-Through-Token-Trust.md). Read-only S3 is built; the test against
  a real AWS account is left ([CLOUD_ACCESS.md](CLOUD_ACCESS.md)). Then: SDK scripts, writes, Azure and GCP.
  **AWS test parked (2026-12-28).** It may not need the hosted control plane: AWS fetches only the two public
  `/cloud` files, which could sit on a static HTTPS host while the control plane runs locally with the same
  secret key. Not tried.
- Keycard ratings in [vendor_capability_taxonomy.json](vendor_capability_taxonomy.json) and the dashboard
  corrected.

**Next, to decide after those**
- One resource catalog: each API and MCP server registered once, with how its credentials are issued. Today they
  are spread over the gateway's `--apis` file, `BAP_MCP_CONFIG`, two environment variables and grant rules.
- Per-user access to GitHub, Slack and Google, if customers need it: stored consent, encrypted refresh tokens,
  refresh and per-person revocation, including agents that run while the person is away. Today the gateway uses
  one shared token per service. BAP would then hold long-lived user credentials.
- MCP gateway: several servers on one gateway, and per-tool rules in Cedar rather than a separate allow list.
- Workload sign-in with ordinary OIDC tokens (AWS, Azure, GCP, GitHub Actions). Today only SPIFFE JWT-SVIDs.

- Policy history and restore: earlier versions of the grant rules can be listed and put back.

**Deferred**
- Several isolated zones (own keys, rules, administrators) in one deployment. Cheaper to decide early.
- User and group sync (SCIM).
- MCP dynamic client registration.
- Audit export in OCSF to object storage (BAP has a SIEM exporter in CEF).

**Decided against**
- A default rule that lets every signed-in user reach every resource.

## Policy from the repository, and working without a control plane

Raised by the owner on 2026-12-28 while the hosted control plane was down. Not designed. A repository is
writable by developers and agents, so it may carry policy but never be trusted for it. Options, smallest first:

1. A tighten-only file in the repository: extra `forbid` rules on top of the machine's policy. No signing, no
   server. Suggested first.
2. Signed policy from git: CI signs, the machine checks a key pinned at setup, with an expiry.
3. Solo mode: one person, their own policy file, labelled guardrails rather than enforcement.

**CI signing (option 2) parked (2026-12-28):** the control plane stays the only policy source. Build it only if a
customer needs disconnected or air-gapped machines.
- For: policy changes work with the control plane down; policy is reviewed in pull requests.
- Against: whoever controls the CI job controls every machine; kill switch and revocation wait for the next fetch;
  a bundle is signed for one machine and taken only from the enrolled server, so both would change; second-person
  approval, central audit, gateway grants and cloud access still need a control plane.
- The CI key must be its own, not the release key.

## Hook records show as UNCLASSIFIED

Status: hook records fixed 2026-12-28 (they name the tool and call; reports read their verdict). Tests not run.

Left:
- Held calls show as PENDING and stay so after a person says no; approval state changes are not listed as actions.
- In audit mode a shell command can appear twice: the shadow record names the tool before the command.
- Two calls of one tool with no file argument, within 20 seconds, count as one action.

## Ready now

No new infrastructure, admin rights, accounts or spend. From `PENDWORK.md` and the ticket files.
Checked against the code on 2026-12-27 and still open: NEW-15, NEW-43 (events are kept in memory),
NEW-61. Not re-checked: NEW-14, NEW-17, NEW-25, NEW-41 item 6, NEW-64, identity and grants, sandbox, the audit
and hookless items.

**Approvals and refusals**
- Tighten: agents can edit CI workflows with no approval (NEW-41 item 6): built-in list written, not yet verified on
  an installed build. BAP's own source and the scripts CI runs need the company list (not built;
  `docs/superpowers/plans/2026-12-28-sensitive-paths.md`, Part 2). A non-`mcp__` tool with a `command`
  argument is judged as a command (left from item 5).
  **Sensitive paths parked (2026-12-28):** built-in list committed (d3919f02). Left: the live check on an installed
  build, then Part 2.
- **Idea (2026-12-28): reason before run.** Enterprises that allow a command but ask "why" afterwards (for example
  `sha256sum`) can ask first. Levels: allow; run with a reason (no approver, reviewed later); approve (someone
  else); never (no way to ask). Only administrator-listed commands can be requested; every attempt is logged.
  Not designed. Limits:
  - BAP sees agent commands and commands run through it, not what a person types in their own terminal. Covering
    that needs AppLocker or WDAC to block and BAP to run after the grant; endpoint privilege tools (CyberArk EPM,
    BeyondTrust; not checked) do versions of this. Separate product decision.
  - A name rule is weak: `Get-FileHash` or a script does the same as `sha256sum`.
  - Arguments matter (`certutil -hashfile` against `-urlcache`); the default policy now blocks any `certutil`
    (`bap-edge/policy.cedar`), so it needs rules on arguments.
  - Signed program exceptions exist (program, arguments, owner, reason, expiry); a reason from the person asking
    was not found. Suggested first step: agents only.
  - **People in `bapsh` (parked 2026-12-28):** a signed-in person works in `bapsh`, so BAP can ask the reason and
    record the command. Needs an interactive prompt (today `-c` only), a human identity (the caller defaults to
    `agent`) and rules for people. Voluntary first: run it there, give the reason once, and security matches its
    alerts to the record. Making it required needs Windows to block the tools everywhere else.
- Test and build approval for other languages; list every action of a command in its receipt (NEW-64; approvals
  per session are already counted by `bapedge zsp stats`).

**Identity and grants**
- Subagent delegation through token exchange; CAEP push; status lists that outlive a restart (ADR-012).
- Bind a subagent's parent proof to its public key; shared DPoP replay cache for several gateways
  ([SPIFFE](../jira-spiffe.md)).
- Strict SPIFFE characters for the remaining ID kinds; signed bundle sequence and `ETag`.

**Dashboard and records**
- One place to edit grant rules (NEW-61).
- Events tab, check-in state and sync gaps (NEW-25, NEW-43).

**Sandbox**
- Fail or continue when a revocation check fails; write a receipt of what was enforced; process and memory
  limits; clean up access entries left by a killed Windows launcher; policy for MCP tools with real effects.

**Housekeeping**
- One state directory per machine and separate test state (NEW-14); retire the old session reviewer
  (NEW-15); slow first command (NEW-17); `bapcontrolplane stop` kills without letting
  requests finish (at once on Windows, after 200 ms elsewhere).
- Finish the whole-repository audit: gateway, broker and hooks.
- Hookless agent protection ([design](DESIGN_HOOKLESS_AGENT_PROTECTION.md); check what is built).

## Needs a decision

- A workstation has its own role before asking for anything (NEW-56); prove Claude, Copilot and Codex
  sessions (NEW-57); approval and enforcement on by default (NEW-58); publisher signature condition (NEW-62).
- SPIRE entries required by default and later phases (ADR-014, ADR-015).

## Blocked, or needs something we do not have

| Item | Needs |
|---|---|
| KMS or HSM signing keys | Cloud account |
| X.509-SVID and Workload API socket | Design; retiring old tokens needs old installs gone (NEW-26) |
| Run the Linux and macOS paths; `spiffe_envoy_demo.py` after role changes (NEW-63, NEW-39) | Those machines; Docker |
| Native Layer 1 hooks in four of five clients (NEW-19, NEW-27) | Installed clients |
| Rebuild the installed `bapedge` and confirm NEW-23 | A person at the machine |
| Re-run the Performance workflow; rotate the old admin token; check user-level Claude settings | A person |
| Render keeps switches and machine list across restarts | Paid storage |
