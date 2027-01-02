# Changelog

One entry for each minor version. Taken from the git history.

## Unreleased

- With handoff on, `git add`, `git commit` and scripts in the project now run. BAP does not read a script before it runs.
- A plain `git push` now raises an approval request. A force push is run by a person.
- `git reset`, `git stash`, `git clean` and `git commit --amend` are run by a person.
- A change to Git hooks or Git config now needs approval.
- An agent can read your terminal panel without approval. It still cannot type into it without one.
- Programs can have their own identity, and a gateway can decide each of their requests.
- The console shows whether a call used an enterprise or a local identity. **Setup → Trusted places** sets the folders.

## 2.0.0 (Release 1: one product)

- A refused step now reads as "a person needs to run this", and the agent carries on with its other work.
  It is still blocked and recorded the same way.
- The packages are marked Beta. Product links point to the real repository.
- One console. The older console pages are gone, and `/write-approvals` opens the inbox.
- Setup is in the console: call limits, tasks, gateways, MCP servers, approved agents and APIs. A file
  or variable still wins until you bring its settings into the console.
- Add an API in four steps, from an OpenAPI file or typed actions.
- One inbox for everything that waits. Set `BAP_TEAMS_WEBHOOK_URL` for a Teams message with a link.
- Policy history, with restore. A restore keeps the freeze.
- A gateway with no `--apis` file now asks the control plane for its APIs and MCP servers. Save each
  secret on the gateway with `bapgateway secret set NAME`. **Upgrade the control plane before the
  gateways:** an old control plane refuses the new report.

## 1.16.6

Includes 1.16.0 to 1.16.6.

- Agent launches are refused unless approved. Script agents must be approved again after the upgrade.
- Passkey approval, Realm and Enclave layers, and the new v4 console.
- SIEM delivery, a verifiable audit export and a health page.
- Security backlog fixes B01 to B23. Built with Go 1.27.5.

## 1.15

- Agent instance identity, SPIRE support and sign-in for MCP clients.
- Several control-plane nodes can share one PostgreSQL database.
- Time-limited access, grant rules and per-session approval for connector tools.

## 1.14

- No separate notes were kept for this version.

## 1.13

- Signed policy sync that resists replay and rollback.
- Routine read-only commands are granted together.
- Local keys, policy pins and prompts are sealed on each machine.
- Agents cannot turn on developer override.
