# Sensitive paths: ask before an agent changes CI files

Date: 2026-12-28. Status: proposed. Closes NEW-41 item 6.

## Why

An agent can edit `.github/workflows` with no approval. A changed workflow runs as soon as it is pushed to a pull
request, before review of the merge, and can read secrets stored for the whole repository. From reading the code;
not reproduced by a test.

## Goal

- An agent's change to a sensitive file needs a person. For file edits: once per file per session. For shell
  writes: every command (see below).
- Administrators can add their own sensitive paths.
- The change can still be made after approval: agents keep helping maintain these files.

Not a goal: stopping a script that a person has already approved from changing these files, or replacing GitHub's
own protections.

## Approaches

1. **GitHub settings only** (protected environments, required review). No code, but GitHub only, and only if set
   up. Kept as a companion step, not the answer.
2. **Built-in list with approval.** Small. Covers what every repository shares.
3. **Built-in list plus a signed company list.** Chosen: approach 2, then this on top, in two deliveries.

## Which files

Built in (workspace-relative, any letter case):

- `.github/workflows/` and `.github/actions/`
- `CODEOWNERS`, `.github/CODEOWNERS`, `docs/CODEOWNERS`

Scripts that CI runs are as sensitive as the workflows: `ci.yml` runs `scripts/build_wheel.py` in the publish job.
They differ per repository, so they belong in the company list.

Built-in paths match **at any depth, on the absolute path**, so a workspace opened on a parent folder, or inside
`.github`, is covered.

**Protected wins.** A file BAP already refuses (instruction files, `policy.cedar`, `.bap`, `.claude`, BAP
binaries) stays refused, even inside a listed folder. The protected check runs first. Both checks run before the
branch for clients that send no invocation ID (`native_invocation.go:142`).

## How it decides

The obvious way, an approval rule with `resource_match` on the path, does not work: the native path refuses such a
rule outright, in-workspace targets all become `workspace://current`, and the automatic 25-use edit grant already
covers them.

Instead:

1. A change to a sensitive file is its own action, `fs:sensitive:write`. The default policy has no allow rule
   that matches it, and ordinary edit grants (`fs:file:write`, `fs:write`) do not cover it. Add an approve-tier
   rule marked `no_auto_approve`, and enforce "never step-up approved" in code too, so a replaced local policy
   cannot drop it.
2. Its resource names the file: `repofile://<workspace-relative path, lower case>`. Three code changes make this
   work: `effectiveZSPResource` passes it through; `InBoundary` counts it as inside the workspace; and
   `resourceMatchesGrant` compares it **exactly** (today it falls back to a prefix match, so `ci.yml` would cover
   `ci.yml.bak`).
3. "Sensitive" is judged by the file, for any tool that is not a read, including ones that resolve to `tool:<name>`
   today (`create`, `str_replace`, `delete`). Paths are normalised the way `IsProtectedTarget` does it (links,
   wildcards, NTFS spellings). Moving, deleting or copying over a parent folder counts (`mv .github x`).
4. For a file edit, `zsp approve <id>` gives a rule for this session and this one file; `--once` gives a single
   change. This is a new, third kind of session rule, beside commands and tools. `effectsRememberable` refuses
   `no_auto_approve` actions, so the file rule has its own check, used both when approving and when issuing a
   grant from the rule. It keeps the denied, high-risk and workspace-boundary refusals.
5. The approval text names the file and says that later edits to it in this session will not be asked again, so
   the person is approving the file, not a particular change.

**Shell writes.** A file edit carries no command, so handoff does not apply to it: it raises an approval request.
A shell write is different:

- **Handoff on** (the default): the command goes to a person to run. No request is raised.
- **Handoff off:** the broker raises a request that covers that command once. It never becomes a file rule.
- `bapsh` lets the write through only for files the command's own checks named. A file that appears only after
  expansion, or after a `cd` in the script, is refused by name. Session file rules cover file edits only.

Every place that screens protected targets screens sensitive ones: the hook path, the broker, `bapsh` and its
redirects, the PowerShell review, and the MCP server. `cchook` is a separate module: it asks `bapedge` and keeps
no copy of the list; if it cannot get an answer, the write is not allowed. Audit mode records `shadow_deny` and
lets the change through.

## Company list

- The control plane stores up to 50 entries. Each is a workspace-relative file, or a folder ending in `/`. No
  wildcards, absolute paths or `..`.
- Delivered in the signed bundle as `sensitive_paths`, the same way as program exceptions: signed only when not
  empty, in the same position on both sides.
- The list only adds to the built-in one. Removing an entry loosens, so it is admin-only and recorded.
- **Entries apply to every repository on the machine**, because the policy is per machine. Name narrow paths: for
  this repository, `scripts/build_wheel.py` and `bap-edge/internal/authz/`, not `scripts/`.
- **Unreadable policy must not mean an empty list.** Program exceptions return nothing when signed state is
  expired or does not verify, which is safe for them and unsafe here. On an enrolled machine in that state,
  writes are refused.
- The dashboard gets a small list with add and remove.
- An edge older than this cannot verify a bundle that has a non-empty list and fails closed. Update edges before
  adding the first entry.

## Delivery

1. Built-in list and file approvals (edge only).
2. Company list (control plane, signed field, edge, dashboard).

## Tests

- An ordinary edit grant does not cover `ci.yml`.
- Approving `ci.yml` does not cover `release.yml` or `ci.yml.bak`, and ends with the session.
- A protected file inside a listed folder is still refused, with no approval request.
- `mv .github x`, a redirect, and a path with different case or a link are caught.
- Step-up auto-approve does not grant `fs:sensitive:write`.
- A bundle with a changed list fails verification; an empty list leaves today's signature unchanged.
- A shell write approved with `--once` (handoff off) succeeds from broker through `bapsh`.
- An expired signed policy does not drop company paths.
- A workflow in a nested repository, and a write from a client with no invocation ID, are caught.

## Known gaps

- Code that runs can change these files. That includes scripts a person approved **and builds and tests that need
  no approval** (`go test`, `go build`, `cargo test` and the others allowed by default): an agent can write a test
  that rewrites a workflow and run it.
- A connector tool approved by name can write any file.
- Git commands that rewrite files (`checkout`, `merge`, `apply`) are not screened by path.
- Not checked yet: how `apply_patch` reports its targets. It is the first task in the plan; if its targets cannot
  be read, it is refused or needs approval, never allowed.

## Companion step on GitHub

Move every secret stored for the whole repository that a release or publish job needs (`PYPI_API_TOKEN`,
`BAP_ROOT_CA_CERT`, and any others listed there) into a protected environment limited to the right branch or tag,
and require review for changes under `.github/`.
