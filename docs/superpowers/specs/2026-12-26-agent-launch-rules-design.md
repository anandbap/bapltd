# Agent launch rules: deny by default

Status: approved 2026-12-26. Built: accepted forms, the add step, changed-file marking, environment rules, the runtime split, the approvals page and a local scan. Not built: fleet-wide collection of scan results.

## Rule
A program gets an agent identity only if it is started in one of the forms below, with an environment BAP
builds. Everything else is refused, and the refusal lists the accepted forms. An accepted form still needs
an administrator's approval.

## Accepted forms
| Kind | Exact command | Allowed before the script |
|---|---|---|
| PowerShell | `powershell -NoProfile -File <script.ps1> [args]` (or `pwsh`) | `-NoProfile` (required), `-NonInteractive`, `-NoLogo`, `-ExecutionPolicy <value>` |
| Python | `python -I <script.py> [args]` | `-I` (required) |
| Node | `node <script.js\|.mjs\|.cjs> [args]` | nothing |

- The script path is absolute, the file exists, and it has the listed extension.
- Shells, other interpreters (Ruby, Perl, Java, Deno, Bun), links to them and copies of them are refused.
- A native program is machine code (PE, ELF or Mach-O). Batch files and `#!` scripts are refused.
- Arguments after the script are passed to the script.

## Environment
The child environment is built from a list, not inherited.

1. **Passed:** what the program needs to run: `PATH`, home, temp, locale, system folder variables and
   `BAP_IDENTITY_ADDR`.
2. **Never passed:** variables that change what code runs, such as `NODE_OPTIONS`, `NODE_PATH`, `PYTHON*`,
   `LD_*`, `DYLD_*`, or an inherited `PSModulePath` (PowerShell gets its default).
3. **Anything else, secrets included:** passed only if the approval names the variable. The administrator
   sees the names. Values stay on the machine and are never sent to the control plane or logged.

The sandbox already works this way (`capability.EnvValues`), but it always drops secret-looking names.
Reuse it, adding the names from the approval.

## How an agent gets secrets
1. **Preferred: it has none.** For what BAP protects, the agent uses its identity to get a short grant and
   presents it. There is nothing long-lived to hand over.
2. **For a third-party key BAP does not broker** (a model provider key, for example): set it as usual and
   name it in the approval. The approved script can then read and use it, so approving the name is trusting
   the script with that key.
3. A key held outside the agent and added to its requests by the gateway would be stronger. It is not part
   of this change.

## Native programs: an administrator adds them first
Claude Code and Codex can be native binaries, and a renamed shell is a native program too. So a program that
is not a script in an accepted form can never file a request. It has an identity only if an administrator
added it beforehand.

1. On the machine, `bapedge identity fingerprint <path>` prints the file's SHA-256. It refuses shells and
   interpreters.
2. On `/agents`, **Add a program**: name, fingerprint, role and how long (1, 3, 6, 9 or 12 months). The
   entry is stored like any approval, with the same expiry, block and audit.
3. At registration the identity service says whether it saw a script or a program. The control plane files a
   request only for a script. A service that does not say (an older one) is treated as "program".

An update to the program changes its hash, so it must be added again. Agents that update themselves will
need this after each update. Native programs already approved keep working until their approval ends.

Considered and rejected: letting only supported agents ask (the name can be faked), and leaving requests as
they are.

## Limits
- An approved script can run whatever it reads or imports. Approval is still a code review.
- `PATH` is passed, so a program the script starts by name is not covered.
- **The service must check the environment itself.** Any local program may register a child it started
  (`/v1/start` only checks that it is the caller's child), so building the list in `bapedge` is not enough.
  The identity service reads the process's environment and refuses the variables in rule 2. Linux reads
  `/proc/<pid>/environ`; Windows and macOS need platform code. Where it cannot read them, it refuses.

## Effect on users
Agents started in any other form are refused and need a new approval. Test scripts, demos and docs that
start agents must change.

## Changed files
A changed file has a new hash, so it is refused. If an earlier approval or block names the same file and
role, the refusal and the new request say it changed. A changed native program files nothing; it is added
again. The path comes from the laptop, so it labels a request and never grants anything.

## Later parts

**Scripts and interpreters.** A script is approved by its own hash, its interpreter's hash apart. Approving a
script request also trusts that interpreter build, for every approved script, while some live approval lists
it. A new build files one request. An interpreter alone grants nothing.

**Variables.** Launchers take `--env NAME` or `BAP_PASS_ENV`. The approval lists the names; a launch with more
is refused and, for a script, files a second request that leaves the first approval in place. A block stops the
file however it is launched. Sandbox wrappers and federated workloads are checked only for the never-passed
variables.

**Approvals page.** Records are per file, not per laptop: needs decision, approved, expiring and blocked views,
grouped by role, with search, bulk actions and 50 per page. It filters in the browser.

**Scan.** `bapedge identity scan <dir>...` lists launch files; an administrator pastes the result on `/agents`
and chooses. Collecting it from laptops through discovery would send file paths, which discovery does not do
today; that needs a decision.
