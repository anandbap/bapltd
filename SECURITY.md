# Security policy

BAP is pre-1.0 security software. Please report vulnerabilities privately; do not open a public issue.

- Report to the maintainers through GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability").
- Include the version or commit, what you did, what you expected, and what happened.
- We aim to acknowledge a report within 5 working days.

## What is in scope

A way for an agent or process to use a grant, key or identity that is not its own; to reach a protected resource without a grant; to alter policy files or audit records undetected; or to escape the broker sandbox.

## Known limits (not vulnerabilities)

These are documented in [docs/IDENTITY_BASELINE_2026-12-05.md](docs/IDENTITY_BASELINE_2026-12-05.md):

- Assurance is `process`, not `isolated`: a hostile process running as the same OS user can read another process's memory.
- Agents launched without `bapedge identity run` still use the legacy workstation key.
- Instance state is held in memory and is lost when the control plane restarts.
- The Linux process-binding code is built but has not been tested on a real Linux host.
