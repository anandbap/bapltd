# Program exceptions

An organization may need one of its own programs to run without a person approving each time. An
administrator records an exception for that exact file. It is not a general allow list.

## Exception
`id`, `program` (file name), `sha256` of the file, `args` (optional leading arguments), `owner`,
`reason`, `expires_at` (at most one year). Set by an administrator in the control plane, delivered
only in the signed policy bundle as `program_exceptions`, omitted when empty.

## What it lifts
Only the approval asked for by `approve-interpreters-and-unknown-exec` on a `cli:<name>:exec` action.

It applies only when all of these hold:
- one plain command (no pipes, chains, redirects or variables);
- the program is named by its full path, and that file has the recorded SHA-256 and file name;
- the arguments start with `args`, none looks like a credential path, and none points outside the workspace;
- the program file is outside the workspace (a copy inside it could load files the agent planted beside it,
  so scripts kept in a repository cannot be excepted);
- BAP judges the command line only: what the running program does is not checked;
- it is not an interpreter, shell or launcher, and not on the command deny list;
- nothing else in the command needs approval or is denied.

Anything else falls back to the normal rules. Each use is a single-use permit recorded as
`program_exception` with the exception id.

## Not included
Publisher signatures, folder rules, programs found through `PATH`, scripts run through an interpreter.

## Rollout
An older `bapedge` or hook copy does not know the new signed line, so it rejects the bundle and fails
closed. Update every machine before adding the first exception.
