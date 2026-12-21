# ADR-016: One IAM model for every identity

Date: December 20, 2026

Status: **Proposed.** Built so far: agent sessions use the `role/<name>/session/<random>` ID,
every ID is kept inside the SPIFFE character set, and roles are created by an admin with their
trust conditions. BAP is not live, so old IDs get no
aliases. While `approve_agents` is off, the role in an ID is what the caller asked for, not
what an admin assigned.

Would replace the ID shapes of ADR-013 and phases 3, 4 and 6 of
[ADR-015](ADR-015-Identity-Following-SPIRE.md). The process pinning and ending rules of
ADR-015 phases 1 and 2 stay, and are what make a session trustworthy.

## Rule

Machines, people, agents and subagents follow one pattern: **a principal proves what it is,
assumes a role the control plane allows it, and gets a short-lived session.** Permissions
hang on roles, never on names or IDs.

## IDs

`spiffeid` builds nine shapes today. Under this model there are these, plus the CA:

| Kind | ID | Like IAM |
|---|---|---|
| Person | `spiffe://<td>/user/<id>` | IAM user or federated identity |
| Machine | `spiffe://<td>/host/<key fingerprint>` | Roles Anywhere: a certificate outside the cloud |
| Role | `spiffe://<td>/role/<name>` | Role ARN |
| Session | `spiffe://<td>/role/<name>/session/<random>` | Assumed-role session |

A session records its machine, person (source identity), parent session, assurance level
and key. These are attributes, not parts of the ID, so a rename or a new login changes no
ID.

## Who assumes what

| Actor | Proves | Assumes | Session ends |
|---|---|---|---|
| Person | Enterprise sign-in or one-time code | A user role from their groups | When the credential expires |
| Machine | Its enrolled key, TPM-held when available | A workstation role, like an instance profile | When the credential expires |
| Agent | A pinned process on an enrolled machine | An agent role | When the process exits |
| Subagent | Its parent session's key, and its own process | A role the parent may pass | With the process; revoked with the parent |
| Fleet workload | SPIRE evidence (ADR-014) | A workload role | When the credential expires |
| In-tool subagent | Nothing: it shares the parent's process | None; a label on the parent's records | |
| Hook session | A session ID the caller states | Its client's role at assurance `label` | With the tool session |

A role's trust policy says who may assume it. Its conditions and how far each one is proven
are in ADR-015, "roles a process assumes".

## Permissions

A call is allowed only if every layer allows it. An explicit deny wins.

| IAM layer | BAP today |
|---|---|
| Service control policy | Signed policy bundle, Cedar invariants, kill switch |
| Permissions boundary | The machine registration's permitted scopes, and the person's |
| Role permission policy | Grant rules by `agent_type` (off unless `grant_rules.enforce`) |
| Session policy | The task grant |
| Role chaining | Delegation: a child never exceeds its parent |

Default deny at the role layer needs `grant_rules.enforce` on.

## Where this stops matching IAM

- IAM checks signed facts. Which code is running is reported by the identity service.
- A program under the same user can use the machine credential and report what it likes.
  Only a separate account for the identity service closes that.
- IAM does not know about processes. BAP keeps one key per process.

## Moving over

1. **Roles (built).** An admin creates a role before anything can ask for it: a name, which
   workstations may ask, and optionally the parent role it must run under
   (`/api/v1/admin/agent-roles`, or the `/agents` page). Grant rules give the name its
   permissions. A request no role allows is refused and not recorded. An approval then says one
   code fingerprint may use one role. A block beats an approval, and role conditions are
   rechecked at every grant and SVID, for the instance and every instance above it. So blocking
   a parent also stops its subagents, and deleting a role removes its approvals. All of this
   needs `approve_agents`. Not built: a publisher condition (the identity service does not send
   a signature).
2. **One place for permissions.** Evaluate the five layers in one function, and log which
   layer refused.
3. **New IDs (agent sessions done).** Change `spiffeid`, the only builder; no aliases. The
   workstation and principal shapes are also built by the installed edge binary, so they
   change only together with it.
4. **Machines and people.** Derive the machine ID from the enrolled key and assign its role.
5. **Claude, Copilot, Codex.** Start them through the identity service, so their sessions
   are proven and not labels.
6. **Turn on the defaults.**

## SPIFFE standard

- **IDs.** Lowercase trust domain; path of letters, digits, `.`, `-`, `_`; no
  percent-encoding, empty, `.` or `..` segments; at most 2048 bytes. A value outside that is
  rewritten with a digest.
- **JWT-SVID.** The default, ES256, is allowed. The optional EdDSA and ML-DSA-65 signatures
  are not in the standard's algorithm list, so standard SPIFFE libraries may refuse them.
- **Not checked:** X.509-SVIDs and the trust bundle format.

## Decisions needed

| Decision | Recommendation |
|---|---|
| Require a role for an identity (`approve_agents`) by default? | Yes, after step 5 |
| Enforce role permissions by default? | Yes, at the same time |
| Keep roles until removed, instead of at most 30 days? | Yes; only sessions expire |
