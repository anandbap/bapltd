# How to check the December 15 work

Built and unit tested. **Not yet tried against Claude, real GitHub or a real deployment.**

## 1. Check it now (about a minute, no setup, no keys)

Each command runs one feature's tests. `PASS` or `ok` means it works as described. Run them from the repository root in PowerShell.

**Cedar decides what an agent may be granted.** A `forbid` written by an admin beats an allow rule.

```powershell
go test -C bap-controlplane ./internal/api -count=1 -v -run TestGrantCedarForbidOverridesARule
```

**A subagent cannot get more by calling itself something else.** An `intern` agent spawns a child named `finance` and is refused payroll.

```powershell
go test -C bap-controlplane ./internal/api -count=1 -v -run TestASubagentCannotNameItselfIntoAnotherTypesAccess
```

**An agent cannot escape by orphaning a process.** This starts real processes on your machine and cleans them up.

```powershell
go test -C bap-edge ./internal/identityd -count=1 -v -run TestDetachedProcessKeepsItsInstance
```

**Grants can be signed with ML-DSA-65, and the gateway accepts them.**

```powershell
go test -C bap-gateway . -count=1 -v -run TestGatewayVerifiesAnMLDSAGrant
```

**GitHub calls go through with a token the agent never sees.** Uses a fake GitHub.

```powershell
go test -C bap-gateway . -count=1 -v -run TestGitHubEgress
```

If one fails, paste me the output.

## 2. Settings for when you run it for real

Everything new is off until you turn it on, except the subagent check (part of grant rules), the orphan protection (Windows) and the two speedups.

| Feature | How to turn it on |
|---|---|
| Your own Cedar policies on grants | `POST /api/v1/admin/policy/settings` as admin, body below. Grant rules must be enforced |
| Post-quantum grants | `BAP_GRANT_SIG=ML-DSA-65` on the control plane. Upgrade gateways first |
| GitHub egress | `BAP_GITHUB_TOKEN_FILE=<path to a file holding the token>` and `BAP_APPROVED_TENANTS=<your GitHub user or org>` on the gateway |

Example Cedar body. Agents of type `claude-code` may read orders, except private ones:

```json
{
  "grant_rules": {
    "enforce": true,
    "rules": [{"agent_type": "claude-code", "action": "HTTP:GET", "resource": "/orders/*", "months": 1}],
    "cedar": "forbid(principal, action, resource) when { context.resource like \"/orders/private/*\" };"
  }
}
```

A policy can test `context.agent_type`, `context.action` (lower case), `context.resource`, `context.assurance`, `context.subagent`, `context.depth` and `context.now` (unix seconds). Each rule in the list lasts the `months` it was saved with (1, 3, 6, 9 or 12); your own `permit` policies do not expire by themselves. Leaving `cedar` out of an update keeps the current policies; `""` removes them.

For GitHub, use a fine-grained token limited to one throwaway repository. An agent then calls the gateway at `/api/v1/egress/proxy` with its grant and `X-BAP-Target-URL: https://api.github.com/repos/<owner>/<repo>/...`. Only `/repos/...` paths are forwarded.

## 3. Known limits

- **Not everything is post-quantum.** Available and off by default: grants plus the revocation list (`BAP_GRANT_SIG`) and workstation credentials (`BAP_WORKSTATION_SIG`). Still classical: policy bundle signatures, workstation and agent proof keys, the workload issuer, the database login CA. The audit chain is hashed and not signed at all. TLS in front of a host like Render is that host's choice. See `docs/security/pqc-implementation-plan.md`.
- **Editing Cedar policies revokes all live agent grants**, and a policy that errors at runtime (say, a typo in `context.resorce`) refuses every grant until it is fixed.
- **Orphan protection is Windows only** for now.
- **GitHub egress** carries REST calls. `git push` does not go through it, and forking, transferring or generating repositories is refused.
- **Scaling:** several control planes can share one PostgreSQL database (`BAP_DB_URL` with `-durable`, `BAP_STATE_DIR`, and the same `BAP_POLICY_SIGNING_SEED` on every node), but writes share one lock, so adding nodes adds little grant throughput.
