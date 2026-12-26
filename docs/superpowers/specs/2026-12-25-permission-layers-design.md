# Permission layers checked in one place (NEW-59)

Status: the database gap below is fixed and the control plane tests pass. The shared function is built and its tests pass.

## Why

The five permission layers of ADR-016 are checked by hand in each place that gives an agent
authority. A place can miss one, and a refusal does not say which layer made it. These layers are not
the "Layer 1 to 5" defence layers on the dashboard.

## What each path checks today

Found by reading the code, not by running it. "n/a" means the layer has nothing to check there.

| Path | Kill switch | Permitted scopes | Grant rules | Role still trusted | Delegation |
|---|---|---|---|---|---|
| Grant for an agent instance | yes | yes | yes | yes | n/a |
| Token exchange, enrolled host | yes | yes | yes | yes | n/a |
| Token exchange, federated workload | yes | all (`*`) | yes | yes | n/a |
| Delegation to a subagent | yes | parent's | yes | yes | yes |
| Workstation grant (no instance) | yes | yes | n/a | n/a | if a parent is named |
| Database certificate | yes | yes | yes | **no** | n/a |
| Open database session, rechecked | yes | yes | yes | **no** | n/a |
| SVID | yes | n/a | n/a | yes | n/a |

The task grant (layer 4) is what these paths issue; where a parent grant is presented, its validity is
part of the delegation column. MCP sign-in uses its own access rules and is not part of this.

## The gap

Database certificates and open database sessions do not recheck the role. Blocking a role, or an
approval expiring, does not stop them while a grant rule still names the agent type. Revoking the
instance does. ADR-016 says role conditions are rechecked at every grant and SVID.

**This is the one change to what is allowed**, and it ships first, as its own commit: both paths refuse
when the role is no longer trusted. Test: block the role, then the certificate and the session check
both refuse.

## Approaches

| Approach | Trade-off |
|---|---|
| **One function the paths call (chosen)** | One list of layers; each path keeps its own replies. |
| A wrapper around the HTTP handlers | The session recheck is not a handler, and the inputs differ by path. |
| Only log the layer at each existing check | Cheapest, but a path can still miss a layer. |

## Design

- One function in `internal/api` takes what the path has (host, instance, action, resource, and
  whether grant rules must be enforced) and returns the refusing layer and reason, or nothing.
- It asks the layers in this order: kill switch, role trust, grant rules (including "rules must be
  enforced" first), permitted scopes. This keeps which refusal wins. Delegation is labelled where its
  proofs are checked.
- It writes no audit event. The caller records the refusal with the layer name. The session recheck runs
  often, so auditing inside would flood the log.
- The scope check inside `authz/grants.go` stays as a backstop.

Kept as they are: the database paths refuse when grant rules are not enforced; a role-trust refusal
replaces a grant-rule reason; unknown federated roles still file a request; status codes and refusal
texts.

## Tests

One table test per path, refusing at each layer that applies and asserting the layer name. Existing
refusal tests pass unedited, apart from the database change.
