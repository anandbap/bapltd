# ADR-012: Standards-based grants that any gateway can enforce

Date: December 5, 2026

Status: **Accepted. Phases 1 to 4 are implemented** for control-plane grants
(see [Implementation](#implementation)). The edge task grant and ADR-008's
`bap.grant.v1` keep their formats for now. This ADR keeps ADR-008's enforcement
semantics: one audience, the resource owns consumption, idempotency and receipts.

Amended by [ADR-013](ADR-013-Agent-Instance-Identity.md): `cnf.jkt` is now the agent
**instance** key, not the workstation key, and grants without an instance are refused.
`act.sub` is the instance ID; the workstation it runs on is `urn:bap:claims.host`.
The agent JWT-SVID described below was not built.

The Problem, Decision and Migration sections below are the proposal as accepted.
Where the implementation differs, [Implementation](#implementation) says so.

## Problem

A grant is a policy decision that a gateway enforces. Today there are three grant
formats, and none of them can be checked by a gateway that doesn't run BAP code.

| Format | Where | What is non-standard |
|---|---|---|
| Control-plane grant | [authz/grants.go](../../bap-controlplane/internal/authz/grants.go) | JWT-shaped, but signed with **HS256 using one shared secret**. To check a grant offline, a gateway needs that secret ([main.go:209](../../bap-gateway/main.go:209)), which also lets it **mint** grants. No `kid`, so the key can't be rotated. `aud` is always `bap-edge-broker`, whatever the target. There are about 30 custom claims: `action`, `resource`, `scopes`, `constraints`, `use_budgets`, `presenter_key`, `lineage`, `authority_epoch` and more. |
| Presenter proof | [authz/presenter.go](../../bap-controlplane/internal/authz/presenter.go) | A home-grown DPoP: `bap.presenter.v1.` plus base64url JSON plus an Ed25519 signature, in a custom header (`X-BAP-Presenter-Proof`), with a custom length-prefixed request digest. |
| Edge task grant | [zsp_engine.go:465](../../bap-edge/internal/authz/zsp_engine.go:465) | An HMAC over fields joined by `\|`. Values that contain `\|` can make two different grants produce the same signature input. |
| Managed grant (ADR-008) | [workloadproto](../../bap-controlplane/pkg/workloadproto/proto.go) | A custom signed-JSON envelope (`bap.grant.v1`). The crypto is sound (Ed25519, typed messages), but no gateway can read it. |

Other problems:
- `/.well-known/jwks.json` publishes only symmetric (`oct`) keys with no key
  material, so nobody can use it to verify anything.
- Single use and revocation live in the control plane's memory. A restart changes
  the "authority epoch" and invalidates every grant at once.
- Each gateway has to call BAP's own `/api/v1/grants/consume` endpoint.

The result: Envoy, Kong, Apigee, AWS API Gateway, Cloudflare and MCP servers
can't enforce a BAP grant without BAP's gateway sitting in front of them.

## Decision

Issue grants as **OAuth 2.0 access tokens**, bound to the agent's key. Describe
fine-grained permissions in a standard structure. Use standard protocols for
introspection, revocation and the decision call. Every BAP-specific rule goes in a
single registered `authorization_details` type, never in custom top-level claims.

### The standards

| Need | Standard | Maturity (Dec 2026) |
|---|---|---|
| Grant format | **JWT access token profile, RFC 9068** (`typ: at+jwt`) | RFC |
| Signing and keys | JWS with **EdDSA or ES256** and a `kid`. JWKS (RFC 7517) published at `jwks_uri` | RFC |
| Issuer discovery | **Authorization Server Metadata, RFC 8414** | RFC |
| Gateway discovery | **Protected Resource Metadata, RFC 9728**. MCP servers must publish it under the MCP authorization spec | RFC |
| Audience | **Resource Indicators, RFC 8707**: one grant names one gateway or resource | RFC |
| Issuing a grant for an agent acting for a person | **Token Exchange, RFC 8693**. `subject_token` is the person's session; `actor_token` is the agent's workload identity; the issued token carries the `act` claim | RFC |
| What the grant allows | **Rich Authorization Requests, RFC 9396** (`authorization_details`) | RFC |
| Proof that the presenter holds the key | **DPoP, RFC 9449** (`cnf.jkt` in the grant, a `DPoP` proof on each request) | RFC |
| Request-body binding, for writes | **HTTP Message Signatures, RFC 9421**, plus **Content-Digest, RFC 9530** | RFC |
| Agent identity | **SPIFFE SVID**, which BAP already uses. Later, **WIMSE WIT/WPT**. Client authentication with **private_key_jwt, RFC 7523** | SPIFFE stable; WIMSE drafts |
| Online check and burn | **Token Introspection, RFC 7662** | RFC |
| Offline revocation | **Token Status List** (`status` claim) | In the RFC Editor queue |
| Push revocation | **OpenID Shared Signals, CAEP** (session-revoked, token-claims-change) | Final |
| Gateway-to-PDP decision call | **OpenID AuthZEN Authorization API 1.0** | Final (Jan 2026) |
| Propagation to internal services | **OAuth Transaction Tokens** | WG draft, IESG target Dec 2026: later phase |

Agent-specific OAuth drafts (on-behalf-of, agent grants, identity chaining
profiles) are individual or early drafts. **Do not build on them yet.** RFC 8693's
`act` claim already expresses "agent acting for user", and those drafts are
converging on it.

### The grant

```jsonc
// JWS header
{ "typ": "at+jwt", "alg": "EdDSA", "kid": "bap-2026-12-a" }
// claims
{
  "iss": "https://cp.example.com",
  "aud": "https://gw.example.com",            // RFC 8707: one resource server
  "sub": "user:alice@corp.com",                // the person the work is for
  "client_id": "spiffe://corp.com/agent/claude-code",
  "act": { "sub": "spiffe://corp.com/agent/claude-code/inst/7f3a",
           "act": { "sub": "spiffe://corp.com/agent/claude-code" } }, // RFC 8693 delegation chain
  "jti": "g-01JF...",
  "iat": 1796000000, "nbf": 1796000000, "exp": 1796000300,
  "scope": "financial.read",                   // coarse; what off-the-shelf gateways check
  "cnf": { "jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" }, // RFC 9449
  "authorization_details": [{                  // RFC 9396; the fine-grained grant
    "type": "https://bap.dev/grant/operation/v1",
    "actions": ["financial.records.read"],
    "locations": ["https://gw.example.com/api/v1/financial-records"],
    "datatypes": ["ledger/2026"],
    "max_uses": 1,
    "constraints": { "tenant": "corp-org", "body_digest_required": true },
    "policy": { "version": "sha256:...", "decision_id": "dec-..." }
  }],
  "sid": "sess-...",                           // session, for CAEP session-revoked
  "status": { "status_list": { "idx": 4711, "uri": "https://cp.example.com/status/1" } }
}
```

Where today's fields go:

| Today | Becomes |
|---|---|
| HS256 with a shared secret | EdDSA/ES256 with `kid`. Gateways get public keys from JWKS and **can no longer mint grants** |
| `aud: bap-edge-broker` | `aud` = the gateway or resource it is for (RFC 8707) |
| `sub` / `agent_id` / `spiffe_id` / `instance_id` | `sub` = the person; `client_id` and `act.sub` = the agent and instance SVIDs |
| `presenter_key` + `X-BAP-Presenter-Proof` | `cnf.jkt` + a `DPoP` header (RFC 9449). DPoP covers method, URL, `ath` (hash of the grant), `jti` and `iat` |
| custom `request_digest` | `Content-Digest` + an HTTP Message Signature (RFC 9421) over `@method @target-uri content-digest authorization`. Required only where `body_digest_required` is set (writes) |
| `scopes` / `action` / `resource` / `constraints` / `use_budgets` | `scope` (coarse) + `authorization_details` (exact) |
| `parent_grant_id` / `root_grant_id` / `lineage` / `depth` | nested `act` + a narrower token issued by token exchange. The full lineage stays in the audit log, not in the token |
| `user_email`, `groups`, `department`, `binary_hash`, `env_profile`... | Removed from the grant. These are policy inputs. The PDP uses them when it issues the grant; the gateway doesn't need them |
| `authority_epoch` revocation | key rotation (`kid`) + status list + CAEP. A control-plane restart no longer kills every grant |
| `POST /api/v1/grants/consume` | RFC 7662 introspection (online), extended with use counting (see below) |

### Three ways a gateway can enforce it

1. **Off-the-shelf gateway (Envoy `jwt_authn`, Kong, Apigee, AWS JWT authorizer).**
   Gets keys from `jwks_uri` and checks signature, `iss`, `aud`, `exp` and
   `scope`. Where the gateway supports DPoP, it also checks DPoP. This works
   without any BAP code, but it enforces only the coarse `scope`.
2. **Standards-aware gateway (BAP gateway, or any RFC 9396/9449 implementation).**
   Also checks DPoP and every `authorization_details` entry against the request,
   and the status list for revocation. Works offline.
3. **Decision-calling gateway.** For checks that need live state (`max_uses`,
   budgets, approvals), the gateway calls either RFC 7662 introspection (which
   returns `active` plus the remaining uses) or an **AuthZEN** evaluation:
   `subject` = act chain, `action` = operation, `resource` = target,
   `context` = grant `jti` and body digest. The PDP answers `decision: true|false`.

Per ADR-008, **the resource owns consumption.** A gateway that sits in front of a
resource with its own database counts uses itself. A gateway that can't do that
calls introspection. Either way, replay protection comes from the DPoP `jti`,
cached until the proof's `iat` window expires.

### Issuing a grant

```
POST /oauth2/token
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<user session token>      subject_token_type=urn:ietf:params:oauth:token-type:jwt
actor_token=<agent JWT-SVID>            actor_token_type=urn:ietf:params:oauth:token-type:jwt
resource=https://gw.example.com
authorization_details=[{"type":"https://bap.dev/grant/operation/v1",...}]
DPoP: <proof with the agent's key>
```

The control plane runs Cedar policy over subject, actor, details and context. If
policy needs a person to approve (ZSP), the token endpoint answers
`authorization_pending` plus the request id, the same pattern as the RFC 8628
device flow. The edge polls until the human approves. A sub-agent asks for a
narrower token through the same exchange, with the parent's token as
`subject_token`. The issuer refuses anything that isn't a subset, which is the
same attenuation rule `VerifyAttenuation` enforces today.

`sts.go` already accepts RFC 8693 requests. This turns it into the only way to
get a grant.

### Grant rules: which agent may be given what

An administrator can limit grants by agent type (the instance's `definition`). A rule is
(agent type, action, resource); `*` is allowed for type and action, and a resource may end in `*`.
Rules only narrow: the host registration's `permitted_scopes` still apply. They are checked wherever
an instance gains authority: token exchange, `/api/v1/instances/grants` and delegation to a
subagent.

- Not enforced (the default): nothing changes.
- Enforced: a grant must name its action and resource and a rule must allow them. An agent type no
  rule names gets nothing. Turning enforcement on revokes every instance grant already issued, and
  removing a rule revokes the grants of the agent types it covered. Every grant the control plane
  issues belongs to an instance, so enforcement governs all agents that use it.

Set them on the Admin screen (**Agent grant rules**) or with
`POST /api/v1/admin/policy/settings`. They are stored with the policy settings and each change is
audited.

Limit: the agent type is declared by the process that registers the instance, and the control plane
does not attest it. Rules stop an honest or misconfigured agent from exceeding its role; they do not
stop code that deliberately registers under a listed type.

## What isn't standard, and how we contain it

- **Use counting (`max_uses`) and budgets.** No standard covers these. They live
  only in our registered `authorization_details` type, and only standards-aware
  gateways or the introspection call enforce them. An off-the-shelf gateway can
  only enforce `scope`, so a grant whose limits only a BAP-aware gateway can check
  must be issued with an `aud` that names only such a gateway.
- **Body binding.** DPoP doesn't cover the request body. RFC 9421 does, but few
  off-the-shelf gateways verify it. As above: grants that require it are issued
  only for audiences that enforce it.
- **Edge task grants (local shell).** These never reach a gateway. They can stay
  internal, but they should move to the same JWS format (`aud` =
  `urn:bap:edge:<host>`) to get rid of the `|`-joined HMAC.

## Migration

| Phase | Work | Breaks |
|---|---|---|
| 1 | Asymmetric signing key with `kid`; publish real JWKS and RFC 8414 metadata. Keep issuing the current claims, signed with EdDSA. Gateway verifies through JWKS; stop sharing `BAP_SECRET_KEY` with gateways | Old HS256 grants are accepted for one release |
| 2 | Add `typ: at+jwt`, a real `aud` (RFC 8707), `client_id`, `act`, `scope` and `authorization_details`, next to the old claims | Nothing |
| 3 | DPoP replaces the presenter proof. The edge signs DPoP proofs (this also closes the gap where `bapedge register` can't sign) | Python tests and the gateway move to DPoP |
| 4 | Introspection (RFC 7662) and AuthZEN replace `/grants/consume`; status list and CAEP replace the in-memory revocation and `authority_epoch` | Gateways in consume mode |
| 5 | Remove the old custom claims; move the edge task grant and `bap.grant.v1` to the same format; publish RFC 9728 metadata on the gateway and on MCP servers | Older edges |
| Later | Transaction tokens for calls between internal services; WIMSE once its drafts settle | Nothing |

The proposal said to use maintained libraries such as `go-jose`. Package managers
may only use approved internal mirrors, so no dependency was added. One small
standard-library package (`pkg/jose`) replaces the three hand-rolled JWT parsers
instead. It is checked against the RFC 8037 test vectors.

## Consequences

- Any JWT-capable gateway can enforce the coarse grant with configuration only;
  BAP-aware gateways enforce the full one.
- Gateways hold public keys only, so a compromised gateway can no longer forge
  grants.
- Grants survive a control-plane restart, and revocation becomes explicit.
- Tokens get smaller and leak less: emails, groups and binary hashes stop
  travelling to every gateway.
- Cost: a key-management story (rotation, HSM or KMS for the issuer key), a
  status-list endpoint, and moving tests and SDKs off the custom proof format.

## Implementation

What was built, December 2026.

### Issuer (control plane)

- **Key.** One Ed25519 issuer key, derived as HMAC-SHA256(`BAP_SECRET_KEY`,
  `"bap.grant-issuer.v1"`), so every replica signs with the same key. The `kid` is
  the key's RFC 7638 thumbprint. Rotating `BAP_SECRET_KEY` rotates the key. There
  is no KMS or HSM yet.
- **Discovery.** `/.well-known/jwks.json` publishes the real public key (OKP).
  `/.well-known/oauth-authorization-server` (RFC 8414) and
  `/.well-known/authzen-configuration` are published too.
- **Issuer URL.** `BAP_ISSUER_URL`, else `RENDER_EXTERNAL_URL`, else
  `http(s)://localhost:<port>`. Set it wherever clients reach the control plane by
  another name: the `iss` claim, the status list URIs and the token endpoint's DPoP
  `htu` are all built from it.
- **Default audience.** `urn:bap:gateway`, or `BAP_GRANT_AUDIENCE`. A token-exchange
  `resource` parameter (RFC 8707) names another audience. A delegated grant
  inherits its parent's audience.
- **Format.** Grants are RFC 9068 access tokens (`typ: at+jwt`, EdDSA). See
  [The grant as issued](#the-grant-as-issued).
- **Issuing.** `POST /oauth2/token` with RFC 8693 token exchange. `subject_token`
  is the workstation enrollment credential, plus exactly one
  `authorization_details` entry and a DPoP proof. The proof must be signed by the
  key of a live agent instance of that workstation (registered at
  `/api/v1/instances/register`), with `htu` = `<issuer>/oauth2/token`. Each proof
  is accepted once. The grant is bound to that key and names the instance in
  `urn:bap:claims.instance` and as `act.sub`; the workstation is
  `urn:bap:claims.host`. The
  workstation key itself gets no grant, here or at `/api/v1/grants/acquire`.
  `actor_token`, `authorization_pending` and a Cedar decision at issuance are not
  implemented: what may be granted is limited by the scopes registered for the
  workstation.
- **Using and checking.** `POST /oauth2/introspect` (RFC 7662) needs the gateway
  or admin token. With `bap_use=true` and `bap_dpop`, `bap_htm`, `bap_htu`,
  `bap_action`, `bap_resource`, `bap_session_id` and `bap_request_digest`, it
  re-verifies the presenter, matches the operation and spends one use. An inactive
  token returns `{"active": false, "bap_reason": "..."}`.
  `POST /access/v1/evaluation` is the AuthZEN 1.0 equivalent: `subject.id` must be
  the agent, and `context.use=true` spends a use.
- **Revocation.** A Token Status List (`statuslist+jwt`, 1 bit per grant, zlib,
  LSB first) at `/oauth2/status/<authority_epoch>`. Each grant's `status` claim
  points into it.
- **Removed.** `POST /api/v1/grants/consume`. HS256 execution grants are refused.
  HS256 *workstation credentials* are still accepted, at the control plane only,
  so existing enrollments can still authenticate. They have no proof key, though,
  so their grants carry no `cnf.jkt` and **every gateway refuses them**. Each
  workstation must run `bapedge login` (or `bapedge register`) once with this
  release to enroll a proof key before it can use a gateway.

### The grant as issued

It differs from the proposal's example in these ways:

- The `authorization_details` type is `urn:bap:operation:v1`. The operation is
  `actions` (one) plus `identifier` (the resource). Limits are under `limits`
  (`max_uses`). The wire format retains `max_amount` for compatibility. Under B02,
  the issuer refuses positive values because transaction amounts are unchecked.
  `resource_limits`, `use_budgets`, `policy_version`
  and `caveats` are optional fields of the same entry.
- `sub` is the user the agent works for, when one is known. `act.sub` is the
  agent's SPIFFE ID, and delegation adds nested `act`. Without a user, `sub` is the
  agent.
- The BAP context is **not** removed. It moved into one namespaced private claim,
  `urn:bap:claims` (RFC 7519 §4.2): app and instance, authority epoch, user email,
  groups, department, lineage. Audit and the control plane still use it. Gateways
  ignore it, and it no longer collides with registered claim names.
- `nbf` equals `iat`. `client_id` is the agent ID. `scope` carries the coarse
  scopes.

### Gateway

- Verifies with the issuer's JWKS (`--issuer-jwks` file or URL, default
  `<controlplane>/.well-known/jwks.json`) and checks `iss` (`--issuer`, default
  from the control plane's metadata), `aud` (`--audience`, default
  `urn:bap:gateway`), `exp`, `nbf` and `typ`. It refuses workstation credentials
  and grants with no `cnf.jkt`. `--secret` now only signs brokered downstream
  credentials.
- Accepts only `Authorization: DPoP <grant>` with a DPoP proof for the request's
  method and URL (`--public-url` sets the scheme and host behind a proxy). It
  keeps a replay cache of proof `jti`s.
- A request with a body, or with `X-BAP-Target-URL` (egress), also needs
  `Content-Digest` (sha-256) and an RFC 9421 signature (label `sig1`, `ed25519`)
  by the same key. The signature covers `@method`, `@target-uri`, `authorization`,
  `content-digest` and the destination header.
- **Central mode** (`--consume`) spends each use through introspection. **Offline
  mode** checks the status list, cached for its `ttl` and fetched again for an
  index past the cached list's end. It counts uses in a local ledger, and it
  refuses grants with limits, because only the issuer can count those across
  gateways.
- Publishes RFC 9728 metadata at `/.well-known/oauth-protected-resource`.
- Strips `Authorization`, `DPoP` and the signature headers before forwarding to a
  protected backend.

### Edge

- `bapedge login` and `bapedge register` create the workstation proof key,
  `proof_key.json` in the state directory, owner-only, on first use, and enroll
  its public half. A sign-in approved by a person binds the key the client sent.
  A later sign-in without a key keeps the old one.
- `proof_key.json` is BAP authority material: the hooks and the broker refuse
  agent access to it, like `pepper.key`.
- `bapedge grant present --method M --url U [--body-file F] [--header "Name: v"]`
  reads a grant on stdin and prints the presentation headers as JSON.
  `--no-token` prints a token-endpoint DPoP proof. `bapedge grant key` prints the
  `jkt`. Agents and the Python SDK (`BAPSession.present_grant`) present grants
  this way and never hold the key.

### Not done yet

- CAEP push revocation.
- Status lists that outlive a control-plane run. A restart still changes the
  authority epoch. The old list then returns 404 and verifiers fail closed, so
  grants do not survive a restart yet.
- `authorization_pending` at the token endpoint for human approval (ZSP still
  uses its own inbox).
- Delegation through token exchange with the parent grant as `subject_token`.
  `/api/v1/grants/delegate` still issues child grants, now in the standard format.
- Moving the edge task grant and `bap.grant.v1` to JWS.
- A KMS- or HSM-held issuer key, and serving more than one key during rotation.
- Transaction tokens and WIMSE.

### Code and tests

- `bap-controlplane/pkg/jose` covers JWS, JWK and thumbprints, DPoP, RFC 9421 and
  RFC 9530, and the grant claim types. Identical copies live in
  `bap-gateway/internal/jose` and `bap-edge/internal/jose`, because those are
  separate modules and the control-plane image builds only its own.
  `tests/test_jose_copies_match.py` fails if the copies drift.
- `tests/test_standard_grants_e2e.py` runs a real control plane and gateway. The
  test acts as a generic client: it obtains a grant by token exchange and verifies
  it using only the RFC 8414 metadata and the JWKS. It shows the gateway refusing
  another audience, bearer use, a missing, replayed or foreign-key proof, a
  revoked grant (also checked in the status list) and a tampered grant.
- Go unit tests: `pkg/jose` (RFC 8037 vectors, pinned message-signature vector),
  `internal/api/oauth_test.go`, `bap-gateway/grant_standard_test.go`, and
  `bap-edge/internal/proofkey`.
