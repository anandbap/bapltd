# ADR-018: Cloud access through token trust

Date: December 28, 2026

Status: **Proposed.** Nothing is built.

## Why

An agent that needs AWS, Azure or Google Cloud today uses whatever keys are on the machine. BAP cannot give it
narrower access. The stand-in exchange that looked like it could now refuses.

## Goal

A cloud account trusts BAP as a token issuer. BAP signs a short token for one agent role, and the cloud trades it
for its own temporary credentials. No cloud key is stored anywhere.

Not goals: SaaS access (GitHub, Slack), storing anyone's credentials, replacing cloud IAM. The cloud role still
decides what the credentials can do.

## What the clouds need

| | AWS | Azure | Google Cloud |
|---|---|---|---|
| Issuer | Public `https` URL, no port, serving `/.well-known/openid-configuration` | Matches `iss` exactly | Issuer URL, or uploaded keys |
| Signature | RS256/384/512 or ES256/384/512 | Not checked | Not checked |
| Subject | Condition in the role's trust policy | Exact match, no wildcards, 20 trusts per app | Attribute mapping and condition |
| Audience | The client ID set on the provider | `api://AzureADTokenExchange` | Not checked |

Sources: [AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html),
[Azure](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-create-trust),
[Google Cloud](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-other-providers).

## What BAP has and lacks

- It publishes OAuth metadata and a JWKS, but no OpenID discovery document.
- Grants are signed with EdDSA or ML-DSA-65. AWS accepts neither, so a grant cannot be reused as a cloud token.
- A grant's subject can name one session. Azure needs a subject that stays the same.
- JWT-SVIDs (`internal/svid`) are signed with ES256 by default, which AWS accepts, but they carry no `iss`
  claim. The signing code can be reused; the token and issuer cannot as they are. A separate key also keeps a
  cloud from accepting an SVID that was issued without the `cloud.token` rule.

## Approaches

| | What happens | For | Against |
|---|---|---|---|
| A. Token to the machine | BAP signs; a local helper (AWS `credential_process` and its equivalents) trades it at the cloud | Small; cloud SDKs and CLIs work unchanged | The agent's process receives the temporary cloud credentials |
| B. Gateway calls the cloud | The gateway trades the token and proxies each call | The agent never holds cloud credentials | Request signing and every cloud API's shape; SDKs must be redirected; large |
| C. Broker stored keys | BAP keeps cloud keys and hands them out | Works without trust setup | BAP becomes the thing worth stealing |

**Recommended: A**, AWS first. Move to B only for a specific service where the agent must not hold credentials.
C is rejected.

## Design (approach A)

1. **A separate issuer**, `<BAP public URL>/cloud`, with its own discovery document, JWKS and ES256 key. Grant
   verifiers never accept its tokens, and clouds never trust grant keys.
2. **Token**: `sub` = the role ID `spiffe://<td>/role/<name>` (ADR-016), `aud` = the cloud's value, lifetime
   5 minutes, plus `jti` and `iat`. The session, person and machine go in the audit record, not the subject.
3. **Permission**: action `cloud.token`, resource naming the cloud role, for example
   `aws://123456789012/role/build-reader`. An explicit rule is required even when `grant_rules.enforce` is off.
4. **Checks**: the same identity, revocation and kill switch checks as a grant. Every issue and refusal is audited.
5. **Helper**: `bapedge identity cloud --provider aws --role <arn>` prints what `credential_process` expects.

## Limits

- Revoking in BAP stops new tokens. Cloud credentials already issued work until they expire.
- A compromised BAP signing key opens every cloud role that trusts it.
- AWS and Azure must be able to fetch the discovery document and keys, so those two paths must be public.
- One role per agent role name: all sessions of that role look alike to the cloud.

## Decisions needed

| Decision | Recommendation |
|---|---|
| Is a public `/cloud` endpoint acceptable? | Yes, serving only the discovery document and public keys |
| Approach A or B? | A |
| Which cloud first? | AWS |

## Done when

An agent with no AWS keys on the machine lists one bucket its role allows, is refused another, and gets no new
credentials after its rule is removed. This needs a real AWS account.
