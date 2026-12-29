# ADR-018: Cloud access through token trust

Date: December 28, 2026

Status: **Proposed.** Design approved 2026-12-28; accepted once the real AWS test passes. Read-only S3 is built
for the AWS CLI only (`cloud exec` runs nothing else, so it cannot start other programs unchecked), and the
gateway signs S3 requests with its own code, not the AWS library. Plan: [read-only S3](../superpowers/plans/2026-12-28-aws-s3-read.md). Setup and test:
[CLOUD_ACCESS.md](../CLOUD_ACCESS.md).

## Why

An agent that needs AWS, Azure or Google Cloud today uses whatever keys are on the machine. BAP cannot give it
narrower access. The stand-in exchange that looked like it could now refuses.

## Goal

A cloud account trusts BAP as a token issuer. The BAP gateway trades a short BAP token for the cloud's temporary
credentials and makes the calls itself. No cloud key is stored, and the agent never holds one.

Not goals: SaaS access (GitHub, Slack), storing anyone's credentials, replacing cloud IAM. The cloud role still
decides what the credentials can do.

## Decided (2026-12-28)

| Question | Decision |
|---|---|
| May BAP publish its issuer on the internet? | Yes: the discovery document and public keys only |
| Who holds the cloud credentials? | The BAP gateway only |
| Which cloud first? | AWS |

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
- Grants are signed with EdDSA or ML-DSA-65, which AWS does not accept.
- JWT-SVIDs (`internal/svid`) use ES256 but carry no `iss`. The signing code can be reused, not the token. A
  separate key also keeps a cloud from accepting an SVID issued without the `cloud.token` rule.
- The gateway's protected APIs (`bap-gateway/apis.go`) already map method and path to an action, refuse anything
  unmatched and add the backend's credential. AWS needs the same, with request signing in place of a bearer token.
- The gateway has no AWS request signing, and there is no local proxy that lets a cloud SDK present a grant.

## Approaches

| | What happens | Outcome |
|---|---|---|
| A. Token to the machine | A local helper trades the token; the agent's process gets temporary credentials | Rejected: the agent would hold credentials |
| B. Gateway calls the cloud | The gateway trades the token and forwards each call | **Chosen.** Much larger; each service is added one by one |
| C. Broker stored keys | BAP keeps cloud keys and hands them out | Rejected: BAP becomes the thing worth stealing |

## Design

1. **Issuer**, `<BAP public URL>/cloud`: its own discovery document, JWKS and ES256 key. Only those two paths
   are public. Grant verifiers never accept its tokens.
2. **Token**: `sub` = the role ID `spiffe://<td>/role/<name>` (ADR-016), `aud` = `sts.amazonaws.com`, lifetime
   5 minutes, plus `jti` and `iat`. The control plane issues it to the gateway only, for a valid agent grant.
3. **Permission**: `cloud.token` for the AWS role (`aws://123456789012/role/build-reader`), plus the call's own
   action and resource, for example `aws.s3.read` on `aws://123456789012/s3/reports`. Cloud access works only
   with `grant_rules.enforce` on, so both need explicit rules.
4. **Gateway**: calls `sts:AssumeRoleWithWebIdentity`, keeps the credentials in memory only, one set per BAP
   session, with the session ID as `RoleSessionName` so CloudTrail shows it.
5. **Request path**: `bapedge identity cloud exec -- <command>` runs the command with its S3 endpoint set to a
   local proxy and placeholder keys. The proxy attaches the agent's grant and proof. The gateway drops the placeholder signature, decides, signs with
   the real credentials (its own Signature Version 4 code, checked against AWS's example) and forwards.
6. **Local proxy**: listens on loopback for one command only, and serves only callers with that run's random
   key ID.
7. **First service: S3, read only.** List objects and get object. The gateway refuses every other method, path
   or query parameter.

## Limits

- Removing a rule or revoking stops the next call, because the gateway checks every one.
- A compromised gateway or BAP signing key opens every cloud role that trusts BAP.
- All cloud traffic of agents passes through the gateway.
- Other AWS keys on the machine still work outside BAP. Removing them is part of setting this up.
- One cloud role per agent role name: IAM cannot tell two sessions of a role apart.

## To verify while building

- That the AWS SDKs and CLI use path-style S3 addresses against the local proxy.
- S3 object keys need their own path rules; the protected APIs' rules refuse encoded characters.

## Done when

An agent with no AWS keys on the machine lists and reads one bucket its rule allows, is refused another bucket
and a delete, and is refused on its next call after the rule is removed. This needs a real AWS account.
