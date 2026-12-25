# Named administrators, tenants and SPIRE

## Administrators sign in with your identity provider

Set `BAP_OIDC_ISSUER_URL`, `BAP_OIDC_CLIENT_ID` (and `BAP_OIDC_CLIENT_SECRET`), add the redirect URI
`<issuer>/admin/callback` to the app, and set one or both:

- `BAP_ADMIN_GROUPS`: comma-separated groups that may change things.
- `BAP_VIEWER_GROUPS`: groups that may only read the dashboard and lists. Not the
  SaaS and STS token lists, which hold live credentials.

Then open `<issuer>/admin/signin`. A sign-in lasts an hour, so removing someone from a group takes
effect within the hour. Each change an administrator makes is written to the audit trail with their
email. From another machine the control plane also needs `--allow-remote-admin`, as with the token.

The admin token still works, for scripts and for when the identity provider is down. It names nobody;
keep it in a safe and rotate it.

**Upgrading:** workloads that already exchange a federated SVID for grants are now held to your grant
rules, and can be revoked like any other instance.

## Tenants

There is no tenant inside one control plane. Run one deployment per tenant, each with its own
database, `BAP_SECRET_KEY`, keys, `BAP_ISSUER_URL` and `BAP_TRUST_DOMAIN`. They then share nothing.

## SPIRE: attested instances

A workload on an enrolled host can show a SPIRE JWT-SVID while registering its instance, and the
instance is marked `attested` (ADR-014, option A). A gateway can require that with `--min-assurance`.

- `BAP_FEDERATED_SPIFFE_BUNDLES`: the SPIRE trust bundles, as `{"<trust domain>": <JWKS>}`.
  A trust domain listed here can also exchange its SVIDs for grants, within your grant rules.
- `BAP_SPIRE_AGENTS`: which SPIRE identity may register which agent, as
  `{"spiffe://<td>/ns/x/sa/y": "<agent definition>"}`.
- The registration request carries it as `spire_jwt_svid`; its audience is the control plane's issuer.

A JWT-SVID is not bound to a key, so it is accepted once. The SPIRE agent caches the JWT-SVIDs it
hands out, so a second instance asking with the same audience can get the same one, and is refused,
until the agent renews it (about half its lifetime). Someone who steals one before it is used
gets the attested instance instead. Bundles are read once and not refreshed: a SPIRE key rotation
needs a restart. The edge client does not send SVIDs yet. Tested with a stand-in key, not a real
SPIRE server.
