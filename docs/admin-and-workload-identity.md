# Named administrators, tenants and SPIRE

## Administrators sign in with your identity provider

Set `BAP_OIDC_ISSUER_URL`, `BAP_OIDC_CLIENT_ID` (and `BAP_OIDC_CLIENT_SECRET`), add the redirect URI
`<issuer>/admin/callback` to the app, and set one or both:

- `BAP_ADMIN_GROUPS`: comma-separated groups that may change things.
- `BAP_VIEWER_GROUPS`: groups that may only read the dashboard and lists. Not the
  SaaS and STS token lists, which hold live credentials. A viewer sees
  prompts and replies only in their own sessions.

Then open `<issuer>/admin/signin`. A sign-in lasts an hour, so removing someone from a group takes
effect within the hour. Each change an administrator makes is written to the audit trail with their
email. From another machine the control plane also needs `--allow-remote-admin`, as with the token.

The admin token still works, for scripts and for when the identity provider is down. It names nobody;
keep it in a safe and rotate it.

**Upgrading:** workloads that already exchange a federated SVID for grants are now held to your grant
rules, and can be revoked like any other instance.

**With only Google or GitHub**, name administrators by address: `BAP_ADMIN_EMAILS=you@example.com`. Open
`<control plane>/admin/signin`. The provider's client settings and callback addresses are those of machine
enrollment. Changes are recorded under that address. With a company provider the list is ignored:
use `BAP_ADMIN_GROUPS`. Keep the admin token set, as the emergency key.

## What the dashboard shows

`/v3` shows each role only its own pages. Signed out: a sign-in notice and the demo. Viewer: activity,
agents, discovery and events. Administrator: all of those plus STS tokens, admin and approvals. The
server decides what data each may read, whatever the page shows.

## A new install starts strict

The first production start with `--initialize-authority`, on a machine with no saved policy settings,
enforces grant rules and requires agent approval. No grant is issued until you have added a rule and
approved the agent on `<control plane>/agents`. Existing installs, `-mode dev` and
`BAP_EPHEMERAL_AUTHORITY` hosts are unchanged.

## Tenants

There is no tenant inside one control plane. Run one deployment per tenant, each with its own
database, `BAP_SECRET_KEY`, keys, `BAP_ISSUER_URL` and `BAP_TRUST_DOMAIN`. They then share nothing.

## SPIRE: attested instances

A workload on an enrolled host can show a SPIRE JWT-SVID while registering its instance, and the
instance is marked `attested` (ADR-014, option A). A gateway can require that with `--min-assurance`.

- `BAP_FEDERATED_SPIFFE_BUNDLES`: the SPIRE trust bundles, as `{"<trust domain>": <JWKS>}`.
  The identities in it that you list in `BAP_SPIFFE_GRANT_IDS` can also exchange their SVIDs for
  grants, within your grant rules.
- `BAP_SPIRE_AGENTS`: which SPIRE identity may register which agent, as
  `{"spiffe://<td>/ns/x/sa/y": "<agent definition>"}`.
- The registration request carries it as `spire_jwt_svid`; its audience is the control plane's issuer.

### With a SPIRE agent beside BAP

Set `SPIFFE_ENDPOINT_SOCKET=unix:///...` (only `unix:` sockets; not Windows named pipes).
`BAP_SPIRE=off` ignores it.

- **Control plane:** reads the trust bundles from the agent every 30 seconds, so a SPIRE key
  rotation needs no restart. If SPIRE stops answering, the last keys are trusted for one hour.
  It needs a SPIRE registration entry of its own.
- **Who may get grants:** `BAP_SPIFFE_GRANT_IDS`, a comma-separated list of SPIFFE IDs. It is
  required, whether the trust bundle comes from the socket or from `BAP_FEDERATED_SPIFFE_BUNDLES`.
  Attestation is limited by `BAP_SPIRE_AGENTS`, as above.
- **What a federated grant covers:** one action on one identifier, both named in
  `authorization_details`; neither may be `*`. The form's `scope` is ignored. The control plane needs
  a database (`--durable`).
- **One key per SVID:** the exchange has a JWT-SVID stay with the first key that shows it, so a stolen
  copy gets nothing. SPIRE caches a JWT-SVID per audience, so a restarted workload or a second replica
  with a new key must ask for one with an extra audience of its own (the control plane's issuer plus
  a random one), or wait for SPIRE to rotate it.

- **Approval:** a listed workload's first exchange is refused and files a request, named by its SPIFFE
  ID. An admin approves it on the `/agents` page, for 1 to 12 months. There is no switch.

**Upgrading:** list your federated workloads in `BAP_SPIFFE_GRANT_IDS`, and have them name an action
and an identifier, before you deploy this version. Then approve each one after its first attempt.
- **Edge:** `bapedge agent`, `bapedge identity run` and `bapedge run claude` send the launcher's own JWT-SVID, so the
  instance is `attested`. SPIRE attests the launcher process, so write its selectors for the user,
  pod or `bapedge` binary that launches. Subagents and `--workload` matches stay `process`.
- **It fails closed:** with the variable set, an agent is not started if SPIRE gives no identity,
  or if the control plane refuses it.

**Upgrading:** a host that already sets `SPIFFE_ENDPOINT_SOCKET` for something else now needs a
matching `BAP_SPIRE_AGENTS` entry, or `BAP_SPIRE=off`.

A JWT-SVID is not bound to a key, so it is accepted once; `bapedge` asks for a new one at each
launch. Someone who steals one before it is used gets the attested instance instead.

## `bapedge run claude`

It registers an instance for Claude itself, which you can see under agents and revoke. Claude's tool
calls and hook receipts are still labels, not proven identity, and its shells cannot use the
instance: `bapedge identity run` and `bapedge agent` cannot be started from inside it. If no instance
can be registered, Claude is not started.

## `bapedge mysessions` (this machine's sessions)

Opens a one-time link, good for one minute, to a read-only page of this machine's sessions: actions and
outcomes, never prompts or replies. No identity provider is needed. It works only while the identity
service is running (`bapedge identity serve`); it does not start one, and the control plane refuses
the workstation credential alone. Where agents need approval, approve it once.

It proves the machine, not the person: another program running as you can run it too, which is why
prompts stay hidden. An open page lasts 15 minutes, and closes sooner if the machine or its owner is
blocked. Stopping the identity service does not close it.

## My history (every person, their own sessions)

`<control plane>/my`, or `bapedge history --mine`. A person signs in and sees their own sessions, with
prompts and replies where capture was on. It is read-only and lasts 15 minutes. No group or role is needed, and the workstation's credential does not open it.

Which sign-ins it offers follows what is configured: the company provider (`BAP_OIDC_ISSUER_URL`,
with `<issuer>/admin/callback` registered), Google and GitHub (the same client settings and callback
addresses as machine enrollment). Sessions are matched by email, so sign in with the address your
machine was enrolled with. When a company provider is configured it is the only one offered, so that a
personal account cannot outlive the company one. Each session opened is recorded in the audit log.

The company provider must control or verify email addresses, since BAP matches people by them. For
Microsoft Entra, use your single-tenant issuer.
