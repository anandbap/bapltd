# Build of the five reach items (user: "impl all 5", 2026-12-24)

Rules: new features are off by default. No new Go modules. Vet, test and `git add` after each item.
Leave an item out rather than ship it partly. The user commits, pushes and runs the cluster test.

1. Single use: refuse JWT-shaped subject tokens that do not verify; a signed grant spends its own use
   budget; request `max_uses` can only lower. Then per-node plan tasks 2-4 (sign-in state helper is
   reused by item 2).
2. Front door: one issuing function (kill switch, instance usable, grant rules, mint, RecordGrant,
   recordAgentCall) used by workstation, federated and OAuth paths. Read the MCP authorization spec.
   Code+PKCE S256, exact redirect, `resource` required; authorize/callback run outside the lock and
   write nothing; signed self-contained code burned with recordProof; client metadata fetch hardened
   and allowlisted; consent page; bearer only for opted-in resources; no refresh tokens.
3. Compose quick start (control plane, gateway, Keycloak, sample MCP server), extend python-agent SDK,
   smoke test in cluster-test workflow (add bap-gateway paths).
4. One seed per purpose from files or Vault (net/http), loaded at startup; derived keys stay default.
5. Admin OIDC with admin/viewer groups; tenants as one Server + database per hostname; SPIRE per ADR-014.
