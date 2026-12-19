# Validating BAP Grants in Envoy Using Standard Protocols

BAP grants are **RFC 9068** JWT access tokens (`typ: at+jwt`) signed by `bap-controlplane` and bound to the agent's key via **RFC 9449 DPoP** (`cnf.jkt`).

This example shows the two-layer split:

1. **Zero custom code (`envoy.filters.http.jwt_authn`)** in [envoy.yaml](envoy.yaml):
   - Fetches public keys from `bap-controlplane` `/.well-known/jwks.json`.
   - Extracts the token from `Authorization: DPoP <jwt>`.
   - Verifies the JWT signature, `iss`, `aud`, `exp`, and `nbf`.
   - Forwards the verified claims JSON in `x-bap-grant-payload`.

2. **Tiny ~170-line `ext_authz` verifier (`dpop_verifier.go`)**:
   - Uses **only the Go standard library** (zero BAP imports).
   - Verifies the `DPoP` header proof (`EdDSA` or `ES256`) against `cnf.jkt`, `htm`, `htu`, `ath`, `iat`, and `jti` replay.
   - Injects `x-bap-agent` and `x-bap-grant-id` for the upstream backend.

> **Why this matters:** Without any plugin, Envoy's built-in `jwt_authn` already validates the grant's signature, issuer, audience, and expiry via JWKS. Adding a small standard-RFC DPoP verifier adds sender-constrained key binding (`cnf.jkt`) so a stolen token cannot be replayed.

## Single-Command Demo

Run everything end-to-end (builds `bapcontrolplane` + `dpop_verifier.go`, starts Envoy via `envoy` / `docker` / `podman`, enrolls an agent, and walks through 7 allow/deny steps):

```sh
python scripts/envoy_standard_demo.py
```

## Run Manually

1. Start `bapcontrolplane` on `:8080` and your backend on `:8090`.
2. Start the DPoP verifier:
   ```sh
   go run ./envoy/standard_protocol/dpop_verifier.go
   ```
3. Run Envoy with `envoy/standard_protocol/envoy.yaml` listening on `:10000`.
