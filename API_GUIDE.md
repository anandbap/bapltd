# BAP Control Plane (`bapcontrolplane`) REST API Guide

This document is the complete REST API specification for **`bapcontrolplane`**, the central Bounded Authority Plane governance service.

`bapcontrolplane` hosts JSON APIs and the embedded `/dashboard/` UI. Administrative pre-registration requires administrative authentication. Edge brokers enroll through the configured OTC/identity flow and use signed workstation proof for lifecycle and telemetry reporting.

## Authenticated lifecycle and deployment recovery

The current contract is specified in [session identity and recovery](docs/SESSION_IDENTITY_AND_RECOVERY.md) and [ADR-006](docs/adr/ADR-006-Authenticated-Lifecycle-And-Recovery.md). These requirements supersede anonymous lifecycle examples in older integrations.

- Session start, heartbeat, end, prompt and response writes require `Authorization: Bearer <enrolled-workstation-proof>` and ownership of the session's verified instance. Explicit administrative callers retain operator authority.
- A workstation credential bound to a key (`cnf.jkt`, from an enrollment that sent a public key) is refused with 401 unless the request also proves possession of that key: `X-BAP-Host-Proof: <RFC 9449 proof for this method and URL, with ath over the credential>`, fresh for every request. The same applies where the credential is sent in the body (`session_token`, `subject_token`). `bapedge`, the hook interceptor and the Python SDK add it (`bapedge grant host-proof` signs for a caller that already holds the credential). The revocation list instead answers such a request as anonymous. A credential enrolled without a key has no binding and remains a bearer credential. Upgrade clients before the control plane.
- `POST /api/v1/sessions/resume` reconstructs missing reporting metadata using the same signed owner and stable session ID. It never reopens a closed/revoked session or issues execution grants. Recovered registry records are reporting-only until verified re-enrollment or future authoritative store restoration.
- The heartbeat aliases `/api/v1/instances/heartbeat` and `/api/v1/control/heartbeat` enforce the same identity checks. Missing proof returns 401, ownership mismatch returns 403, and an authenticated missing session returns 404 so the edge can initiate recovery.
- Audit ingestion requires workstation proof, explicit administrative authority, or the ingestion-only gateway collector credential. Activity ingestion requires authenticated session ownership. Enrollment proof is not an execution grant.
- Audit acknowledgements include `server_epoch`, `chain_valid`, and `durable`. The current in-memory audit ledger returns `durable=false`; edge recovery copies must be retained even after successful verification.
- Deploy matching clients and server with a stable `BAP_SECRET_KEY`. If gateway audit collection is used, provision a distinct secret-managed `BAP_TELEMETRY_TOKEN` on both services. Tokens are not URL parameters or process arguments.

---

## 1. Quick Reference: Endpoints Table

| Method | Endpoint | Description | Auth Required |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Service liveness & health check | None |
| `POST` | `/api/v1/agents/pre-register` | Pre-register agent/fleet & mint OTC or fleet token | Administrative credential |
| `POST` | `/api/v1/agents/register` | Edge LTD enrollment, binary attestation & SPIFFE SVID | One-Time Code / Fleet Token |
| `GET` | `/api/v1/agents` | List all registered agents and attestation status | None |
| `POST` | `/api/v1/grants/acquire` | Refused (`403`): grants go only to agent instances (see 3.5) | Attested Agent ID |
| `POST` | `/oauth2/token` | RFC 8693 token exchange for a DPoP-bound grant (see 3.6) | Workstation credential + instance DPoP |
| `POST` | `/oauth2/introspect` | RFC 7662 introspection; spends one use with `bap_use=true` | Admin or Gateway Token |
| `GET` | `/api/v1/policy/bundle` | Get current authoritative Cedar policy & schema | None |
| `POST` | `/api/v1/policy/sync` | Edge LTD policy synchronization & directives | None |
| `POST` | `/api/v1/audit/ingest` | Central ingestion for edge audit logs | Workstation, scoped collector, or administrative credential |
| `GET` | `/api/v1/audit/events` | Inspect central tamper-evident audit chain | None |
| `POST` | `/api/v1/agents/revoke` | Emergency kill-switch revoking a specific agent instance | None |
| `POST` | `/api/v1/apps/revoke` | Emergency kill-switch revoking an entire fleet/app | None |
| `POST` | `/api/v1/instances/heartbeat`| Edge agent instance liveness heartbeat | Enrolled proof and ownership |
| `POST` | `/api/v1/sessions/heartbeat` | Session liveness | Enrolled proof and ownership |
| `POST` | `/api/v1/sessions/start` | Start an agent execution session (Claude Code, Copilot, CLI) | Enrolled proof and ownership |
| `POST` | `/api/v1/sessions/resume` | Recover missing reporting metadata | Enrolled proof and matching instance |
| `POST` | `/api/v1/sessions/prompt` | Submit locally classified mission context; raw prompt optional | Enrolled proof and ownership |
| `POST` | `/api/v1/sessions/end` | Record conclusion or shutdown of an agent session | Enrolled proof and ownership |
| `GET` | `/api/v1/sessions` | List recent agent execution sessions with stats | None |
| `GET` | `/api/v1/sessions/{id}` | Retrieve details and stats for a specific session | None |
| `GET` | `/api/v1/inspector/data` | Unified polling endpoint for Inspector UI | None |
| `POST` | `/api/v1/auth/otc/dev-request` | Auto-mint OTC for local developers (dev mode only) | None (Dev Only, 403 in Prod) |
| `GET` | `/api/v1/auth/oidc/config` | Public OIDC provider configuration & discovery | None |
| `POST` | `/api/v1/auth/oidc/device-code` | Initiate RFC 8628 Device Authorization Flow | None |
| `POST` | `/api/v1/auth/oidc/device-token` | Poll for RFC 8628 device token authorization | Device Code |
| `POST` | `/api/v1/auth/oidc/device-verify` | Verify & approve device session with corporate IdP claims | MFA / Corporate User |
| `POST` | `/api/activity/ingest` | Ingest canonical AgentActivityEvent | None / Edge Client |
| `GET` | `/api/activity/live` | Query currently active agent sessions & status | None / RBAC Redacted |
| `GET` | `/api/activity/summary` | Aggregate workforce KPIs (active agents, governed %, BU active) | None / RBAC Redacted |
| `GET` | `/api/activity/intents` | Intent category distributions & sub-intent drill-downs | None / RBAC Redacted |
| `GET` | `/api/activity/business-units` | Business unit activity counts and risk postures | None / RBAC Redacted |
| `GET` | `/api/activity/topology` | Enterprise activity topology hierarchy tree | None / RBAC Redacted |
| `GET` | `/api/activity/stream` | Real-time Server-Sent Events (SSE) stream of activity events | None / RBAC Redacted |
| `GET` | `/api/activity/deviation` | Evaluate intent-to-action contract & deviation level | None |
| `GET` / `POST` | `/api/activity/categories` | Query or register extensible enterprise work categories (BAP-477) | None / Admin |

---

## 2. Server Startup & HTTPS/TLS Configuration

Compile and start the BAP Control Plane daemon:
```cmd
cd bap-controlplane
go build -o bapcontrolplane.exe ./cmd/server
```

### Lifecycle Commands & Server Startup

`bapcontrolplane` provides full service lifecycle management out of the box:

```cmd
# 1. Initialize environment & admin tokens (.bap-admin-token)
.\bapcontrolplane.exe enable

# 2. Start server in foreground (Development mode):
.\bapcontrolplane.exe start --port 8080 --mode dev --trust-domain bap.internal

# 3. Start server as detached background daemon:
.\bapcontrolplane.exe start --detach --port 8080 --mode dev

# 4. Query live status, active port, uptime, and database metrics:
.\bapcontrolplane.exe status

# 5. Gracefully terminate running control plane:
.\bapcontrolplane.exe stop

# 6. Restart control plane:
.\bapcontrolplane.exe restart --port 8080
```

### Secure HTTPS / TLS (Production Mode with OIDC Federation)
```cmd
# Production mode with Microsoft Entra ID or Okta IdP federation:
.\bapcontrolplane.exe start --port 8443 --mode prod \
  --tls --tls-cert /path/to/cert.pem --tls-key /path/to/key.pem \
  --oidc-provider entra \
  --oidc-issuer https://login.microsoftonline.com/your-tenant-id/v2.0 \
  --oidc-client-id your-entra-client-id \
  --oidc-tenant-id your-tenant-id \
  --oidc-allowed-domains "company.com,subsidiary.com" \
  --trust-domain bap.internal

# In production mode:
# - Self-service OTC endpoint (/api/v1/auth/otc/dev-request) returns HTTP 403 Forbidden.
# - Out-of-band admin pre-registration requires X-BAP-Admin-Token header.
# - Interactive engineers enroll via RFC 8628 OIDC device flow (MFA authenticated).
```

---

## 3. Endpoints Detail

### 3.1. Health Check
Checks if `ltd-service` is healthy and ready.
- **Method**: `GET`
- **Path**: `/api/v1/health`
- **Example Request**:
  ```bash
  curl -s http://localhost:8080/api/v1/health
  ```
- **Example Response** (`200 OK`):
  ```json
  {
    "service": "ltd-service-control-plane",
    "status": "ok"
  }
  ```

---

### 3.2. Pre-Register Agent (Mint One-Time Code)
An **administrator** registers an agent definition (the endpoint requires the administrator token). Generates a short-lived, high-entropy single-use registration code (`LTD-OTC-XXXX-XXXX`). The agent stays `pending_enrollment` until the code is used.
- **Method**: `POST`
- **Path**: `/api/v1/agents/pre-register`
- **Request Body**:
  ```json
  {
    "app_id": "payments-worker",
    "owner_email": "alice@company.internal",
    "agent_name": "BillingReconciler",
    "env_profile": "production",
    "allowed_binary_hashes": [
      "4e75b1590ef4ac3a871ba7ed2075f32d7a4cfbad773e700b583fcb4643d709fb"
    ],
    "permitted_scopes": ["cli:exec", "billing:reconcile"],
    "ttl_minutes": 15
  }
  ```
  *Parameters:*
  - `app_id` (string, required): Application identifier.
  - `agent_name` (string, required): Descriptive name of agent.
  - `owner_email` (string, optional): Owner contact email.
  - `env_profile` (string, optional): `"production"` (strict hash whitelist) or `"development"` (TOFU / flexible). Default: `"development"`.
  - `allowed_binary_hashes` (array of strings, required in prod): Authorized SHA-256 binary checksums.
  - `permitted_scopes` (array of strings, optional): Scopes granted to this agent.
  - `ttl_minutes` (int, optional): Expiry time for the one-time code in minutes (default 15).
- **Example Request**:
  ```bash
  curl -s -X POST http://localhost:8080/api/v1/agents/pre-register \
    -H "Authorization: Bearer $BAP_ADMIN_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{
      "app_id": "payments-worker",
      "owner_email": "alice@company.internal",
      "agent_name": "BillingReconciler",
      "env_profile": "development",
      "permitted_scopes": ["cli:exec", "billing:read"]
    }'
  ```
- **Example Response** (`201 Created`):
  ```json
  {
    "agent_id": "agent-payments-worker-9fa1b402",
    "one_time_code": "LTD-OTC-63523708-33895c03",
    "expires_at": "2026-09-12T10:45:00Z"
  }
  ```

---

### 3.3. Edge Agent Registration & Attestation
Called once by the edge agent to enroll. It consumes and burns the one-time code, validates the executing binary hash against the environment profile, and records host metadata.
- **Method**: `POST`
- **Path**: `/api/v1/agents/register`
- **Request Body**:
  ```json
  {
    "one_time_code": "LTD-OTC-63523708-33895c03",
    "binary_hash": "4e75b1590ef4ac3a871ba7ed2075f32d7a4cfbad773e700b583fcb4643d709fb",
    "hostname": "prod-node-04",
    "os": "windows",
    "arch": "amd64",
    "public_key": ""
  }
  ```
- **Example Request (CLI or curl)**:
  ```bash
  # Using ltd-agent CLI:
  ltd-agent register --server http://localhost:8080 --code LTD-OTC-63523708-33895c03

  # Or using raw curl:
  curl -s -X POST http://localhost:8080/api/v1/agents/register \
    -H "Content-Type: application/json" \
    -d '{
      "one_time_code": "LTD-OTC-63523708-33895c03",
      "binary_hash": "4e75b1590ef4ac3a871ba7ed2075f32d7a4cfbad773e700b583fcb4643d709fb",
      "hostname": "prod-node-04",
      "os": "windows",
      "arch": "amd64"
    }'
  ```
- **Example Response** (`200 OK`):
  ```json
  {
    "agent_id": "agent-payments-worker-9fa1b402",
    "app_id": "payments-worker",
    "status": "active",
    "server_time": "2026-09-12T10:31:00Z",
    "session_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
  }
  ```
- **Replay Protection**: Re-submitting an already-consumed OTC returns `401 Unauthorized`:
  ```json
  {"error": "Enrollment failed: one-time code has already been consumed (replay attempt blocked)"}
  ```

---

### 3.4. List Registered Agents
Lists all registered agents in the control plane state store.
- **Method**: `GET`
- **Path**: `/api/v1/agents`
- **Example Request**:
  ```bash
  curl -s http://localhost:8080/api/v1/agents
  ```
- **Example Response** (`200 OK`):
  ```json
  {
    "count": 1,
    "agents": [
      {
        "agent_id": "agent-payments-worker-9fa1b402",
        "app_id": "payments-worker",
        "owner_email": "alice@company.internal",
        "agent_name": "BillingReconciler",
        "env_profile": "development",
        "status": "active",
        "enrolled_binary_hash": "4e75b1590ef4ac3a871ba7ed2075f32d7a4cfbad773e700b583fcb4643d709fb",
        "hostname": "prod-node-04",
        "os": "windows",
        "arch": "amd64",
        "created_at": "2026-09-12T10:30:00Z",
        "enrolled_at": "2026-09-12T10:31:00Z"
      }
    ]
  }
  ```

---

### 3.5. Acquire Short-Lived Authority Grant

> **Currently refused.** This endpoint answers `403`: grants are no longer bound to the workstation key. Register an agent instance and use `/api/v1/instances/grants`, or the token exchange in 3.6.

- **Method**: `POST`
- **Path**: `/api/v1/grants/acquire`

---
### 3.6. Standard Grant Endpoints (OAuth, ADR-012)
Grants are RFC 9068 access tokens (`typ: at+jwt`, EdDSA), bound to the agent instance's key (`cnf.jkt`, RFC 9449). Any verifier can check them with the published metadata and key set. See [ADR-012](docs/adr/ADR-012-Standards-Based-Grants.md).

| Method | Path | Purpose | Auth |
| :--- | :--- | :--- | :--- |
| `GET` | `/.well-known/oauth-authorization-server` | RFC 8414 metadata: `issuer`, `jwks_uri`, `token_endpoint`, `introspection_endpoint` | None |
| `GET` | `/.well-known/jwks.json` | The issuer's public key (OKP, Ed25519; `kid` = RFC 7638 thumbprint) | None |
| `POST` | `/oauth2/token` | RFC 8693 token exchange for one operation | Workstation credential + instance DPoP proof |
| `POST` | `/oauth2/introspect` | RFC 7662 introspection; with `bap_use=true`, spends one use | Admin or Gateway Token |
| `GET` | `/oauth2/status/<epoch>` | Token Status List (`application/statuslist+jwt`); a set bit is a revoked grant | None |
| `POST` | `/access/v1/evaluation` | OpenID AuthZEN 1.0 decision; `context.use=true` spends one use | Admin or Gateway Token |
| `GET` | `/.well-known/authzen-configuration` | AuthZEN PDP metadata | None |

**Token exchange** (`application/x-www-form-urlencoded`). The `DPoP` header is a proof signed by the key of a registered agent instance (`/api/v1/instances/register`), with `htm=POST` and `htu` set to the metadata's `token_endpoint`:
```
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<workstation session_token>
subject_token_type=urn:ietf:params:oauth:token-type:jwt
resource=urn:bap:gateway
authorization_details=[{"type":"urn:bap:operation:v1","actions":["financial.records.read"],"identifier":"/api/v1/financial-records","limits":{"max_uses":1}}]
session_id=sess-42
```
Response: `{"access_token": "...", "issued_token_type": "urn:ietf:params:oauth:token-type:access_token", "token_type": "DPoP", "expires_in": 900}`. Errors use the OAuth error form, for example `{"error": "invalid_dpop_proof"}`.

**Presenting a grant to a gateway.** Send `Authorization: DPoP <grant>` and a fresh `DPoP` proof for the request's method and URL; each proof is accepted once. A request with a body, or with `X-BAP-Target-URL`, also needs `Content-Digest` (RFC 9530, sha-256) and an RFC 9421 signature by the same key (`Signature-Input: sig1=("@method" "@target-uri" "authorization" "content-digest" ...);created=...;keyid="<jkt>";alg="ed25519"`). Agents never hold the key: `bapedge grant present --method POST --url <url> --body-file <file>` reads the grant on stdin and prints these headers as JSON. A grant sent as `Bearer` is refused.

**Introspection with use.** A resource server that cannot count uses itself spends one at the control plane:
```
token=<grant>&bap_use=true&bap_dpop=<the request's DPoP proof>&bap_htm=GET&bap_htu=https://gw.example.com/api/v1/financial-records
&bap_action=financial.records.read&bap_resource=/api/v1/financial-records&bap_session_id=sess-42&bap_request_digest=sha256:...
```
An active response carries the grant's claims and `"bap_used": true`. A refused, replayed or spent grant returns `{"active": false, "bap_reason": "..."}` with HTTP 200, as RFC 7662 requires.

#### Agent grant rules

`GET` and `POST /api/v1/admin/policy/settings` (admin) read and replace `grant_rules`. Send it on its
own:

```json
{"grant_rules": {"enforce": true, "rules": [
  {"agent_type": "finance-agent", "action": "financial.records.read", "resource": "/api/v1/financial-records"}
]}}
```

With `enforce` true, an agent instance gets a grant only if a rule allows its type, action and
resource; otherwise the answer is `403` with a reason beginning `grant rules:`. See ADR-012.

#### Database login certificates

An agent instance can log in to PostgreSQL with a short-lived client certificate instead of a password.
Off unless the control plane has `BAP_DB_CA_DIR` (a directory for a separate database CA; created on
first use, except in production, where `db-ca.crt` and `db-ca.key` must already be there).

- `GET /api/v1/db/ca`: the CA certificate PostgreSQL trusts (`ssl_ca_file`).
- `POST /api/v1/instances/db-certificate`: host bearer credential plus the instance's DPoP proof. Body:
  `instance_id`, `session_id`, `binary_hash`, `resource` (`postgres://<database>/<role>`), `csr` (PEM,
  ECDSA P-256) and optional `ttl_seconds` (default 300, at most 900).

Issued only while grant rules are enforced and a rule allows action `db.connect` on that resource, and
only within the host's permitted scopes. The certificate has `CN=<role>,OU=<database server>` and the
instance ID as a URI. `docs/DB_LOGIN_DEMO.md` walks through it by hand.

##### Database proxy

`bap-controlplane/cmd/dbproxy` accepts agents over mutual TLS with that certificate and connects to
PostgreSQL over its local socket (`peer` authentication, so there is no database password). A database
may instead trust the CA directly (`pg_hba` `cert clientname=DN`), but then removing a rule cannot end an
open session and statements are not recorded.

- `POST /api/v1/db/sessions` (gateway token `X-BAP-Gateway-Token`, or admin): the proxy lists its open
  `sessions` (`serial`, `instance_id`, `resource`) and `events` (the same fields plus `action`,
  `statement`, the first 4 KB of it). The events are audited, and the answer's `refused` map (serial to reason) names sessions to
  close: instance or host revoked, owner revoked, fleet frozen, rules not enforced, or no rule for the
  agent type. The proxy calls it at each new connection and every two seconds.

---

### 3.7. Central Policy Bundle & Remote Sync
Enables central security teams to distribute updated Cedar policies and schemas without touching edge agents.

#### Get Active Bundle
- **Method**: `GET`
- **Path**: `/api/v1/policy/bundle`
- **Example Response** (`200 OK`):
  ```json
  {
    "version": 1,
    "digest": "b8a91ec5f79b32e6...",
    "policy_cedar": "permit(principal, action, resource);",
    "schema_json": "{...}",
    "kill_switch": false,
    "updated_at": "2026-09-12T10:00:00Z"
  }
  ```

#### Edge Sync Policy
- **Method**: `POST`
- **Path**: `/api/v1/policy/sync`
- **Request Body**:
  ```json
  {
    "agent_id": "agent-payments-worker-9fa1b402",
    "installed_version": 1,
    "installed_digest": "b8a91ec5f79b32e6..."
  }
  ```
- **Responses by Directive**:
  1. **Up-to-Date** (`CURRENT`):
     ```json
     {
       "directive": "CURRENT"
     }
     ```
  2. **Update Available** (`UPDATE_REQUIRED`):
     ```json
     {
       "directive": "UPDATE_REQUIRED",
       "bundle": {
         "version": 2,
         "digest": "c9b20...",
         "policy_cedar": "permit(...) forbid(...);",
         "schema_json": "{...}",
         "kill_switch": false,
         "updated_at": "2026-09-12T10:30:00Z"
       }
     }
     ```
  3. **Emergency Lock** (`KILL_SWITCH`):
     ```json
     {
       "directive": "KILL_SWITCH",
       "bundle": { "kill_switch": true }
     }
     ```

---

### 3.8. Central Audit Ingestion & Tamper-Evident Chain
Edge agents stream their execution decisions and telemetry into the central control plane. Central storage cryptographically links records via SHA-256 hash chaining.

#### Ingest Audit Events
- **Method**: `POST`
- **Path**: `/api/v1/audit/ingest`
- **Request Body**: Single object or array of event objects:
  ```json
  [
    {
      "event_id": "ev-edge-001",
      "session_id": "sess-claude-20260912-140000",
      "timestamp": "2026-09-12T10:14:00Z",
      "source": "claude-code",
      "executable": "git",
      "arguments": "status",
      "full_command": "git status",
      "decision": "allow",
      "duration_ms": 35,
      "exit_code": 0
    },
    {
      "event_id": "ev-edge-002",
      "session_id": "sess-claude-20260912-140000",
      "timestamp": "2026-09-12T10:14:05Z",
      "source": "claude-code",
      "executable": "cat",
      "arguments": ".env",
      "full_command": "cat .env",
      "decision": "deny",
      "reason": "policy policy1",
      "duration_ms": 2,
      "exit_code": 1
    }
  ]
  ```
- **Example Response** (`200 OK` - Clean Cryptographic Handshake):
  ```json
  {
    "ingested": 2,
    "chain_valid": true,
    "receipt_hash": "a59b34f8263de7890b561c29e4d0725a33b018591ef8634c01d4a8e630f9a721",
    "status": "acknowledged"
  }
  ```

#### Inspect Central Audit Chain
- **Method**: `GET`
- **Path**: `/api/v1/audit/events`
- **Example Response** (`200 OK`):
  ```json
  {
    "count": 2,
    "chain_status": "valid",
    "events": [
      {
        "event_id": "ev-edge-001",
        "timestamp": "2026-09-12T10:14:00Z",
        "source": "claude-code",
        "executable": "git",
        "full_command": "git status",
        "decision": "allow",
        "exit_code": 0,
        "previous_hash": "genesis-bapltd-control-plane",
        "event_hash": "a59b34f8..."
      },
      {
        "event_id": "ev-edge-002",
        "timestamp": "2026-09-12T10:14:05Z",
        "source": "claude-code",
        "executable": "cat",
        "full_command": "cat .env",
        "decision": "deny",
        "reason": "policy policy1",
        "exit_code": 1,
        "previous_hash": "a59b34f8...",
        "event_hash": "f81c9a02..."
      }
    ]
  }
  ```

---

### 3.9. Remote Kill-Switch (Single Agent Revocation)
Immediately marks a specific agent instance as `revoked`. Once revoked, all subsequent grant acquisitions are denied with `403 Forbidden`.
- **Method**: `POST`
- **Path**: `/api/v1/agents/revoke`
- **Request Body**:
  ```json
  {
    "agent_id": "agent-payments-worker-9fa1b402"
  }
  ```
- **Example Response** (`200 OK`):
  ```json
  {
    "agent_id": "agent-payments-worker-9fa1b402",
    "status": "revoked",
    "message": "Agent has been revoked. All subsequent grants will be denied."
  }
  ```

---

### 3.10. Fleet-Wide App Kill-Switch (Revoke All App Instances)
Immediately revokes **all** active agent instances belonging to a target application (`app_id`).
- **Method**: `POST`
- **Path**: `/api/v1/apps/revoke`
- **Request Body**:
  ```json
  {
    "app_id": "payments-worker"
  }
  ```
- **Example Response** (`200 OK`):
  ```json
  {
    "app_id": "payments-worker",
    "revoked_count": 5,
    "status": "revoked"
  }
  ```

---

### 3.11. Instance Liveness Heartbeat
Edge agent instances periodically send liveness heartbeats to maintain active status and update `last_heartbeat_at`.
- **Method**: `POST`
- **Path**: `/api/v1/instances/heartbeat`
- **Authentication**: Enrolled workstation bearer proof; the target must belong to the verified instance.
- **Request Body**:
  ```json
  {
    "agent_id": "agent-payments-worker-9fa1b402-worker-01"
  }
  ```json
  {
    "agent_id": "agent-payments-worker-9fa1b402-worker-01",
    "status": "alive",
    "time": "2026-09-12T10:35:00Z"
  }
  ```

---

### 3.12. Agent Session Lifecycle Engine & Live Radar Endpoints
The Session Engine tracks discrete agent execution sessions (Claude Code interactive sessions, GitHub Copilot CLI runs, automated worker workflows), providing real-time presence detection and session-level metrics.

#### Start Session
- **Method**: `POST`
- **Path**: `/api/v1/sessions/start`
- **Authentication**: Enrolled workstation bearer proof; owner and SVID are bound to verified identity.
- **Request Body**:
  ```json
  {
    "session_id": "sess-claude-20260912-140000",
    "source": "claude-code",
    "pid": 14208,
    "model": "claude-3-5-sonnet-20241022",
    "cwd": "C:\\Users\\User\\pyprj\\bapltd"
  }
  ```
- **Example Response** (`200 OK`):
  ```json
  {
    "status": "started",
    "session": {
      "session_id": "sess-claude-20260912-140000",
      "source": "claude-code",
      "pid": 14208,
      "model": "claude-3-5-sonnet-20241022",
      "started_at": "2026-09-12T14:00:00Z",
      "status": "active",
      "total_events": 0,
      "allow_count": 0,
      "deny_count": 0
    }
  }
  ```

#### Submit Claude Mission Context

- **Method**: `POST`
- **Path**: `/api/v1/sessions/prompt`
- **Authentication**: Enrolled workstation bearer proof and ownership of the referenced session, in addition to the producer contract.
- **Producer**: the managed Claude Code `UserPromptSubmit` hook through BAP Edge
- **Request Body**:
  ```json
  {
    "session_id": "sess-claude-20260912-140000",
    "producer": "claude-lifecycle-hook",
    "user_prompt": "Fix the login bug and update the database schema",
    "prompt_hash": "7cb8d5d32db030d0bf4e9f57933078b5fb7cb91b38d92c1914975436d6c1621b",
    "prompt_capture_enabled": true,
    "intent": {
      "primary": "BUG_FIX",
      "secondary": ["DATABASE_CHANGE"],
      "tags": ["DATABASE"],
      "confidence": 0.98,
      "classifier_version": "bap-intent-rules-v1",
      "source": "claude-user-prompt-submit",
      "evidence": ["BUG_FIX:fix the bug", "DATABASE_CHANGE:update database"]
    }
  }
  ```

`intent.primary` is mandatory and may be `UNKNOWN`. If endpoint policy disables raw prompt capture, `user_prompt` is omitted and `prompt_capture_enabled` is `false`; the normalized intent and prompt hash are still required. Intent is observability context and is not accepted as authority for an operation.

The current repository validates the hook contract but does not yet cryptographically authenticate this endpoint. Production edge authentication is tracked as `BAP-221`.

#### End Session
- **Method**: `POST`
- **Path**: `/api/v1/sessions/end`
- **Authentication**: Enrolled workstation bearer proof and ownership of the referenced session.
- **Request Body**:
  ```json
  {
    "session_id": "sess-claude-20260912-140000",
    "status": "completed"
  }
  ```
- **Example Response** (`200 OK`):
  ```json
  {
    "status": "ended",
    "session": {
      "session_id": "sess-claude-20260912-140000",
      "status": "completed",
      "started_at": "2026-09-12T14:00:00Z",
      "ended_at": "2026-09-12T14:15:30Z",
      "duration_sec": 930.25,
      "total_events": 14,
      "allow_count": 12,
      "deny_count": 2
    }
  }
  ```

#### List Sessions
- **Method**: `GET`
- **Path**: `/api/v1/sessions`
- **Example Response** (`200 OK`):
  ```json
  {
    "count": 2,
    "sessions": [
      {
        "session_id": "sess-claude-20260912-140000",
        "source": "claude-code",
        "pid": 14208,
        "model": "claude-3-5-sonnet-20241022",
        "started_at": "2026-09-12T14:00:00Z",
        "status": "active",
        "total_events": 14,
        "allow_count": 12,
        "deny_count": 2
      }
    ]
  }
  ```

#### Get Session Detail
- **Method**: `GET`
- **Path**: `/api/v1/sessions/{id}`
- **Example Response** (`200 OK`):
  ```json
  {
    "session": {
      "session_id": "sess-claude-20260912-140000",
      "source": "claude-code",
      "status": "active",
      "total_events": 14,
      "allow_count": 12,
      "deny_count": 2
    }
  }
  ```

#### Inspector Unified Polling Data
- **Method**: `GET`
- **Path**: `/api/v1/inspector/data`
- **Example Response** (`200 OK`):
  ```json
  {
    "events": [ ... ],
    "chain_status": "valid",
    "sessions": [ ... ]
  }
  ```

---

### 3.12. Enterprise Identity Provider Federation & OIDC Device Flow

BAP natively federates with enterprise Identity Providers (Okta, Microsoft Entra ID, Ping, Google Workspace) via RFC 8628 OAuth 2.0 Device Authorization Grant.

#### 3.12.1. Dev Mode One-Time Code Auto-Mint
In `dev` mode (`-mode dev`), allows local developers to bootstrap an OTC without manual admin intervention. In `prod` mode (`-mode prod`), this endpoint strictly returns `403 Forbidden`.
- **Method**: `POST`
- **Path**: `/api/v1/auth/otc/dev-request`
- **Request Body**:
  ```json
  {
    "app_id": "claude-code-dev",
    "agent_name": "LocalDeveloperAgent",
    "owner_email": "developer@local.internal"
  }
  ```
- **Example Response (`200 OK` in Dev Mode)**:
  ```json
  {
    "code": "LTD-OTC-A1B2-C3D4",
    "app_id": "claude-code-dev",
    "expires_at": "2026-10-04T18:00:00Z"
  }
  ```
- **Example Response (`403 Forbidden` in Prod Mode)**:
  ```json
  {
    "error": "dev-request is disabled in production mode; offline admin registration or OIDC login required"
  }
  ```

#### 3.12.2. Public OIDC Configuration Discovery
Clients query the active IdP federation configuration and RFC 8628 device flow endpoints. Client secrets are never exposed.
- **Method**: `GET`
- **Path**: `/api/v1/auth/oidc/config`
- **Example Response (`200 OK`)**:
  ```json
  {
    "enabled": true,
    "provider": "entra",
    "issuer": "https://login.microsoftonline.com/tenant-id/v2.0",
    "client_id": "00000000-0000-0000-0000-000000000000",
    "device_auth_endpoint": "https://controlplane.company.internal/api/v1/auth/oidc/device-code",
    "token_endpoint": "https://controlplane.company.internal/api/v1/auth/oidc/device-token",
    "allowed_domains": ["company.com", "partner.org"],
    "claim_mappings": {
      "department": "department",
      "email": "user_email",
      "groups": "groups"
    }
  }
  ```

#### 3.12.3. Initiate RFC 8628 Device Authorization
Initializes an interactive MFA login flow for the developer's CLI agent workstation.
- **Method**: `POST`
- **Path**: `/api/v1/auth/oidc/device-code`
- **Request Body**:
  ```json
  {
    "client_id": "bapedge-cli",
    "scope": "openid profile email department"
  }
  ```
- **Example Response (`200 OK`)**:
  ```json
  {
    "device_code": "devcode-a83f9c0e48a17d23",
    "user_code": "WDJB-MJHT",
    "verification_uri": "https://controlplane.company.internal/device",
    "verification_uri_complete": "https://controlplane.company.internal/device?user_code=WDJB-MJHT",
    "expires_in": 900,
    "interval": 5
  }
  ```

#### 3.12.4. Poll Device Token
The edge daemon polls this endpoint while the engineer completes browser MFA authentication.
- **Method**: `POST`
- **Path**: `/api/v1/auth/oidc/device-token`
- **Request Body**:
  ```json
  {
    "device_code": "devcode-a83f9c0e48a17d23",
    "grant_type": "urn:ietf:params:oauth:grant-type:device_code"
  }
  ```
- **Pending Response (`400 Bad Request` per RFC 8628 §3.5)**:
  ```json
  {
    "error": "authorization_pending"
  }
  ```
- **Success Response (`200 OK` once user completes MFA)**:
  ```json
  {
    "access_token": "bap_idp_tok_89f02c4819d...",
    "token_type": "Bearer",
    "expires_in": 3600,
    "user_email": "alice@company.com",
    "department": "Finance",
    "groups": ["ai-developers", "finance-reconcilers"]
  }
  ```

#### 3.12.5. Approve Device Verification (IdP Callback / MFA Approval)
Internal or IdP callback endpoint verifying the developer's corporate identity and passing validated directory claims into the active session.
- **Method**: `POST`
- **Path**: `/api/v1/auth/oidc/device-verify`
- **Request Body**:
  ```json
  {
    "user_code": "WDJB-MJHT",
    "user_email": "alice@company.com",
    "department": "Finance",
    "groups": ["ai-developers", "finance-reconcilers"]
  }
  ```
- **Example Response (`200 OK`)**:
  ```json
  {
    "status": "approved",
    "user_email": "alice@company.com"
  }
  ```

---

### 3.13. Canonical Agent Activity & Persona Telemetry (Epic 28)

These endpoints provide real-time, privacy-safe telemetry for the Agent Watch persona architecture (CIO, CISO, SRE/Ops, IT Enablement) and power the Workforce Pulse, Live Agent Map, and Intent Contract.

#### 3.13.1. Ingest Canonical Activity Event
Ingests a normalized `AgentActivityEvent` from edge interceptors (`cchook`, `copilot`) or agent runtimes (`bapedge`).
- **Method**: `POST`
- **Path**: `/api/activity/ingest` (or `/api/v1/activity/ingest`)
- **Request Body**:
  ```json
  {
    "timestamp": "2026-10-05T09:00:00Z",
    "session_id": "sess-live-01",
    "agent_id": "agent-claude-pay01",
    "agent_type": "claude-code",
    "runtime_id": "macbook-pro-419",
    "user_id": "dev@enterprise.internal",
    "business_unit": "Payments Engineering",
    "application": "checkout-api",
    "prompt_id": "prmpt-81923",
    "prompt_summary": "Investigating checkout latency spike following deployment",
    "intent": "PRODUCTION_DIAGNOSIS",
    "intent_category": "Investigate / Diagnose",
    "action": "kubectl logs -n prod deploy/checkout-api --tail=100",
    "tool": "kubectl",
    "target_resource": "k8s://prod/checkout-api",
    "data_classification": "Internal",
    "policy_decision": "ALLOW",
    "risk_score": 0.12,
    "grant_id": "zsp-pay-read-991",
    "grant_scope": "read:observability",
    "grant_ttl": 300,
    "action_status": "working",
    "outcome_category": "Success",
    "trace_id": "tr-pay-8192301"
  }
  ```
- **Example Response (`200 OK`)**:
  ```json
  {
    "status": "ingested",
    "session_id": "sess-live-01",
    "deviation": "NONE"
  }
  ```

#### 3.13.2. Query Activity Summary
Returns executive KPIs for the CIO AI Workforce Pulse dashboard (BAP-477).
- **Method**: `GET`
- **Path**: `/api/activity/summary` (Supports `?demo=true` for prototype dataset)
- **Example Response (`200 OK`)**:
  ```json
  {
    "total_active_agents": 75,
    "governed_agent_users": 15,
    "work_intents_completed": 142,
    "business_units_active": "15/15",
    "governed_percent": 99.2,
    "high_risk_prevented": 3,
    "active_work_count": 75,
    "completed_work_count": 142,
    "estimated_assisted_hours": 182.4,
    "assisted_fte_equivalent": 22.8,
    "category_mix": {
      "Feature Development / Enhancement": 28,
      "Bug Fix": 20,
      "Testing / Quality": 16,
      "Production Operations": 12,
      "Documentation": 8,
      "Security": 6,
      "Data / Analytics": 4,
      "Research": 3,
      "Automation": 2,
      "Other / Unclassified": 1
    },
    "category_trends": {
      "Feature Development / Enhancement": "+12%",
      "Bug Fix": "-4%",
      "Testing / Quality": "+8%"
    },
    "platform_mix": {
      "claude-code": 35,
      "copilot": 25,
      "codex": 10,
      "internal-python": 5
    },
    "department_mix": {
      "Engineering": 60,
      "Operations": 25,
      "Security": 15
    },
    "intent_mix": {
      "Feature Development / Enhancement": 28,
      "Bug Fix": 20,
      "Testing / Quality": 16
    },
    "timestamp": "2026-10-06T17:45:00Z"
  }
  ```

#### 3.13.3. Query Intent Breakdown & Sub-Intent Drill-Down
Returns primary intent categories and nested sub-intent distributions.
- **Method**: `GET`
- **Path**: `/api/activity/intents` (Supports `?demo=true`)
- **Example Response (`200 OK`)**:
  ```json
  {
    "intents": [
      {
        "category": "Investigate / Diagnose",
        "share": 0.30,
        "subtypes": {
          "Production Incidents": 47,
          "Code Analysis": 28,
          "Infrastructure Telemetry": 16,
          "Security & Auth": 9
        }
      }
    ]
  }
  ```

#### 3.13.4. Query Enterprise Activity Topology
Returns the hierarchical activity tree (Divisions, Teams, Platform Counts) for the Live Agent Map.
- **Method**: `GET`
- **Path**: `/api/activity/topology` (Supports `?demo=true` and `?group_by=bu|team|platform`)
- **Example Response (`200 OK`)**:
  ```json
  {
    "id": "enterprise-root",
    "name": "Enterprise AI Workforce",
    "type": "root",
    "active_sessions": 12,
    "risk_posture": "healthy",
    "platform_counts": {
      "claude-code": 8,
      "copilot": 4
    },
    "children": [
      {
        "id": "div-engineering",
        "name": "Engineering",
        "type": "division",
        "active_sessions": 8,
        "risk_posture": "healthy",
        "platform_counts": { "claude-code": 8 },
        "children": [
          {
            "id": "team-checkout-api",
            "name": "checkout-api",
            "type": "team",
            "active_sessions": 5,
            "risk_posture": "healthy"
          }
        ]
      }
    ]
  }
  ```

#### 3.13.5. Evaluate Intent Contract & Critical Deviation
Evaluates whether a proposed agent action or tool command complies with declared human intent.
- **Method**: `GET`
- **Path**: `/api/activity/deviation?intent=...&action=...&tool=...&target_resource=...`
- **Example Compliant Response (`200 OK`)**:
  ```json
  {
    "intent": "CODE_REFACTOR",
    "action": "pytest tests/unit",
    "is_deviated": false,
    "deviation_level": "NONE",
    "policy_decision": "ALLOW",
    "risk_score": 0.10,
    "reason": "Action complies with declared intent contract."
  }
  ```
- **Example Critical Deviation Response (`200 OK`)**:
  ```json
  {
    "intent": "PRODUCTION_DIAGNOSIS",
    "action": "UPDATE customer_records SET balance = 0",
    "is_deviated": true,
    "deviation_level": "CRITICAL",
    "policy_decision": "DENY",
    "risk_score": 0.95,
    "reason": "Blocked because the requested customer-record modification was inconsistent with the session's declared production-diagnosis intent."
  }
  ```

#### 3.13.6. Query and Register Extensible Work Categories (BAP-477)
Retrieves or registers enterprise work categories dynamically without requiring UI redeployment.
- **Methods**: `GET`, `POST`
- **Paths**: `/api/activity/categories`, `/api/v1/activity/categories`
- **GET Response (`200 OK`)**:
  ```json
  {
    "categories": [
      {
        "id": "feature-development",
        "name": "Feature Development / Enhancement",
        "description": "New capabilities, API enhancements, schema migrations, and user-facing feature additions",
        "color": "#3b82f6",
        "icon": "sparkles"
      },
      {
        "id": "bug-fix",
        "name": "Bug Fix",
        "description": "Defect remediation, regression fixes, timeout resolutions, and patch authoring",
        "color": "#ef4444",
        "icon": "wrench"
      },
      {
        "id": "testing-quality",
        "name": "Testing / Quality",
        "description": "Unit test generation, integration testing, end-to-end suites, and quality validation",
        "color": "#10b981",
        "icon": "shield-check"
      },
      {
        "id": "documentation",
        "name": "Documentation",
        "description": "API guides, architecture docs, release notes, and developer manuals",
        "color": "#06b6d4",
        "icon": "document-text"
      },
      {
        "id": "production-operations",
        "name": "Production Operations",
        "description": "Kubernetes cluster debugging, incident triage, deployment operations, and telemetry monitoring",
        "color": "#f59e0b",
        "icon": "server-stack"
      },
      {
        "id": "security",
        "name": "Security",
        "description": "Vulnerability scanning, dependency auditing, secret rotation, and compliance posture reviews",
        "color": "#8b5cf6",
        "icon": "lock-closed"
      },
      {
        "id": "data-analytics",
        "name": "Data / Analytics",
        "description": "ETL pipeline authoring, database query optimization, data warehouse modeling, and reporting",
        "color": "#6366f1",
        "icon": "circle-stack"
      },
      {
        "id": "research",
        "name": "Research",
        "description": "Architecture exploration, library evaluation, prototype feasibility studies, and literature review",
        "color": "#ec4899",
        "icon": "academic-cap"
      },
      {
        "id": "automation",
        "name": "Automation",
        "description": "CI/CD workflow creation, build scripting, infrastructure as code, and repetitive task automation",
        "color": "#14b8a6",
        "icon": "cpu-chip"
      },
      {
        "id": "other-unclassified",
        "name": "Other / Unclassified",
        "description": "General tasks, unclassified actions, or intents below confidence threshold (< 0.25)",
        "color": "#64748b",
        "icon": "question-mark-circle"
      }
    ],
    "count": 10
  }
  ```
- **POST Request (Register Custom Work Category)**:
  ```json
  {
    "id": "finops",
    "name": "Cloud Cost Optimization / FinOps",
    "description": "Kubernetes cluster rightsizing, reserved instance planning, and cloud bill reduction",
    "color": "#10b981",
    "icon": "banknotes"
  }
  ```
- **POST Response (`201 Created`)**:
  ```json
  {
    "status": "registered",
    "category": {
      "id": "finops",
      "name": "Cloud Cost Optimization / FinOps",
      "description": "Kubernetes cluster rightsizing, reserved instance planning, and cloud bill reduction",
      "color": "#10b981",
      "icon": "banknotes"
    }
  }
  ```

---

## 4. `bapedge` (LTD) CLI Reference & Offline Operation

The edge daemon (`bapedge.exe`, backwards-compatible alias: `ltd-agent.exe`) provides direct CLI interfaces for enrollment, remote synchronization, zero-trust execution, and attestation.

### 4.1. Edge Enrollment with a Code (`bapedge register`)
Computes the local executable's SHA-256 hash, submits hardware and OS telemetry alongside the One-Time Code or Fleet Token, enrolls the SPIFFE workload identity, and caches the initial Cedar policy bundle.
```bash
bapedge register --server <url> --code <OTC_OR_FLEET_TOKEN> [--instance-id <id>] [--ca-cert <path>] [--insecure]

# In development mode, auto-mint OTC on the fly:
bapedge register --server <url> --dev [--insecure]
```
- **Options**:
  - `--server` (string, required): Central `bapcontrolplane` URL (e.g. `https://controlplane.company.internal:8443` or `http://localhost:8080`).
  - `--code` (string, optional if `--dev`): Registration token received during pre-registration (`LTD-OTC-XXXX-XXXX` for single agent, or `BAP-FLEET-XXXX-XXXX` for quota-based fleet).
  - `--dev` (bool, optional): Auto-request a single-use dev OTC from control plane (only supported when control plane runs in `-mode dev`, and needs the administrator token).
  - `--instance-id` (string, optional): Explicit instance identifier (e.g. `worker-prod-01`). Defaults to `<hostname>-<random_hex>`.
  - `--ca-cert` (string, optional): Path to custom CA certificate PEM file to establish TLS trust for `bapcontrolplane`.
  - `--insecure` (bool, optional): Skip TLS verification (development/test environments only).
  - `--config` (string, optional): Local path to store enrolled credentials. Defaults to `~/.ltd/credentials.json`.
- **Output**:
  ```text
  ==================================================
    Bounded Authority Plane (BAP) Agent Enrolled!
  ==================================================
  Agent ID:      agent-payments-worker-9fa1b402-worker-01
  App ID:        payments-worker
  Instance ID:   worker-01
  SPIFFE ID:     spiffe://bap.internal/app/payments-worker/instance/worker-01
  Status:        active
  Binary Hash:   f74e45ee7ca017e225b72a0107529469ae612c308ded4b0221c60e85ccdf9584
  Credentials:   %USERPROFILE%\.ltd\credentials.json
  Policy Synced: Version 1 (Cached in %USERPROFILE%\.ltd\policy)
  ==================================================
  ```
- **Exit Codes**:
  - `0`: Registration successful, SPIFFE ID assigned, policy bundle cached.
  - `1`: Network failure, expired token, fleet quota exceeded, replay attempt, or binary hash mismatch.

### 4.2. Interactive Corporate Identity Login (`bapedge login`)
Initiates the RFC 8628 OAuth 2.0 Device Authorization Grant. Engineers authenticate via Okta, Microsoft Entra ID, or corporate MFA in the browser. The agent inherits the verified user email, department, and group claims.
```bash
bapedge login --server <url> [--insecure]
```
- **Terminal Flow**:
  ```text
  ==================================================
    BAP Enterprise Identity Login (OIDC Device Flow)
  ==================================================
  To authenticate this agent session:
  1. Open: https://controlplane.company.internal/device
  2. Enter code: WDJB-MJHT

  Waiting for corporate browser authentication...
  [+] Successfully authenticated as alice@company.com!
  [+] Department: Finance
  [+] Groups:     ai-developers, finance-reconcilers
  [+] Authority grants now evaluated against your enterprise identity.
  ```
- **Exit Codes**:
  - `0`: Authentication succeeded; credentials and identity claims cached in `~/.ltd/credentials.json`.
  - `1`: Timeout, authorization declined, or network error.

### 4.3. Central Policy Synchronization (`bapedge sync`)
Synchronizes the local Cedar rules and schema with `bapcontrolplane`.
```bash
bapedge sync --server <url> [--policy-dir <path>]
```
- **Online Behavior**: Compares local digest and version. If the server has a newer bundle, downloads and writes `policy.cedar`, `schema.json`, and updates `policy-state.json`.
- **Offline Behavior (Control Plane Outage)**: If `bapcontrolplane` is unreachable, `bapedge` detects the network partition, prints `[!] OFFLINE RESILIENCE ACTIVE`, and exits `0` with the prior cached settings intact.
- **Persistent Emergency Lock**: If the server returns directive `KILL_SWITCH`, `bapedge` marks `kill_switch: true` in `policy-state.json`.

### 4.4. Zero-Trust Command Execution (`bapedge exec`)
Evaluates and executes commands through in-process Cedar authorization and sandboxing, appending to local audit logs and streaming telemetry to the control plane.
```bash
bapedge exec --raw "<command_string>" [--session-id <id>] [--server <url>] [--policy <file>] [--schema <file>]
```
- **Options**:
  - `--raw` (string, required): Full shell command string to evaluate and execute.
  - `--session-id` (string, optional): Links execution telemetry to an active agent session (e.g. from `BAP_SESSION_ID`).
  - `--server` (string, optional): Central control plane URL for real-time audit streaming (defaults to `BAP_SERVER` or `http://localhost:8080`).
  - `--policy` (string, optional): Explicit path to `policy.cedar`. Defaults to `~/.ltd/policy/policy.cedar` or working directory.
  - `--schema` (string, optional): Explicit path to `schema.json`.
- **Exit Codes**:
  - `0`: Authorized command executed successfully.
  - `1`: Command denied by Cedar policy, emergency kill-switch active, or execution failure.

### 4.5. Attestation Server & Client (`bapedge serve` / `bapedge attest`)
Used for local peer process verification on Linux/Unix domain sockets (`SO_PEERCRED`):
```bash
# Start attestation server
bapedge serve --socket /tmp/ltd.sock [--allowed-hash <sha256>]

# Query attestation server
bapedge attest --socket /tmp/ltd.sock
```

### 4.6. Local Audit Log Verification & Anti-Tamper Check (`bapedge verify-log`)
Validates the cryptographic sequential SHA-256 hash-chain of the local audit log file, detecting any content tampering, line modifications, or retroactive deletions:
```bash
bapedge verify-log [--file <path>]
```
- **Options**:
  - `--file` (string, optional): Path to audit log file. Defaults to `LTD_AUDIT_LOG` or `ltd-audit.jsonl`.
- **Exit Codes**:
  - `0`: All records cryptographically verified; zero tampering detected.
  - `1`: Tamper alert (hash mismatch, broken previous_hash chain, or corrupted JSON).

---

## 5. Grant Matching Rules & Managed Workload Enforcement APIs (ADR-007 / ADR-008 / ADR-011)

### 5.1. Grant Matching Rules (`authz` / `bap-gateway` / `authority`)
- **Action matching**:
  - Exact action match or trailing wildcard prefix match (`prefix:*`, `prefix.*`).
  - `api:read` covers `http:get`, `http:head`, and `http:options`.
  - `api:write` covers `http:post`, `http:put`, `http:patch`, and `http:delete`.
- **Resource matching**:
  - Exact resource match or path-prefix wildcard (`dir/*` or `orders/acct-1/*`). Sibling resources do **not** match.
  - `credential://*` targets require explicit registration permission and are denied to unprivileged/ambient scopes.
  - Scoped agents cannot request unbounded (`*`) targets; `handleSTSToken` and `handleBindSaaSToken` enforce caller scope bounds.
- **Typed Intent Narrowing (`authority.Evaluate`)**:
  - Every managed authorization computes the intersection of **Agent Ceiling** $\cap$ **Delegation** $\cap$ **Resource Policy**.
  - Outcomes: `allow`, `allow_reduced`, `require_approval`, or `deny` with deterministic reasons (`scope_digest` bound to single-use HITL approvals).

### 5.2. Managed Workload Endpoints (`/api/v1/managed/*`)
| Method | Endpoint | Description | Auth Required |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/managed/pubkey` | Retrieve issuer ID & Ed25519 PKIX public key | None |
| `POST` | `/api/v1/managed/definitions` | Approve agent definition + capability ceiling | Admin (`requireAdminAuth`) |
| `POST` | `/api/v1/managed/definitions/withdraw` | Withdraw an approved agent definition | Admin (`requireAdminAuth`) |
| `POST` | `/api/v1/managed/hosts` | Enroll host launcher public key | Admin (`requireAdminAuth`) |
| `POST` | `/api/v1/managed/hosts/disable` | Disable an enrolled host | Admin (`requireAdminAuth`) |
| `POST` | `/api/v1/managed/challenge` | Request single-use attestation nonce for a host | Enrolled Host ID |
| `POST` | `/api/v1/managed/register` | Submit host-signed `Attestation` for short-lived `Credential` | Host Signature |
| `POST` | `/api/v1/managed/renew` | Renew `Credential` with instance `CallProof` (PoP) | Instance PoP |
| `POST` | `/api/v1/managed/delegations` | Register narrowed `authority.Delegation` for an instance | Admin (`requireAdminAuth`) |
| `POST` | `/api/v1/managed/policies` | Configure resource-server `authority.Rule` policy | Admin (`requireAdminAuth`) |
| `POST` | `/api/v1/managed/authorize` | Evaluate typed intent & mint PoP-bound `Grant` | Instance PoP |
| `POST` | `/api/v1/managed/approvals` | Approve a pending `decision_id` (`require_approval`) | Admin (`requireAdminAuth`) |
| `POST` | `/api/v1/managed/instances/end` | Terminate a live managed instance | Admin (`requireAdminAuth`) |
| `POST` | `/api/v1/managed/grants/revoke` | Revoke an issued `grant_id` | Admin (`requireAdminAuth`) |
| `GET` | `/api/v1/managed/status` | Fetch issuer-signed revocation status token | None |
| `POST` | `/api/v1/managed/resource-keys` | Enroll a resource server's receipt key (`observer`: `resource:<audience>`, `public_key`) | Admin (`requireAdminAuth`) |
| `GET` | `/api/v1/managed/events` | List issuer lifecycle & decision events | Admin Viewer |
| `POST` | `/api/v1/managed/evidence/reconcile` | Reconcile issuer + `resourceguard` event streams & receipts | Admin Viewer |

- Receipts verify only with enrolled resource keys. A `resource_keys` entry that differs from the enrolled key, and any caller-supplied `issuer:` stream, is refused with `400`.
- An approval made with the administrator token is recorded as `admin-token (unverified: <name>)`. A signed-in approver session records the verified email instead.
- Set `BAP_WORKLOAD_ISSUER_KEY` (base64 Ed25519 seed, 32 bytes) so credentials and grants keep verifying after a restart. An invalid value stops startup.
- After 120 rejection events in a minute the issuer records one notice and drops the rest of that minute.

### 5.3. Degraded-Write Human Approval Endpoints (ADR-011)
| Method | Endpoint | Description | Auth Required |
| :--- | :--- | :--- | :--- |
| `GET` | `/write-approvals` | Human OIDC approver UI for pending degraded writes | Approver OIDC Session |
| `GET` | `/api/v1/write-approvals` | List pending/decided degraded-write approval requests | Admin / Approver Session |
| `POST` | `/api/v1/write-approvals/{id}/decide` | Approve or deny a pending degraded write (`enforce` mode) | Approver OIDC Session (non-self) |
| `GET` | `/api/v1/write-approvals/auth/start` | Start OIDC PKCE + `prompt=login` approver sign-in | None |
| `GET` | `/api/v1/write-approvals/auth/callback` | Complete OIDC PKCE callback & verify JWKS ID token | OIDC Code, same browser |

Approver sign-in settings:

| Variable | Effect |
| :--- | :--- |
| `BAP_OIDC_APPROVER_ROLE` | **Required.** A `roles` or `groups` value the approver must hold. Without it sign-in returns `503`. |
| `BAP_OIDC_APPROVER_REQUIRE_MFA` | The ID token's `amr` must contain `mfa` unless this is `false`. Check that your provider sends `amr`. |
| `BAP_OIDC_CLIENT_SECRET` | Client secret for the code exchange, if the provider needs one. |
| `BAP_APPROVER_SESSION_KEY` | Key of at least 32 characters for approver cookies. Random at each start if unset. |

An ID token with `email_verified: false`, or an email outside the configured allowed domains, is refused. Under `other_person`, a request that names no requesting person cannot be approved.

### 5.4. Caller Credentials and Scope Bounds
- `/oauth2/introspect` and `/access/v1/evaluation` need the administrator or `BAP_GATEWAY_TOKEN`. Set the same value on the control plane and on every gateway. (`/api/v1/grants/consume` was removed; see 3.6.)
- A workstation may request from the token service only scopes it is permitted. A new sign-in permits `cli:exec` and `mcp:access`, so a request that relies on the default `repo:read` scope is refused until the agent is given it.
- A registration's resource restrictions apply to every grant and delegated grant made from it, whichever scopes are requested.
- With `--consume=false` a gateway process accepts each grant once.
- `/api/v1/control/revocations` answers callers without a credential, leaving out email addresses.

