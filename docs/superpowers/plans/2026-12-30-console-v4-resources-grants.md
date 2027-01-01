# Console v4 Phase 5: Resources, Grants and Delegation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A security lead can see what agents can reach, who holds each credential, and the whole life of every grant, including delegated ones.

**Architecture:** API and bucket definitions exist only in the gateway's config files, so the gateway reports them (names and custody, never secret values) to the control plane. Databases and grant life are read from the audit log. v4 gets a Resources menu and two Access pages over those reads.

**Tech Stack:** Go (`bap-controlplane`, `bap-gateway`), plain JavaScript (`internal/dashboardui/web`), Node `.cjs` tests with no packages.

**Spec:** `docs/superpowers/specs/2026-12-29-console-story-design.md` (Phase 5: "Credential custody and grant life are visible").

## Global Constraints

- No secret value ever leaves the gateway: only the environment variable's name, the header, and a role ARN.
- A thing with no evidence says so. Never "protected", "healthy" or "passed".
- **Revoke** says what it stops: this grant, or this running agent and its children.
- Today's roles stay enforced by the server: administrator and viewer read; only an administrator revokes; an Enclave role sees neither.
- No new enforcement. v3 and v2 are not edited; v3 stays the default page.
- Every shell command in this plan is run by a person (`CLAUDE.md`).

## Decisions for you to check

| Decision | Why | Cost if wrong |
|---|---|---|
| The gateway reports its resources every 60 s; the control plane keeps them in memory | The config files are the only source; a restart refills within a minute | No history of removed resources; on a multi-node control plane a node may briefly show none |
| Databases are listed from issued certificates | The control plane has no database list | A database no agent has used is not shown |
| MCP servers are the ungoverned ones discovery found (administrator only) | BAP records no governed MCP server list | The page is not an inventory of all MCP servers, and says so |
| `access/tokens` stays; `access/grants` is added beside it | Tokens shows downstream SaaS tokens, which the log does not hold | Some overlap in the grant table |

## Review Focus

1. A gateway that stopped reporting: its resources stay listed, marked "not reported since <time>", never as current.
2. A report from anyone without the gateway token, including an administrator: refused.
3. A grant whose expiry cannot be read: "expiry unknown", not "live".
4. A delegated grant whose parent's events are older than the read limit: the page says older events are left out.
5. A gateway with no control-plane token configured: it does not report, logs that once, and serves as before.

---

### Task 1: The control plane takes and lists a gateway's resources

**Files:**
- Create: `bap-controlplane/internal/api/resource_routes.go`, `resource_routes_test.go`
- Modify: `bap-controlplane/internal/api/handlers.go` (routes, one `Server` field)

**Interfaces:**
- Produces: `POST /api/v1/gateway/resources` (header `X-BAP-Gateway-Token` equal to `BAP_GATEWAY_TOKEN`; no administrator fallback), body:

```go
type GatewayResources struct {
	Gateway string        `json:"gateway"` // its resource identifier
	APIs    []GatewayAPI  `json:"apis"`
	Buckets []GatewayBucket `json:"buckets"`
	GitHub  bool          `json:"github"` // it adds its GitHub credential to granted requests
}
type GatewayAPI struct {
	Name             string              `json:"name"`
	Origin           string              `json:"origin"`
	CredentialEnv    string              `json:"credential_env"`
	CredentialHeader string              `json:"credential_header"`
	Actions          map[string][]string `json:"actions"`
}
type GatewayBucket struct {
	Name    string `json:"name"`
	Region  string `json:"region"`
	RoleARN string `json:"role_arn"`
}
```

- Produces: `GET /api/v1/resources` (`requireAdminViewer`) → `{"gateways":[{...GatewayResources,"reported_at","stale":bool,"apis":[{...,"recent_calls":N}]}],"truncated":bool}`. `stale` is more than 5 minutes since the report. `recent_calls` counts recent calls of kind "api" whose action is one of that API's actions.
- Limits: body 256 KiB, unknown fields refused, at most 20 gateways.

- [ ] **Step 1: Write the failing tests**
  - `TestOnlyAGatewayReportsResources`: no token, wrong token and the administrator token each get 401; the gateway token gets 204.
  - `TestAReportIsListedWithoutSecrets`: after a report, `GET` shows the name, `credential_env` and patterns; a body with a `token` field is refused with 400.
  - `TestAGatewayThatStoppedReportingIsStale`: move the stored time back 6 minutes; `stale` is true and the APIs are still there.
  - `TestAViewerReadsResourcesAndAnEnclaveDoesNot`: viewer 200; Enclave cookie 401 or 403.
- [ ] **Step 2: Run** `go test ./internal/api/ -run 'Resources|Report|Stale'` — expected: fails to compile.
- [ ] **Step 3: Implement** with a mutex-guarded `map[string]storedResources` keyed by `gateway`.
- [ ] **Step 4: Run** the same command — expected: `ok`.
- [ ] **Step 5: Commit** "Take and list a gateway's resources".

### Task 2: The gateway reports them

**Files:**
- Create: `bap-gateway/report.go`, `report_test.go`
- Modify: `bap-gateway/apis.go` (`apiTable` keeps `configs []apiConfig`), `bap-gateway/main.go` (start the reporter after the APIs and buckets are loaded)

**Interfaces:**
- Consumes: Task 1's route and JSON.
- Produces: `func resourceReport(audience string, apis *apiTable, aws *awsTable, github bool) map[string]any` and `func reportResources(ctx context.Context, cfg GatewayConfig, body map[string]any, every time.Duration)`.

- [ ] **Step 1: Write the failing tests**
  - `TestTheReportNeverCarriesACredential`: load an APIs file whose token variable holds `s3cret`; the marshalled report contains `ORDERS_API_TOKEN` and not `s3cret`.
  - `TestTheReportIsSentWithTheGatewayToken`: a stub control plane receives it with `X-BAP-Gateway-Token`.
  - `TestAFailedReportDoesNotStopTheGateway`: stub answers 500; the function keeps sending and returns only when `ctx` ends.
- [ ] **Step 2: Run** `go test ./...` in `bap-gateway` — expected: fails to compile.
- [ ] **Step 3: Implement.** Send at start and every 60 s, over `httptransport`. With no gateway token, log once and do not start.
- [ ] **Step 4: Run** — expected: `ok`.
- [ ] **Step 5: Commit** "Report the gateway's protected resources".

### Task 3: Databases, from issued certificates

**Files:**
- Modify: `bap-controlplane/internal/api/db_certificates.go`, `resource_routes.go`, `resource_routes_test.go`

**Interfaces:**
- Produces: the ALLOW audit event of a database certificate also carries `CanonicalAction: dbcert.Action`, `CanonicalResource: req.Resource`, `InstanceID`. `GET /api/v1/resources` gains `"database_ca": bool` (is `BAP_DB_CA_DIR` set) and `"databases":[{"resource","certificates":N,"instances":N,"last_issued"}]`.

- [ ] **Step 1: Write the failing tests** `TestDatabasesAreListedFromIssuedCertificates` (two ALLOW events for one resource by two instances → 2 certificates, 2 instances; a DENY event adds nothing) and `TestNoCertificatesMeansNoDatabases` (empty list, not null).
- [ ] **Step 2: Run** `go test ./internal/api/ -run Database` — expected: the new tests fail.
- [ ] **Step 3: Implement.** Check that `isCallAction` still leaves these events out of Calls.
- [ ] **Step 4: Run** — expected: `ok`.
- [ ] **Step 5: Commit** "List databases from issued certificates".

### Task 4: The life of each grant

**Files:**
- Create: `bap-controlplane/internal/api/grant_life_routes.go`, `grant_life_routes_test.go`
- Modify: `handlers.go` (route)

**Interfaces:**
- Produces: `GET /api/v1/access/grants` (`requireAdminViewer`) → `{"grants":[GrantLife],"truncated":bool}`, newest first.

```go
type GrantLife struct {
	ID         string   `json:"grant_id"`
	Agent      string   `json:"agent,omitempty"`
	InstanceID string   `json:"instance_id,omitempty"`
	Lineage    []string `json:"lineage,omitempty"` // instances, first delegator first
	Person     string   `json:"person,omitempty"`
	Action     string   `json:"action"`
	Resource   string   `json:"resource,omitempty"`
	Issued     string   `json:"issued"`
	Expires    string   `json:"expires,omitempty"`
	MaxUses    int      `json:"max_uses"`
	Uses       int      `json:"uses"`
	State      string   `json:"state"` // revoked | used | live | expired_unused | expiry_unknown
	RevokedBy  string   `json:"revoked_by,omitempty"`
}
```

One entry for each ALLOW grant record; `Uses` and `RevokedBy` come from the matching `recentCalls()` view. State, first match wins: revoked; used (`Uses > 0`); expiry unreadable; expired; live.

- [ ] **Step 1: Write the failing tests** `TestAnIssuedGrantIsLive`, `TestAnUnusedGrantPastExpiryIsSaid`, `TestAGrantWithNoReadableExpiryIsNotLive`, `TestARevokedGrantNamesWhoRevokedIt`, `TestADelegatedGrantCarriesItsLineage`, `TestARefusedRequestIsNotAGrant`, `TestGrantsSayWhenOlderEventsAreLeftOut` (`callReadCap = 1`).
- [ ] **Step 2: Run** `go test ./internal/api/ -run Grant` — expected: fails to compile.
- [ ] **Step 3: Implement.** `GrantExpires` is RFC 3339 and `Lineage` is already first delegator first (`grant_record.go`).
- [ ] **Step 4: Run** — expected: `ok`.
- [ ] **Step 5: Commit** "Serve the life of each grant".

### Task 5: The Resources pages

**Files:**
- Create: `internal/dashboardui/web/resources.js`, `tests/test_console_resources.cjs`
- Modify: `web/nav.js`, `web/v4.html`, `tests/test_console_nav.cjs`, `api/ui_token_test.go`, `run_all_tests.bat`

**Interfaces:**
- Consumes: `GET /api/v1/resources`, `GET /api/v1/discovery/shadow-it/findings`, the shell's `register`, `getJSON`, `epoch`.
- Produces: `BapResources {apis(data), databases(data), mcp(findings), credentials(data), mount(shell)}`; pages `resources/apis` (AV), `resources/databases` (AV), `resources/mcp` (A), `resources/credentials` (AV), menu "Resources" before "Access".

Credentials lists who holds what: each API (gateway, variable name, header), each bucket (gateway assumes the role ARN), GitHub (gateway), database certificates (short-lived, signed by the control plane's CA).

- [ ] **Step 1: Write the failing tests:** escaping of every reported string; "not reported since" for a stale gateway; "No gateway has reported." for none; "not reported" when a list is absent; MCP keeps only `UNMANAGED_LOCAL_MCP_SERVER` and says governed servers are not listed; viewer's pages include three Resources pages, administrator's four.
- [ ] **Step 2: Run** `node tests\test_console_resources.cjs` — expected: fails, module not found.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it and `node tests\test_console_nav.cjs` — expected: no output, exit 0.
- [ ] **Step 5: Commit** "Add Resources to console v4".

### Task 6: The Grants and Delegation pages

**Files:**
- Create: `web/grants.js`, `tests/test_console_grants.cjs`
- Modify: `web/nav.js`, `web/v4.html`, `tests/test_console_nav.cjs`, `api/ui_token_test.go`, `api/console_roles_test.go`, `run_all_tests.bat`

**Interfaces:**
- Consumes: `GET /api/v1/access/grants`, `POST /api/v1/grants/revoke`, `POST /api/v1/instances/revoke` (use the request bodies `v4.js` already sends), the shell's `confirm`, `post`, `role`.
- Produces: `BapGrants {grants(data, admin), delegation(data, admin), mount(shell)}`; pages `access/grants` (AV, first Access page) and `access/delegation` (AV).

Grants: one row per grant with its state in words and issued → expires → used. Delegation: grants with more than one instance in `lineage`, grouped under the first, indented by depth.

- [ ] **Step 1: Write the failing tests:** state words ("Live, not used", "Used 1 of 1", "Expired, never used", "Revoked by <who>", "Expiry unknown"); revoke buttons only for an administrator and only on live grants; button text "Revoke this grant" and "Revoke this agent and its children"; a chain of three draws three levels; truncated data says older events are left out. Add `/api/v1/access/grants` and `/api/v1/resources` to the Enclave refusal list in `TestTheServerRefusesWhatV4Hides`.
- [ ] **Step 2: Run** `node tests\test_console_grants.cjs` — expected: fails, module not found.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the console tests and `go test ./internal/api/ ./internal/dashboardui/` — expected: all pass.
- [ ] **Step 5: Commit** "Add grant and delegation views to console v4".
