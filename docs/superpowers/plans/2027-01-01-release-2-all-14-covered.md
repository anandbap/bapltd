# Release 2: All 14 Covered Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Build one task per session.

**Goal:** Every one of the 14 requirements (R1 to R14) has a check that runs, and none says "Not covered".

**Architecture:** BAP puts model calls, retrieval calls and cloud workloads behind the decision path it already has. The gateway stays the only place that holds credentials. The control plane stays the only place that decides.

**Tech Stack:** Go 1.27.5 standard library, the existing `pkg/jose`, PostgreSQL for the retrieval sample. No new dependency.

**Spec:** https://claude.ai/artifact/QWouckg8K3vzGj8bw9kNhX , section Release 2. Needs Release 1 finished.

## Global Constraints

- Short paths: `internal/…` and `cmd/server/…` mean under `bap-controlplane/`. `web/…` means `bap-controlplane/internal/dashboardui/web/`. `pkg/…` means `bap-controlplane/pkg/…`. "Both route files" are `internal/api/ui.go` and `internal/dashboardui/server.go`. `requirements.json` and `capabilities.json` are in `internal/assurance/`.
- All Global Constraints of `2027-01-01-release-1-one-product.md` apply.
- **Every shell command in this plan is run by a person**, in PowerShell, from the repository root.
- Each task ends with its R line in `bap-controlplane/internal/assurance/requirements.json` changed from a `gap` to an `expect`, and a function of that id in `scripts/scorecard_demo.py` that proves it.
- Tests use the fake model and fake identity issuers. No test calls a paid service.
- Model traffic passes through unchanged. Do not keep a list of allowed `anthropic-*` headers or body fields.

## Review Focus

1. Access is revoked while a model answer is streaming. The stream ends in a few seconds. (Task 2.2)
2. Two calls start together near the daily limit. Both may finish, then the next is refused, and the screen says so. (Task 2.3)
3. A live lookup is slow or fails. The call is refused, not allowed. (Task 2.7)
4. A GitHub workflow from a fork or another branch asks for access. It is refused. (Task 2.5)
5. An MCP server adds a tool or changes a tool's description. The tool is off until an admin turns it on. (Task 2.6)

## Decisions for you to check

| Decision | Why | Cost if wrong |
|---|---|---|
| Only Claude-style model calls (`/v1/messages`) in this release | It is the agent you have proven | Other providers need their own path later |
| **Model calls through BAP are billed to an API account, not to a person's Claude subscription** | This is how Claude Code works with a gateway | A new running cost. Use the fake model until you accept it |
| Cloud sign-in accepts any OIDC issuer you name | One feature covers GitHub Actions and AWS | You must enter the exact claims yourself |
| One new rule form writes to the rule types that exist | The decision code stays as it is | The form cannot express everything Cedar can |
| B12 (own Windows account per agent) starts with a test that may say "stop" | It can break agent sign-in | R1, R3 and R4 keep a stated limit |

## Order

2.1 → 2.2 → 2.3 cover models. 2.4, 2.5 and 2.6 stand alone. 2.7 → 2.8 come next. 2.9 needs 2.1 and 2.6. 2.10 → 2.11 → 2.12 stand alone. 2.13 is last.

---

### Task 2.1: A short pass for model calls

**Files:**
- Create: `bap-controlplane/internal/api/model_token.go`, `internal/api/model_token_test.go`, `bap-edge/cmd/identity_model_token.go`, `bap-edge/cmd/identity_model_token_test.go`
- Modify: `internal/api/handlers.go` (routes), `internal/api/route_access_test.go`, `bap-edge/cmd/identity_cmd.go`, `docs/CLI_REFERENCE.md`

**Interfaces:**
- Consumes: `s.seal`, `s.open`, `proveKey`, the instance store.
- Produces: `POST /api/v1/model/token` with an instance key proof returns `{token, expires_in}`. The token starts with `bap_model_` and lives 10 minutes. `POST /api/v1/model/check` with `requireGatewayOrAdmin` takes `{token, model}` and returns `{allow, reason, instance_id, agent, user, call_id, remaining_tokens}`.
- Action and resource for rules: `model:call` and `model:<model name>`.
- Command: `bapedge identity model-token` prints only the token, so Claude Code can use it as `apiKeyHelper`.

- [ ] **Step 1: Write the failing tests.**

```go
func TestModelTokenNeedsTheInstanceKey(t *testing.T)      // wrong key: 401
func TestModelCheckRefusesARevokedInstance(t *testing.T)
func TestModelCheckRefusesWhileFrozen(t *testing.T)
func TestModelCheckFollowsTheGrantRules(t *testing.T)     // an allowed model passes, another is refused
func TestModelCheckRefusesAnOldToken(t *testing.T)        // 11 minutes later
func TestModelTokenCannotBeUsedForAnythingElse(t *testing.T) // refused as an MCP token and as a grant
```

- [ ] **Step 2: Run** `go -C bap-controlplane test ./internal/api -run Model`. Expected: FAIL.
- [ ] **Step 3: Build.** Give the token its own `seal` purpose, `model-token`.
- [ ] **Step 4: Run** `go -C bap-controlplane test ./...`, `go -C bap-edge test ./...`, `python scripts/check_cli_reference.py`. Expected: pass.
- [ ] **Step 5: Commit** with message `Issue short passes for model calls`.

### Task 2.2: The model gateway (R12, R10)

**Files:**
- Create: `bap-gateway/model.go`, `bap-gateway/model_test.go`
- Modify: `bap-gateway/main.go`, `bap-gateway/apis.go` (add `model` to `reservedAPIPrefixes`), `bap-gateway/mcp_cut.go` (share the recheck loop)

**Interfaces:**
- Consumes: `POST /api/v1/model/check`, `readSecret` from Task 1.10.
- Produces: `func modelRoutes(mux *http.ServeMux, upstream *url.URL, key func() (string, error), check modelChecker)`, `type modelChecker func(ctx context.Context, token, model string) (modelDecision, error)`, and `func watchCall(ctx context.Context, cancel context.CancelFunc, still func(context.Context) error)`, used by both MCP and model calls.
- Paths: `POST /model/v1/messages`, `POST /model/v1/messages/count_tokens`, `GET /model/v1/models`, `HEAD /model/api/hello`. Every other path is 404.

- [ ] **Step 1: Write the failing tests** against `internal/fakemodel` on an HTTP listener.

```go
func TestModelCallPassesHeadersAndBodyUnchanged(t *testing.T) // an unknown anthropic-beta value and an unknown body field arrive as sent
func TestModelCallSwapsThePassForTheRealKey(t *testing.T)     // upstream never sees bap_model_; the caller never sees the key
func TestModelStreamIsNotHeldBack(t *testing.T)               // the first event arrives before the upstream sends the second
func TestRevokedAgentLosesItsModelStream(t *testing.T)        // ends within 5 seconds
func TestModelErrorsComeBackUnchanged(t *testing.T)           // status 429, body, x-should-retry, anthropic-ratelimit-unified-*
func TestModelCallIsRefusedWhenControlPlaneIsDown(t *testing.T)
func TestModelCallBodyIsNotLogged(t *testing.T)
```

- [ ] **Step 2: Run** `go -C bap-gateway test ./... -run Model`. Expected: FAIL.
- [ ] **Step 3: Build.** Follow https://code.claude.com/docs/en/llm-gateway-protocol.md . Read it first, because it changes.
- [ ] **Step 4: Run** `go -C bap-gateway test -race ./...`. Expected: pass.
- [ ] **Step 5: Commit** with message `Add the model gateway`.

### Task 2.3: Model use, daily limit and setup

**Files:**
- Create: `internal/api/model_usage.go`, `internal/api/model_usage_test.go`, `web/models.js`, `tests/test_console_models.cjs`
- Modify: `bap-gateway/model.go`, `bap-edge/cmd/run_agent.go`, `internal/setup/store.go` (section `models`), `durability.go`

**Interfaces:**
- Produces: `POST /api/v1/model/usage` with `requireGatewayOrAdmin` takes `{call_id, model, input_tokens, output_tokens}`. Section `models`: `{"limits":[{"agent":"claude-code","model":"*","tokens_per_day":2000000}]}`.

- [ ] **Step 1: Write the failing tests.** Usage is read from `message_start` and `message_delta` in a stream, and from `usage` in a plain answer. A usage report with the same `call_id` counts once. A call after the limit gets 429 with "This agent reached its daily model limit." A broken stream still reports what it saw. The day starts at 00:00 UTC and the screen says so. Started agents get `ANTHROPIC_BASE_URL` and the `apiKeyHelper` only when the model gateway is turned on.
- [ ] **Step 2: Run** the new tests. Expected: FAIL.
- [ ] **Step 3: Build.** The Models page shows the models allowed, use today by agent, the limits, and this line: "Calls through BAP are billed to your API account." For managed machines, document `allowedProviders: ["customEndpoint"]` (Claude Code 2.1.285 or later).
- [ ] **Step 4: Run** all three Go test suites and `node tests/test_console_models.cjs`. Expected: pass.
- [ ] **Step 5: Commit** with message `Show and limit model use`.

### Task 2.4: Retrieval that respects the person (R14)

**Files:**
- Create: `internal/api/user_assertion.go`, `internal/api/user_assertion_test.go`, `examples/retrieval/README.md`, `examples/retrieval/schema.sql`, `examples/retrieval/server.py`, `tests/test_retrieval_example.py`
- Modify: `bap-gateway/mcp.go`, `bap-gateway/apis.go`, `scripts/scorecard_demo.py`, `requirements.json` (`rag-user-access`)

**Interfaces:**
- Produces: the consume and MCP check answers gain `user_assertion`, a JWT that lives 60 seconds with `iss`, `aud` (the resource), `sub`, `email`, `groups`, `call_id`, `exp`. It is signed with a key listed in `/.well-known/jwks.json`. The gateway sends it as `X-BAP-User-Assertion` and removes any header of that name sent by the agent.

- [ ] **Step 1: Write the failing tests.** An agent cannot send its own assertion. An assertion for resource A is refused by resource B. One older than 60 seconds is refused. When there is no signed-in person, none is sent and the sample server returns no rows. In the sample, user 1 and user 2 run the same search and each gets only their own documents.
- [ ] **Step 2: Run** `go -C bap-controlplane test ./internal/api -run Assertion` and `python -m pytest tests/test_retrieval_example.py -v`. Expected: FAIL.
- [ ] **Step 3: Build.** The sample filters rows in PostgreSQL with row-level security, before any text reaches the model. Its database role must not own the tables, because owners skip those rules.
- [ ] **Step 4: Run** both again, plus `go -C bap-gateway test ./...`. Expected: pass.
- [ ] **Step 5: Commit** with message `Pass the person to retrieval backends`.

### Task 2.5: Cloud workloads sign in without a key (R11)

**Files:**
- Create: `internal/workload/oidc.go`, `internal/workload/oidc_test.go`, `internal/api/workload_signin.go`, `internal/api/workload_signin_test.go`, `web/workloads.js`, `docs/CLOUD_SIGN_IN.md`
- Modify: `pkg/jose` (verify RS256 and ES384), `internal/api/federation.go`, `internal/setup/store.go` (section `workloads`), `durability.go`

**Interfaces:**

```go
type Trust struct {
	Name     string            `json:"name"`
	Issuer   string            `json:"issuer"`   // https, exact match
	Audience string            `json:"audience"` // exact match, required
	Claims   map[string]string `json:"claims"`   // exact match, at least one
	Agent    string            `json:"agent"`
}
func Verify(ctx context.Context, token string, trusts []Trust, keys KeySource, now time.Time) (Trust, map[string]any, error)
type KeySource interface { Key(ctx context.Context, issuer, kid string) (crypto.PublicKey, error) }
```

- The existing token exchange route accepts these tokens beside SPIFFE ones.

- [ ] **Step 1: Write the failing tests.** An exact match signs in. Each of these is refused: another issuer, another audience, an expired token, `alg` `none`, an HMAC algorithm, a key from another issuer, a fork's `repository`, another `ref`. A trust with no claims cannot be saved. Two trusts that match the same token are refused. Keys are fetched over https only, with a 5 second limit and a 1 MB cap, and are kept for up to 10 minutes.
- [ ] **Step 2: Run** `go -C bap-controlplane test ./internal/workload ./pkg/jose`. Expected: FAIL.
- [ ] **Step 3: Build.** Offer two presets. GitHub Actions: issuer `https://token.actions.githubusercontent.com`, claims `repository_id`, `ref` and `environment`. AWS: your account's own issuer, claim `sub` set to the role ARN. An AWS admin must first run `aws iam enable-outbound-web-identity-federation`.
- [ ] **Step 4: Run** `go -C bap-controlplane test ./...`. Expected: pass. Then run one real GitHub workflow against a test control plane, and add its output to the hand-over.
- [ ] **Step 5: Commit** with message `Let cloud workloads sign in`.

### Task 2.6: Many MCP servers, tools on and off

**Files:**
- Create: `bap-gateway/mcp_servers.go`, `bap-gateway/mcp_servers_test.go`, `internal/api/mcp_tools.go`, `internal/api/mcp_tools_test.go`, `web/mcp-tools.js`, `tests/test_console_mcp_tools.cjs`
- Modify: `bap-gateway/mcp.go`, `bap-gateway/config_pull.go`, `internal/setup/store.go`

**Interfaces:**
- Consumes: `mcp_servers` from Task 1.10.
- Produces: path `/mcp/<name>` per server. `POST /api/v1/gateway/mcp-tools` takes `{server, tools:[{name, description, digest}]}`, where `digest` is the SHA-256 of the name, description and input schema. Section `mcp_tools`: `{server: {tool: {digest, on}}}`. `func toolAllowed(server, tool, digest string) bool`.

- [ ] **Step 1: Write the failing tests.** Two servers on one gateway keep separate sessions and separate tokens. A token for server A is refused at server B. A new tool is off. A tool whose digest changed is off, and the page shows the old and new text. `tools/list` leaves out tools that are off. A direct `tools/call` of such a tool is refused. The one-server setup `BAP_MCP_RESOURCE` and `BAP_MCP_BACKEND` still works. On upgrade, tools already in use stay on and are marked "Check me".
- [ ] **Step 2: Run** `go -C bap-gateway test ./... -run MCP`. Expected: FAIL.
- [ ] **Step 3: Build.** The gateway lists tools at start, every 10 minutes, and when a server says its list changed.
- [ ] **Step 4: Run** the gateway and control plane suites and `node tests/test_console_mcp_tools.cjs`. Expected: pass.
- [ ] **Step 5: Commit** with message `Serve many MCP servers and approve each tool`.

### Task 2.7: Rules that use live data (R5)

**Files:**
- Create: `bap-gateway/facts.go`, `bap-gateway/facts_test.go`, `internal/api/call_facts_test.go`
- Modify: `internal/api/call_rules.go`, `bap-gateway/apis.go`, `bap-gateway/call_fields.go`, `web/setup.js`, `requirements.json` (`live-facts`)

**Interfaces:**
- Produces: an API config gains `facts: {"<name>": {"get": "/accounts/{account}", "field": "status"}}`. `{account}` comes only from checked call fields. `callRule` gains `facts map[string]fieldRule`. The consume request gains `facts map[string]string`. `func lookUpFacts(ctx context.Context, api apiConfig, need []string, fields map[string]string) (map[string]string, error)`.

- [ ] **Step 1: Write the failing tests.** A refund is allowed when the live `status` is `open`, and refused when it is `closed`. It is refused when the lookup takes over 2 seconds, returns an error, a redirect, or no such field. A value with `/`, `..` or `?` in `{account}` is escaped and cannot change the path. Facts sent by the agent are ignored. The lookup goes only to that API's own address. The audit record shows the fact that was used.
- [ ] **Step 2: Run** `go -C bap-gateway test ./... -run Fact`. Expected: FAIL.
- [ ] **Step 3: Build.** Do the lookup after the grant is verified and before it is consumed. Write one line in the docs: "The data can change in the moment between the lookup and the call."
- [ ] **Step 4: Run** both suites. Expected: pass.
- [ ] **Step 5: Commit** with message `Let rules use live data`.

### Task 2.8: Tasks from a ticket (R2)

**Files:**
- Create: `internal/api/task_sources.go`, `internal/api/task_sources_test.go`
- Modify: `internal/api/task_layer.go`, `internal/setup/store.go` (section `task_sources`), `web/setup.js`, `requirements.json` (`grant-task-binding`)

**Interfaces:**
- Produces: `POST /api/v1/tasks/from-source/{name}` with a signed body `{task_id, user, goal, actions, environments, expires_at, status}`. The header `X-BAP-Signature` is `sha256=` plus the HMAC-SHA256 of the timestamp, a dot and the raw body; `X-BAP-Timestamp` is Unix seconds. The signing secret comes from an environment variable named in the section. It calls `intentMgr.AttestIntent` when a session first uses the task.

- [ ] **Step 1: Write the failing tests.** A bad signature is refused. A timestamp over 5 minutes old is refused. A closed ticket ends the task, and the next call is refused. A task for user 1 cannot be used by user 2. A task never allows an action that the rules refuse. The same message sent twice makes one task.
- [ ] **Step 2: Run** `go -C bap-controlplane test ./internal/api -run TaskSource`. Expected: FAIL.
- [ ] **Step 3: Build.** Ship one generic signed webhook. Jira and ServiceNow can both send one through their own automation, so build no connector for them now.
- [ ] **Step 4: Run** `go -C bap-controlplane test ./...`. Expected: pass.
- [ ] **Step 5: Commit** with message `Accept tasks from a ticket system`.

### Task 2.9: One rule form (R11)

**Files:**
- Create: `docs/superpowers/specs/one-rule-form-design.md`, `internal/rules/rule.go`, `internal/rules/rule_test.go`, `internal/api/rules_routes.go`, `internal/api/rules_routes_test.go`, `web/rules.js`, `tests/test_console_rules.cjs`
- Modify: `internal/setup/store.go` (section `rules`), `requirements.json` (`one-policy-all-runtimes`)

**Interfaces:**

```go
type Rule struct {
	ID       string              `json:"id"`
	Agents   []string            `json:"agents"`
	People   []string            `json:"people"`   // groups; empty is everyone
	Actions  []string            `json:"actions"`
	Resource string              `json:"resource"`
	Effect   string              `json:"effect"`   // "allow", "ask" or "deny"
	Limits   map[string]Limit    `json:"limits,omitempty"`
	Until    string              `json:"until,omitempty"` // RFC 3339
}
type Limit struct {
	Type    string      `json:"type"`
	Max     json.Number `json:"max,omitempty"`
	Allowed []string    `json:"allowed,omitempty"`
}
type Compiled struct {
	Grant  json.RawMessage // the policy.GrantRules shape
	Calls  json.RawMessage // the call_rules section shape
	MCP    json.RawMessage // the mcp section "allow" shape
	Laptop json.RawMessage // the bap-layers layer shape
}
func Compile(rules []Rule) (Compiled, []string, error) // the strings are warnings in plain words
```

- [ ] **Step 1: Write the design first, two pages at most.** For each field above, say what it becomes in each of the four rule types, and what cannot be expressed. Ani reads and accepts it before Step 2.
- [ ] **Step 2: Write the failing tests.** `TestSameRuleSameAnswerEverywhere`: one table of 12 rules, each asked through a laptop check, an API call and an MCP call. All three must give the same answer. Deny wins over ask, and ask wins over allow. An expired rule allows nothing. A rule that one runtime cannot enforce gives a warning and is refused there, never allowed. Rules made by hand stay and show as "Made elsewhere".
- [ ] **Step 3: Run** `go -C bap-controlplane test ./internal/rules`. Expected: FAIL.
- [ ] **Step 4: Build.** Publish all four parts in one commit to the store, or none. Use the policy test from Task 1.11 before publishing.
- [ ] **Step 5: Run** all Go suites and `node tests/test_console_rules.cjs`. Expected: pass. Commit with message `Add one rule form for every runtime`.

### Task 2.10: Codex and Copilot started by BAP (R1, R3, R4)

**Files:** as named in `docs/superpowers/plans/2026-12-25-bap-run-copilot.md` and the Codex steps in `JIRAStories.md`.

- [ ] **Step 1: Prove Codex, no new code.** In Windows Sandbox: install with `bapedge managed install --clients codex`, start it through `bap run`, then check that reading `.env` is blocked, `git status` runs, and `git push` is handed over. Save the output in `docs/qualification/codex.md`.
- [ ] **Step 2: Run Task 1 of the Copilot plan.** It is a proof with a stop rule. If it says stop, write that in `docs/qualification/copilot.md` and mark Copilot "Watched, not contained" in `capabilities.json`.
- [ ] **Step 3: If it passes, build the rest of the Copilot plan** in its own sessions.
- [ ] **Step 4: Run** `go -C bap-edge test ./...`, `go -C copilot test ./...`, `python scripts/check_capability_claims.py`. Expected: pass. Commit with message `Prove Codex and Copilot under bap run`.

### Task 2.11: A separate Windows account for the agent (B12)

**Files:**
- Create: `scripts/spikes/separate_account_probe.ps1`, `docs/qualification/separate-account.md`, and, only if the probe passes, `docs/superpowers/specs/separate-agent-account-design.md`

- [ ] **Step 1: Write the probe.** It creates a local test account, starts Claude Code as that account in one workspace, and answers four questions: does sign-in work, can it edit the workspace, can it read the person's `.ssh` folder (must be no), and can it read the key of the identity service (must be no)? It removes the account at the end.
- [ ] **Step 2: A person reads the probe, then runs it** on a test machine as an administrator.
- [ ] **Step 3: Decide.** All four as wanted: write the design and a separate plan. Otherwise record the limit in `separate-account.md` and in the R1, R3 and R4 lines, then stop. Commit with message `Record the separate account result`.

### Task 2.12: Remaining key protection (B13)

- [ ] **Step 1: Start only if Task 2.11 passed.** Write its plan with superpowers:writing-plans from the B13 entry in `docs/BAP_SECURITY_BACKLOG.md`, because its design depends on the account design.
- [ ] **Step 2: If 2.11 did not pass,** change `agent-key-isolation` in `requirements.json` to say: "Another program run by the same Windows user can use the agent's key."

### Task 2.13: Prove the release

**Files:**
- Modify: `scripts/scorecard_demo.py`, `requirements.json`, `capabilities.json`, `CHANGELOG.md`
- Create: `docs/qualification/release-2.md`

- [ ] **Step 1: Write the failing test** `TestEveryRequirementHasARunnableCheck` in `internal/assurance`: each of R1 to R14 has at least one check with `expect`, and every check id has a function in `scorecard_demo.py`.
- [ ] **Step 2: Fill what is missing.** Keep honest gaps in place as limits. Do not delete a gap to make the page look better.
- [ ] **Step 3: Run** the full list from Task 1.14 Step 1 and `python scripts/scorecard_demo.py`. Expected: every check passes.
- [ ] **Step 4:** Record the result and the known limits in `release-2.md`. Commit with message `Record the Release 2 check`.

**Done when:** every R line has a passing check and none says "Not covered". A line may still show a stated limit.
