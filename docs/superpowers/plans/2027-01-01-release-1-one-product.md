# Release 1: One Product Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Build one task per session.

**Goal:** A new person adds an API, sets a limit, approves one call and stops an agent in one console, without opening a file.

**Architecture:** Setup that lives in files and environment variables today moves into one versioned store in the control plane. The v4 console becomes the only console and edits that store. The gateway pulls its API list from the control plane, but secrets stay on the gateway machine.

**Tech Stack:** Go 1.27.5 (standard library plus the modules already in each `go.mod`), plain JavaScript and CSS, Node for `.cjs` tests. No new dependency.

**Spec:** https://claude.ai/artifact/QWouckg8K3vzGj8bw9kNhX , section Release 1. Planned against commit `6d7df1f4` on `develop`.

## Global Constraints

- Short paths: `internal/…` and `cmd/server/…` mean under `bap-controlplane/`. `web/…` means `bap-controlplane/internal/dashboardui/web/`. `pkg/…` means `bap-controlplane/pkg/…`. "Both route files" are `internal/api/ui.go` and `internal/dashboardui/server.go`. `requirements.json` and `capabilities.json` are in `internal/assurance/`.
- `CLAUDE.md` rules apply. Agents read and edit. **Every shell command in this plan is run by a person**, in PowerShell, from the repository root.
- Never open `.env` files, keys or tokens. Never change `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `policy.cedar` or `.bap/pins.json`.
- No new dependency, no build step, no web framework. The console stays plain JavaScript.
- Every new route goes in the map in `bap-controlplane/internal/api/route_access_test.go`.
- Every new durable store goes in `checkpointStores()` and `addedStores` in `bap-controlplane/internal/api/durability.go`.
- Fail closed: when a setting cannot be read, the call is refused.
- A secret is never sent to the control plane, logged, or returned by an API. Only its name is.
- Every setting change records who made it with `adminName(r)`.
- Screen text uses short, plain sentences.

## Review Focus

1. Two admins save the same section at once. The second gets HTTP 409 and a "reload" message. Nothing is lost. (Task 1.6)
2. A call rules file is set and is broken. Calls are refused, and the screen says which file is broken. (Task 1.6)
3. The control plane is down when a gateway restarts. The gateway starts with no APIs, refuses calls and keeps retrying. (Task 1.10)
4. An API name, rule or agent name contains HTML. It shows as text. (Tasks 1.8, 1.12)
5. An old policy is restored while the freeze is on. The freeze stays on. (Task 1.11)

## Decisions for you to check

| Decision | Why | Cost if wrong |
|---|---|---|
| A file or environment variable still wins until an admin presses "Bring these settings into the console" | Existing installs keep working after the upgrade | One extra click per install |
| The gateway reads API secrets from its own machine only | The control plane never becomes a store of passwords | The admin runs one command on the gateway |
| Launchers move to `launchers/` and still ship in the wheel | `scripts/build_wheel.py` packs them today | A path change in some tests |
| The Teams message carries a link, not an approve button | A chat click does not prove who approved | One extra click |
| The licence change waits for you (Task 1.2) | It is a legal choice | The next release goes out as Apache 2.0 |

## Order

1.1 → 1.2 (waits for you) → 1.3 → 1.4 → 1.5 → 1.6 → 1.7 → 1.8 → 1.9 → 1.10 → 1.11 → 1.12 → 1.13 → 1.14. Tasks 1.3 and 1.11 can move. All others need the ones before them.

---

### Task 1.1: Make the product text match the code

**Files:**
- Modify: `bap-controlplane/internal/api/home_routes.go` (`homeSteps`), `bap-controlplane/internal/assurance/requirements.json`, `pyproject.toml`, `setup.py`, `python-agent/pyproject.toml`, `README.md`, `docs/PYTHON_SDK_GUIDE.md`
- Create: `CHANGELOG.md`, `tests/test_product_facts.py`
- Test: `bap-controlplane/internal/api/home_test.go`

**Interfaces:**
- Produces: `tests/test_product_facts.py`, which later tasks extend.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_product_facts.py
import pathlib, re
ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKAGES = ["pyproject.toml", "setup.py", "python-agent/pyproject.toml"]

def read(p): return (ROOT / p).read_text(encoding="utf-8")

def test_status_is_beta_everywhere():
    for p in PACKAGES:
        assert "Development Status :: 4 - Beta" in read(p), p
        assert "Production/Stable" not in read(p), p

def test_links_use_the_real_repository():
    for p in PACKAGES + ["README.md"]:
        assert "anandnomura" not in read(p), p
        assert "onrender.com" not in read(p), p

def test_sdk_guide_uses_only_real_names():
    guide = read("docs/PYTHON_SDK_GUIDE.md")
    for gone in ["governed_action", "record_prompt", "session.execute", "result.allowed"]:
        assert gone not in guide, gone

def test_changelog_names_the_current_version():
    version = re.search(r'^version\s*=\s*"([^"]+)"', read("pyproject.toml"), re.M).group(1)
    assert "## " + version in read("CHANGELOG.md")
```

```go
func TestHomeStepsDoNotCallBuiltWorkNotBuilt(t *testing.T) // homeSteps output contains no "Not built"
```

- [ ] **Step 2: Run them.** `python -m pytest tests/test_product_facts.py -v` and `go -C bap-controlplane test ./internal/api -run TestHomeSteps -v`. Expected: FAIL.
- [ ] **Step 3: Fix the text.** Home step 3 becomes: "Agents state a task before they act. You can require this in Setup." Link every package to `https://github.com/anandbap/bapltd`. In the SDK guide use the real names `set_prompt`, `exec`, `tool` and `is_allowed`. `CHANGELOG.md` has one entry per minor version from 1.13, taken from `git log`.
- [ ] **Step 4: Fix the R1 to R14 page.** In `requirements.json`, read the code behind the gaps `grant-task-binding`, `live-facts` and `api-call-approval`. Replace a gap with a check only where `scripts/scorecard_demo.py` has, or now gets, a function of that id that runs the check. For `live-facts`, keep the gap and reword it: "Rules see the request. They do not look up live data in the backend yet."
- [ ] **Step 5: Run.** `python -m pytest tests/test_product_facts.py -v`, `go -C bap-controlplane test ./...`, `python scripts/check_capability_claims.py`. Expected: all pass.
- [ ] **Step 6: Commit** with message `Make product text match the code`.

### Task 1.2: Change the licence (only after you confirm)

Do not start until you have (a) written confirmation that you own BAP and may sell it, and (b) chosen the free limit. Do it before the next version is published to PyPI.

**Files:**
- Modify: `LICENSE`, `NOTICE`, `CONTRIBUTING.md`, `README.md`, `pyproject.toml`, `setup.py`, `python-agent/pyproject.toml`, `tests/test_product_facts.py`
- Create: `COMMERCIAL.md`, `CLA.md`

- [ ] **Step 1: Write the failing test** `test_one_licence_everywhere`: `LICENSE` contains "Business Source License 1.1"; both `pyproject.toml` files contain `BUSL-1.1`; neither contains "Apache" or "Proprietary"; `README.md` does not contain "open source" without "source available" on the same line.
- [ ] **Step 2: You download the licence text** from https://spdx.org/licenses/BUSL-1.1.html . An agent must not type it from memory. Only the parameters may change.
- [ ] **Step 3: Fill in the parameters** and have a lawyer read them:
  - Licensor: you, or your company.
  - Additional Use Grant: "You may make production use of the Licensed Work if you are (a) a non-profit organisation or an educational institution, or (b) an organisation whose total revenue in its last financial year, together with all entities that control it, are controlled by it or are under common control with it, was below 10,000,000 US dollars."
  - Change Date: four years after the release of each version. Change License: Apache License, Version 2.0.
- [ ] **Step 4: Write `COMMERCIAL.md`** (who must buy, what they get, one contact address) and `CLA.md` (a contributor lets you license their work under any terms). Your employer uses BAP free of charge. Have the lawyer write that as a separate signed letter: free production use for the employer and its group companies, for all versions, with no end date. Keep the letter out of the repository. State in `NOTICE` that versions published earlier under Apache 2.0 stay under Apache 2.0.
- [ ] **Step 5: Run** `python -m pytest tests/test_product_facts.py -v`. Expected: PASS. Then commit with message `Change the licence to BUSL 1.1`.

### Task 1.3: Clean the top folder

**Files:**
- Move: `run_*.bat`, `run_*.ps1`, `run_*.sh` to `launchers/`; `demo_*` to `examples/demos/`; `a11.py` to `scripts/spikes/`
- Remove (a person does this): `file`, `tatus --short`, `inspector.html`, `inspector_v2.html`, `demo-report.html`, `pr-description.md`, `postquantum-chatgpt.md`
- Modify: `scripts/build_wheel.py` (`stage_copies()`), `scripts/sync_bat.py`, `bap/bap_doctor.py`, every test and doc that names a moved file
- Test: `tests/test_product_facts.py`

- [ ] **Step 1: Write the failing test** `test_top_folder_holds_only_known_files`: a list `ALLOWED_TOP_FILES` in the test names each permitted file. Any other file from `git ls-files` with no `/` in its path fails the test.
- [ ] **Step 2: Hand over the moves** as `git mv` commands, one line per group. Put the removals in a separate list. First search `tests`, `scripts`, `bap`, `docs` and `.github` for each name, one folder at a time, and list what still uses it.
- [ ] **Step 3: Update the references.** In `stage_copies()`, call `_source(lf, ("launchers", "", "copilot", "scripts"))`. The names inside the wheel do not change.
- [ ] **Step 4: Run** `python -m pytest tests -q` and `python scripts/build_wheel.py`. Expected: pass, and the wheel holds the same launcher names as before.
- [ ] **Step 5: Commit** with message `Tidy the top folder`.

### Task 1.4: One look

**Files:**
- Create: `bap-controlplane/internal/dashboardui/web/console.css`, `web/logo.svg`, `web/ui.js`, `tests/test_console_ui.cjs`
- Modify: `web/v4.html`, `internal/dashboardui/server.go`, `internal/api/ui.go`, `internal/api/page_style.go`

**Interfaces:**
- Produces: `BapUI` with `esc(text) -> string`, `loading(el)`, `empty(el, title, actionLabel?, onAction?)`, `failed(el, message, onRetry)`, `table(el, columns, rows)`, `field({id, label, hint, type, value, options, required}) -> htmlString`, `readForm(el) -> object`, `fieldErrors(el, {id: message})`. It uses the existing module pattern and `module.exports` for Node.
- CSS classes: `.btn .btn-primary .btn-danger .card .table .form-row .badge .empty .banner .side`.

- [ ] **Step 1: Write the failing tests** in `tests/test_console_ui.cjs`: `esc('<img>')` is `&lt;img&gt;`; `table` with no rows shows the empty state; `failed` shows a "Try again" button; `field` links `label for` to the input `id` and the hint by `aria-describedby`; `fieldErrors` sets `aria-invalid="true"`.
- [ ] **Step 2: Run** `node tests/test_console_ui.cjs`. Expected: FAIL, module not found.
- [ ] **Step 3: Build.** Move the inline CSS of `v4.html` into `console.css` and keep its colour variables. Serve the three files from both route files, the same way `nav.js` is served. Put the menu on the left and let it fold at 800 px. Set the product name to "BAP" in `v4.html` and in `pageStyle`, which says "Agent Watch" today.
- [ ] **Step 4: Run** `node tests/test_console_ui.cjs`, all `tests/test_console_*.cjs`, and `go -C bap-controlplane test ./...`. Expected: pass.
- [ ] **Step 5: Look at it.** Open every menu at 1440, 1024 and 390 px wide. Expected: no sideways scroll, and every list shows a loading, empty or error state.
- [ ] **Step 6: Commit** with message `Give the console one look`.

### Task 1.5: One console

**Files:**
- Modify: `internal/api/ui.go`, `internal/dashboardui/server.go`, `cmd/server/main.go:713`, `bap-edge/cmd/status_sections.go:39`, `internal/api/call_rules.go:173`, `web/v4.js`, `web/nav.js`, `.github/workflows/ci.yml`
- Remove (a person does this): the v2 and v3 pages and the scripts only they use
- Test: `internal/dashboardui/server_test.go`, `internal/api/route_access_test.go`, `bap-edge/cmd/status_sections_test.go`, `tests/test_console_nav.cjs`

- [ ] **Step 1: Write the failing tests.**

```go
func TestDashboardServesTheOneConsole(t *testing.T)   // GET /dashboard/ is 200 and holds id="homeWaiting"
func TestOldConsoleAddressesRedirect(t *testing.T)    // /dashboard/v2/, /dashboard/v3/, /dashboard/v4/ are 302 to /dashboard/
func TestOldPagesRedirectIntoTheConsole(t *testing.T) // /agents -> /dashboard/#agents ; /write-approvals -> /dashboard/#inbox
```

- [ ] **Step 2: List what v3 can do that v4 cannot.** Use the `DROPPED` list in `tests/test_console_parity.cjs`. Put the list in your hand-over. Move a feature to v4 when an admin needs it to run BAP.
- [ ] **Step 3: Build.** `/agents/app.js` stays, because v4 loads it. Until Task 1.12 exists, `#inbox` shows the current approvals. The sign-in callback returns to `/dashboard/#inbox`.
- [ ] **Step 4: Sort the tests.** Port the cases in `test_v3_controls.cjs`, `test_v3_admin.cjs`, `test_v3_roles.cjs` and `test_activity_metrics.cjs` to v4 before the v3 files go. In CI, replace the five named tests with every `tests/test_console_*.cjs`, `test_defense_showcase.cjs` and `test_live_defense.cjs`.
- [ ] **Step 5: Run** `go -C bap-controlplane test ./...`, `go -C bap-edge test ./...`, and every `.cjs` test. Expected: pass, and no file under `bap-controlplane` names `v3.html`.
- [ ] **Step 6: Commit** with message `Keep one console`.

### Task 1.6: A store for setup

**Files:**
- Create: `bap-controlplane/internal/setup/store.go`, `internal/setup/store_test.go`, `internal/api/setup_routes.go`, `internal/api/setup_routes_test.go`
- Modify: `internal/api/durability.go`, `internal/api/call_rules.go`, `internal/api/task_layer.go`, `internal/api/handlers.go` (routes), `internal/api/route_access_test.go`

**Interfaces:**
- Produces:

```go
package setup

const (
	CallRules = "call_rules"
	Tasks     = "tasks"
	Gateways  = "gateways"
	MCP       = "mcp"
	Agents    = "agents"
	APIs      = "apis"
)

type Section struct {
	Version   int             `json:"version"`
	Data      json.RawMessage `json:"data"`
	UpdatedBy string          `json:"updated_by"`
	UpdatedAt time.Time       `json:"updated_at"`
}

var ErrConflict = errors.New("someone else changed this setting; reload and try again")

func NewStore() *Store
func (s *Store) Get(name string) (Section, bool)
func (s *Store) Put(name string, data json.RawMessage, expected int, by string, now time.Time) (Section, error)
func (s *Store) MarshalCheckpoint() ([]byte, error)
func (s *Store) RestoreCheckpoint(raw []byte) error
```

- In package `api`: `func (s *Server) setupSource(name string) (source, path string)` returns `"console"`, `"file"` or `"none"`. `func (s *Server) callRules() ([]callRule, error)`. `func (s *Server) taskRequired() bool`.
- Routes, all `requireAdminAuth` except GET, which is `requireAdminViewer`: `GET /api/v1/setup/{section}` returns `{source, path, version, data, updated_by, updated_at, error}`; `PUT /api/v1/setup/{section}` takes `{expected_version, data}`; `POST /api/v1/setup/{section}/import`.

- [ ] **Step 1: Write the failing tests.**

```go
func TestPutRejectsAnOldVersion(t *testing.T)            // second Put with expected 0 returns ErrConflict; the first value stays
func TestStoreSurvivesACheckpoint(t *testing.T)          // Marshal then Restore gives equal sections
func TestSetupConflictIs409(t *testing.T)
func TestSetupIsReadOnlyWhileAFileIsSet(t *testing.T)    // PUT returns 409 and names the import button; source is "file"
func TestImportMovesTheFileIntoTheConsole(t *testing.T)  // after import source is "console"; editing the file changes nothing
func TestBrokenRulesFileStillRefusesCalls(t *testing.T)  // gateCall refuses; GET shows error and path
func TestTaskSwitchFromTheConsoleTakesEffect(t *testing.T) // {"required":true}: a call with no task is refused
func TestSetupChangeIsInTheAuditLog(t *testing.T)        // names the admin and the section
func TestViewerCannotChangeSetup(t *testing.T)           // 403
```

- [ ] **Step 2: Run** `go -C bap-controlplane test ./internal/setup ./internal/api -run "Setup|Store|Import|BrokenRules|TaskSwitch|Put"`. Expected: FAIL to compile.
- [ ] **Step 3: Build.** Move every reader of `callRulesFile()` and `BAP_REQUIRE_TASK` to the two new functions. Check data with the same code that checks the files today, so both refuse the same input. Start a new install with no sections, which means today's behaviour.
- [ ] **Step 4: Run** `go -C bap-controlplane test ./...`. Expected: pass.
- [ ] **Step 5: Commit** with message `Keep setup in the control plane`.

### Task 1.7: Gateways, MCP servers and approved agents in the store

**Files:**
- Modify: `internal/api/gateways.go`, `internal/api/mcp_oauth.go`, `internal/api/oauth.go`, `internal/api/durability.go`, `internal/api/discovery_api.go`, `internal/api/setup_routes.go`, `cmd/server/main.go`
- Test: `internal/api/setup_gateways_test.go`, `internal/api/setup_mcp_test.go`, `internal/api/setup_agents_test.go` (create all three)

**Interfaces:**
- Consumes: `setup.Store`, `setupSource`.
- Produces: `func (s *Server) gateways() ([]registeredGateway, error)`; `func (s *Server) mcpSettings() *mcpConfig`, which replaces every read of `s.mcp`; `func (s *Server) approvedAgents() (discoveryRegistry, error)`, where `discoveryRegistry` is the file's current shape.
- Routes: `POST /api/v1/setup/gateways/keys` takes `{id, resources}` and returns `{id, key}` once. `POST /api/v1/setup/gateways/{id}/revoke`.

- [ ] **Step 1: Write the failing tests.**

```go
func TestNewGatewayKeyIsShownOnce(t *testing.T)            // GET holds key_sha256 and never the key
func TestRevokedGatewayIsRefusedAtOnce(t *testing.T)
func TestSharedGatewayTokenStopsOnceAGatewayIsAdded(t *testing.T) // same as the file behaviour today
func TestMCPServerAddedInTheConsoleWorksWithoutARestart(t *testing.T)
func TestRemovedMCPServerRefusesItsOldTokens(t *testing.T)
func TestApprovedAgentChangesTheDiscoveryList(t *testing.T)
```

- [ ] **Step 2: Run them.** Expected: FAIL to compile.
- [ ] **Step 3: Build.** Split `LoadMCPConfig` so that `parseMCPConfig(raw []byte) (*mcpConfig, error)` does the checks for both the file and the store. Read `mcpSettings()` once per request, so one request never sees two versions.
- [ ] **Step 4: Run** `go -C bap-controlplane test ./...` and `go -C bap-controlplane test -race ./internal/api ./internal/setup`. Expected: pass.
- [ ] **Step 5: Commit** with message `Manage gateways, MCP servers and agents in the control plane`.

### Task 1.8: Setup screens

**Files:**
- Create: `web/setup.js`, `tests/test_console_setup.cjs`
- Modify: `web/v4.html`, `web/v4.js` (module list), `web/nav.js` (`PAGES`), both route files

**Interfaces:**
- Consumes: `BapUI`, the routes of Tasks 1.6 and 1.7.
- Produces: `BapSetup` with `mount(shell)`, `limitToRule(form) -> callRule`, `ruleToSentence(rule) -> string`.

- [ ] **Step 1: Write the failing tests.** `limitToRule({action:'pay', resource:'api:payments', field:'amount', max:'500'})` gives `{action:'pay', resource:'api:payments', fields:{amount:{type:'number', max:500}}}` (use the exact type names that `fieldRule` accepts in `call_rules.go`). `ruleToSentence` of that gives "pay on api:payments: amount is at most 500." A 409 shows "Someone else changed this. Reload to see it." and keeps the typed values. A `file` source disables the form and shows "Bring these settings into the console". A rule that holds `<b>` shows as text.
- [ ] **Step 2: Run** `node tests/test_console_setup.cjs`. Expected: FAIL.
- [ ] **Step 3: Build five pages** under Setup: Call limits, Tasks, Gateways, MCP servers, Approved agents. Each has a list, an Add form, Edit, and Remove with a confirm step. The gateway key shows once with a Copy button and the line "You cannot see this key again."
- [ ] **Step 4: Run** `node tests/test_console_setup.cjs` and `node tests/test_console_nav.cjs`. Expected: pass. Check each page by hand in the browser.
- [ ] **Step 5: Commit** with message `Add setup screens`.

### Task 1.9: Home answers three questions

**Files:**
- Modify: `web/home.js`, `web/v4.html`, `internal/api/home_routes.go`
- Create: `web/freeze.js`
- Test: `tests/test_console_home.cjs`, `internal/api/home_test.go`

**Interfaces:**
- Produces: `GET /api/v1/home` keeps its current fields and adds `needs_me {count, items}`, `stopped {count, items}` and `not_covered [{title, why, link}]`. An item is `{title, when, link}`. At most five items each.

- [ ] **Step 1: Write the failing tests.** Home shows "Needs me", "Stopped" and "Not covered" in that order. With nothing waiting it says "Nothing needs you now." A failed request shows the error state, never "Nothing needs you now." `#freeze` has its own page and Home links to it. In Go: a waiting call approval, a waiting agent program and a waiting access request each add to `needs_me.count`.
- [ ] **Step 2: Run** `node tests/test_console_home.cjs`. Expected: FAIL.
- [ ] **Step 3: Build.** Move `setFreeze` to the Freeze page. It asks for a reason and says what will stop.
- [ ] **Step 4: Run** both test files. Expected: pass.
- [ ] **Step 5: Commit** with message `Make Home say what needs attention`.

### Task 1.10: The gateway pulls its API list

**Files:**
- Create: `bap-gateway/config_pull.go`, `bap-gateway/config_pull_test.go`, `bap-gateway/secrets.go`, `bap-gateway/secrets_test.go`, `internal/api/gateway_config.go`, `internal/api/gateway_config_test.go`
- Modify: `bap-gateway/apis.go`, `bap-gateway/report.go`, `bap-gateway/main.go`, `internal/api/route_access_test.go`, the gateway report handler

**Interfaces:**
- Produces, control plane: `GET /api/v1/gateway/config` with `requireGatewayOrAdmin` returns `{version, apis:[{name,url,secret_name,token_header,actions,fields}], mcp_servers:[{name,resource,url}]}`, limited to the calling gateway.
- Produces, gateway:

```go
type apiTable struct{ current atomic.Pointer[http.ServeMux] }
func (t *apiTable) ServeHTTP(w http.ResponseWriter, r *http.Request) // no table yet: 503 "This gateway has no settings yet."
func pullConfig(ctx context.Context, client *http.Client, base, token string) (gatewayConfig, error)
func (g *gatewayState) apply(cfg gatewayConfig, secret func(string) (string, error)) []apiStatus
type apiStatus struct {
	Name              string `json:"name"`
	CredentialPresent bool   `json:"credential_present"`
	Problem           string `json:"problem,omitempty"`
}
func readSecret(dir, name string) (string, error) // name must match ^[A-Z][A-Z0-9_]{0,63}$
```

- Command: `bapgateway secret set NAME` reads the value from standard input and writes it to an owner-only file.

- [ ] **Step 1: Write the failing tests.**

```go
func TestGatewaySeesOnlyItsOwnAPIs(t *testing.T)
func TestConfigNeverHoldsASecretValue(t *testing.T)
func TestChangedConfigTakesEffectWithoutARestart(t *testing.T)
func TestAPIWithoutItsSecretIsOffAndOthersWork(t *testing.T) // 503 for that API, 200 for the other
func TestControlPlaneDownAtStartRefusesCalls(t *testing.T)   // 503, then 200 after it returns
func TestControlPlaneDownLaterKeepsTheLastConfig(t *testing.T)
func TestAPIsFileWinsOverThePulledConfig(t *testing.T)
func TestSecretNameCannotLeaveTheFolder(t *testing.T)        // "../X" is refused
func TestReservedAPINamesAreRefused(t *testing.T)            // every entry in reservedAPIPrefixes
```

- [ ] **Step 2: Run** `go -C bap-gateway test ./...`. Expected: FAIL to compile.
- [ ] **Step 3: Build.** Pull every 15 seconds. Read a secret from the environment first, then from the folder in `BAP_GATEWAY_SECRETS_DIR`. Reports add the `apiStatus` list. The report decoder refuses unknown fields, so **upgrade the control plane before the gateways** and write that in `CHANGELOG.md`. On Windows, set the file rights the way the repository already does for owner-only files. Find that helper first and reuse it.
- [ ] **Step 4: Run** `go -C bap-gateway test -race ./...` and `go -C bap-controlplane test ./...`. Expected: pass.
- [ ] **Step 5: Commit** with message `Let the gateway pull its API list`.

### Task 1.11: Policy test, history and restore

**Files:**
- Create: `internal/policy/history.go`, `internal/policy/history_test.go`, `internal/api/policy_history_routes.go`, `internal/api/policy_history_routes_test.go`, `web/policy.js`, `tests/test_console_policy.cjs`
- Modify: `internal/policy/store.go`, `internal/policy/checkpoint.go`, `internal/api/handlers.go` (`handleDeployCedarPolicy`)

**Interfaces:**

```go
type PastPolicy struct {
	Version uint64    `json:"version"`
	Cedar   string    `json:"policy_cedar"`
	Schema  string    `json:"schema_json"`
	Digest  string    `json:"digest"`
	By      string    `json:"by"`
	Reason  string    `json:"reason"`
	At      time.Time `json:"at"`
}
func (s *Store) History() []PastPolicy // newest first, last 100
func (s *Store) Restore(version, expected uint64, by, reason string, now time.Time) (Bundle, error)
```

- Routes: `GET /api/v1/policy/history` (viewer), `POST /api/v1/policy/restore` `{version, expected_version, reason}` (admin).

- [ ] **Step 1: Write the failing tests.** `TestRestoreMakesANewVersion` (the number goes up, the text equals the old text). `TestRestoreKeepsTheFreezeOn`. `TestRestoreRefusesAnOldExpectedVersion`. `TestHistorySurvivesACheckpoint`. `TestCheckpointWithoutHistoryStillLoads`. `TestDeployRecordsTheRealAdmin` (the audit line holds `adminName(r)`, not "system-admin").
- [ ] **Step 2: Run** `go -C bap-controlplane test ./internal/policy ./internal/api -run "Restore|History|DeployRecords"`. Expected: FAIL.
- [ ] **Step 3: Build.** The page has an editor, a "Test against recent calls" button that uses `handleSimulateCedarPolicy`, a list of what would change, then Publish with a reason. History shows who, when, why, a line-by-line difference and Restore. Restore always shows the test result first.
- [ ] **Step 4: Run** `go -C bap-controlplane test ./...` and `node tests/test_console_policy.cjs`. Expected: pass.
- [ ] **Step 5: Commit** with message `Add policy history and restore`.

### Task 1.12: Add an API in the console

**Files:**
- Create: `bap-layers/openapi/openapi.go`, `bap-layers/openapi/openapi_test.go`, `internal/api/setup_apis.go`, `internal/api/setup_apis_test.go`, `web/add-api.js`, `tests/test_console_add_api.cjs`
- Modify: `bap-gateway/openapi.go`, `bap-gateway/go.mod` (add `bap-layers` with `replace bap-layers => ../bap-layers`, as `bap-edge/go.mod` does)

**Interfaces:**
- Consumes: the `apis` section, `apiStatus` from gateway reports.
- Produces: `func Import(raw []byte, name, backend, secretName string) (API, []string, error)` in `bap-layers/openapi`; `importOpenAPI` in the gateway calls it. Route `POST /api/v1/setup/apis/preview` `{name, url, secret_name, openapi}` returns `{api, skipped}` and saves nothing. Route `POST /api/v1/setup/check` `{agent, action, resource, fields}` returns `{decision, reasons}` from the real rules and calls nothing.

- [ ] **Step 1: Write the failing tests.** The old and new importers give equal output for every fixture in `bap-gateway/openapi_test.go`. Preview refuses a file above 1 MB, a URL that is not https (localhost is allowed) and a reserved name. Preview never makes a network call. The wizard shows skipped operations with their reason. An API name that holds HTML shows as text.
- [ ] **Step 2: Run** `go -C bap-layers test ./...` and `node tests/test_console_add_api.cjs`. Expected: FAIL.
- [ ] **Step 3: Build four steps.** (1) Name, address, gateway. (2) Upload or paste the OpenAPI JSON file, or type actions by hand. (3) Choose who may use each action, a limit, and "Ask a person each time". (4) Show the exact command `bapgateway secret set NAME`, then wait until the gateway reports `credential_present`. The last screen says "Ready" and has "Check a call", with the line "This checks the rules. It does not call the API." The same wizard adds an MCP server, without step 2.
- [ ] **Step 4: Run** `go -C bap-layers test ./...`, `go -C bap-gateway test ./...`, `go -C bap-controlplane test ./...`, and the `.cjs` test. Expected: pass.
- [ ] **Step 5: Commit** with message `Add APIs from the console`.

### Task 1.13: One inbox

**Files:**
- Create: `internal/api/inbox.go`, `internal/api/inbox_test.go`, `internal/api/teams_notify.go`, `internal/api/teams_notify_test.go`, `web/inbox.js`, `tests/test_console_inbox.cjs`
- Modify: `internal/passkey/store.go`, `web/nav.js`, `web/v4.js`, `route_access_test.go`

**Interfaces:**

```go
type inboxItem struct {
	Kind      string    `json:"kind"` // call, access, escalation, agent_program, workstation
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Who       string    `json:"who"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	DecideAt  string    `json:"decide_at"`  // the endpoint that exists today for this kind
	CanDecide bool      `json:"can_decide"` // false for workstation items
}
func (s *Server) inboxFor(r *http.Request) ([]inboxItem, error)
// in internal/passkey/store.go
func (s *Store) ListPending() []PendingRequest // unanswered and not expired, oldest first
func teamsCard(title, link string) ([]byte, error)
```

- Route: `GET /api/v1/inbox`, viewer. Decisions keep using the endpoints that exist today, so their sign-in and second-factor checks stay.

- [ ] **Step 1: Write the failing tests.** All five kinds show, oldest first. An expired item does not show. A workstation item has `can_decide` false and the text "Waiting for this person's passkey." A viewer sees items with `can_decide` false. One broken source returns the others plus a visible warning. `teamsCard` holds the title and a link to `/dashboard/#inbox/<kind>/<id>`, and no request fields and no approve action. A failed Teams post never delays or changes the call. After sign-in the person returns to the same item.
- [ ] **Step 2: Run** `go -C bap-controlplane test ./internal/api -run "Inbox|Teams"`. Expected: FAIL to compile.
- [ ] **Step 3: Build.** Read the webhook address from `BAP_TEAMS_WEBHOOK_URL`. It is a secret, so show only "Set" or "Not set". Use a Teams Workflows webhook with an Adaptive Card, because Microsoft is retiring Office 365 connectors. Confirm the card format at https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook before you write `teamsCard`.
- [ ] **Step 4: Run** `go -C bap-controlplane test ./...` and `node tests/test_console_inbox.cjs`. Expected: pass. Send one real card to a test channel by hand.
- [ ] **Step 5: Commit** with message `Put every approval in one inbox`.

### Task 1.14: Prove the release

**Files:**
- Create: `docs/qualification/release-1.md`
- Modify: `CHANGELOG.md`

- [ ] **Step 1: Run everything once:** `go test ./...` in `bap-controlplane`, `bap-edge`, `bap-gateway`, `bap-layers`, `cchook` and `copilot` (each with `go -C <folder>`), `python -m pytest tests -q`, every `.cjs` test, `python scripts/check_cli_reference.py`, `python scripts/check_capability_claims.py`, `python scripts/identity_demo.py --strict`.
- [ ] **Step 2: Upgrade test.** Start the new control plane on a copy of an existing database with the old files still set. Expected: same decisions as before, and each Setup page says the settings come from a file.
- [ ] **Step 3: The real test.** Give the console to a person who has not seen it. They add an API, set a limit, approve one call and stop an agent. They open no file except to run the one gateway command. Write down the time and each place they got stuck.
- [ ] **Step 4:** Record the results in `release-1.md`. Mark only what you saw work as PASS. Commit with message `Record the Release 1 check`.

**Done when:** Step 3 succeeds with no help.
