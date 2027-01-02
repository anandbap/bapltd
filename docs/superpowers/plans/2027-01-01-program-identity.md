# Program Identity and Gateway Pull Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A program proves who it is, and the gateway pulls its permission from the control plane. The program never fetches or holds a grant.

**Architecture:** The identity service gives each run a short, key-bound identity token and attaches it through a local proxy. The gateway checks the proof, then asks the control plane to decide. The control plane issues and spends a one-use grant inside that call.

**Tech Stack:** Go (bap-controlplane, bap-edge, bap-gateway, cchook), plain JS console.

**Spec:** "What the owner asked for".

## What the owner asked for

1. Programs, including scripts, are identified by a hash of their code.
2. A registered program in a standard place gets an enterprise SPIFFE workload ID. Others get a local ID that cannot be workload verified.
3. The gateway decides whether to accept a local ID.
4. The gateway pulls permission from the control plane. The agent does not fetch or present grants.
5. Nothing reaches a guarded resource without permission.
6. Commands: a local `git commit` runs. `rm` and `git reset` are run by the user. `git push` needs a person's approval. Calling an LLM or another network service needs permission.
7. What BAP cannot understand is handed to the user, not run and not flatly denied.

## What exists (read in the code, not yet run for this plan)

| Piece | Where | Proven by |
|---|---|---|
| Approve a program or script by hash | `bap-controlplane/internal/policy/agent_approvals.go` | Task 0 |
| Accepted script launch forms | `bap-edge/internal/identityd/fingerprint.go` | Task 0 |
| Instance SPIFFE ID and key | `bap-controlplane/internal/instances/registry.go` | Task 0 |
| A subagent gets only what it and its parents are allowed | `lineageRefusal` in `api/grant_rules.go` | Task 0 |
| Find the calling process on a loopback connection | `callerPID` in `identityd/service.go` | Task 0 |
| Gateway spends each grant at the control plane | `introspectUse` in `bap-gateway/grantverify.go` | Task 0 |
| Gateway minimum assurance | `bap-gateway/assurance.go` | Task 0 |

**Gaps:** the install place is not checked; there is no enterprise or local mark; a script an agent starts is treated as the agent; the JWT-SVID has no key binding, so it cannot be used for this; a program must fetch and present its own grant.

## Global Constraints

- Never open `.env` files, keys or tokens. Never change `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `policy.cedar` or `.bap/pins.json`. If a task needs such a change, give the owner the exact text.
- Tier values are exactly `enterprise` and `local`. A missing tier is `local`.
- The control plane decides the tier and every permission. A caller or gateway cannot claim either.
- The identity token type is `bap-id+jwt`, lives 5 minutes and is bound to the instance key (`cnf.jkt`).
- Every failure refuses: no control plane, no decision, no request.
- Existing grant flows keep working. Gateway default is `--identity any`.
- The three `jose` packages stay identical.
- Short, plain sentences in screen text, docs and messages.
- A person runs tests, git and builds.

## Review Focus

1. An identity token copied to another process or machine is useless without the key (Task 4).
2. Revoking, freezing or blocking takes effect on the very next request (Task 5).
3. A web page or an unrelated local process that calls the local proxy gets nothing (Task 7).
4. A script written a minute ago by an agent never gets the agent's identity (Task 3).
5. A lookalike folder or a file the user can overwrite is never `enterprise` (Task 2).

## Not covered

- A script's hash does not cover the files it imports.
- `enterprise` relies on the identity service on the machine telling the truth. An administrator of their own laptop can defeat that.
- MCP, S3 and database paths keep today's grant flow.
- A server that no gateway guards is not protected. Closing that needs a network rule.
- A pulled decision that needs a person is refused with the reason. Waiting for approval inside a request is not built.

---

### Task 0: Prove what already exists

**Files:** Create `bap-controlplane/internal/api/acceptance_identity_test.go`, `bap-gateway/acceptance_test.go`. No product code.

- [ ] **Step 1:** Write one test per row of "What exists". Find the present test first; add one only where none proves the row. Required assertions: an unapproved hash is refused; a changed script is refused; a grant presented with another instance's key is refused; a revoked instance gets no grant; a child cannot do what its parent cannot; a gateway with the control plane stopped refuses.
- [ ] **Step 2:** Run `go -C bap-controlplane test ./...`, `go -C bap-edge test ./...`, `go -C bap-gateway test ./...`. Expected: `ok`. A failure here is a defect: report it before Task 1.
- [ ] **Step 3:** Record each row and its test name in this file. Commit.

### Task 1: Tier on instances, grants and claims

**Files:** Modify `instances/registry.go`, `authz/grants.go`, `api/instances.go`, every caller of `ForInstance`, `pkg/jose/grant.go` and both `internal/jose/grant.go`, `bap-gateway/grantverify.go`. Test `instances/tier_test.go`.

**Interfaces:** `instances.TierEnterprise`, `instances.TierLocal`; `Request.Tier`, `Instance.Tier` (`json:"identity_tier"`); `BAPContext.IdentityTier` (`json:"identity_tier,omitempty"`); `ForInstance(instance, parent, assurance, tier string) ClaimMod`; gateway `TokenClaims.IdentityTier`.

- [ ] **Step 1: Write the failing tests**

```go
func TestAnInstanceWithNoTierIsLocal(t *testing.T) {
	in, err := New().Register(Request{Host: "h", Definition: "agent", JKT: "k", PublicKey: "p"})
	if err != nil || in.Tier != TierLocal {
		t.Fatalf("%v %v", in, err)
	}
}

func TestAChildOfALocalInstanceIsLocal(t *testing.T) {
	r := New()
	p, _ := r.Register(Request{Host: "h", Definition: "agent", JKT: "k1", PublicKey: "p1"})
	c, err := r.Register(Request{Host: "h", Definition: "tool", Parent: p.ID, JKT: "k2", PublicKey: "p2", Tier: TierEnterprise})
	if err != nil || c.Tier != TierLocal {
		t.Fatalf("%v %v", c, err)
	}
}
```

- [ ] **Step 2:** Run `go -C bap-controlplane test ./internal/instances`. Expected: build fails.
- [ ] **Step 3:** Implement. `enterprise` only when asked by the server and the parent, if any, is `enterprise`.
- [ ] **Step 4:** Run all three modules' tests. Expected: `ok`. Commit.

### Task 2: Enterprise only from a trusted, protected place

**Files:** Create `policy/trusted_places.go`, `identityd/protected.go` and their tests. Modify `api/instances.go`, `identityd/service.go`, `route_access_test.go`, `docs/CLI_REFERENCE.md`.

**Interfaces:** `policy.UnderTrustedPlace(program string, places []string) bool`; `Store.TrustedPlaces()`, `Store.SetTrustedPlaces([]string) error`; `identityd.Protected(path string) bool`; registration field `protected`; admin route `/api/v1/admin/trusted-places`.

- [ ] **Step 1: Write the failing tests**

```go
func TestUnderTrustedPlace(t *testing.T) {
	places := []string{`C:\Program Files`, "/opt/tools"}
	for path, want := range map[string]bool{
		`C:\Program Files\app\a.exe`: true, `c:\program files\app\a.exe`: true, "/opt/tools/run.py": true,
		`C:\Program Files-evil\a.exe`: false, `C:\Program Files\..\Users\a.exe`: false,
		"/opt/TOOLS/run.py": false, "run.py": false, "": false,
	} {
		if got := UnderTrustedPlace(path, places); got != want {
			t.Errorf("%q: %v", path, got)
		}
	}
}

func TestAFileTheUserCanChangeIsNotProtected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.py")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if Protected(path) {
		t.Fatal("writable file counted as protected")
	}
}
```

- [ ] **Step 2:** Run. Expected: build fails.
- [ ] **Step 3:** Implement. `Protected` is true only when opening the file for writing and creating a file in its folder both fail with a permission error. Any other result is false. `enterprise` needs an approval, a trusted place and `protected`. No places set means all `local`.
- [ ] **Step 4:** Add a route test: one approved hash is `enterprise` from a trusted place and `local` from a project folder. Run. Expected: `ok`. Commit.

### Task 3: A run started by an agent gets its own identity

**Files:** Create `identityd/child_run.go` and tests; `api/child_run_test.go`. Modify `identityd/service.go`, `api/instances.go`.

**Interfaces:** `(*Service) childRun(parent *Instance, callerPID int) (*Instance, error)`; registration field `child_run`.

Rules: take the nearest process at or above the caller that is not BAP's own client. The agent's root process is the agent. Any other process running a script or another program is a child, registered once per process with the parent's proof. Approved code takes its own role. Unapproved or unnamed code (`python -m pytest`) takes the parent's role at `local` and is not refused. If the child cannot be registered, refuse. Never fall back to the parent.

- [ ] **Step 1: Write failing tests** `TestAnUnapprovedChildRunIsLocal` (200, tier `local`, parent's definition), `TestAChildRunGetsOnlyWhatBothRolesAllow` (parent `GET /orders`, child role also `POST /orders`: `POST` 403, `GET` 200), `TestAScriptStartedByAnAgentIsNotTheAgent` (different instance ID, parent is the root; set up processes as `workload_attest_test.go` does).
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement in `instanceFor`, so every identity route uses it. Rule checks reuse `grantRuleRefusal`.
- [ ] **Step 4:** Run. Expected: `ok`. Commit.

### Task 4: A key-bound identity token

**Files:** Create `api/instance_identity.go`, `authz/identity_token.go` and tests. Modify `handlers.go`, `route_access_test.go`, the three `jose` packages.

**Interfaces:** `jose.TypIdentity = "bap-id+jwt"`; `(*TokenMinter) MintIdentity(inst *instances.Instance, audience, sessionID string, now time.Time) (string, time.Time, error)`; `POST /api/v1/instances/identity` with `{"instance_id","audience","session_id","binary_hash"}`, host bearer and a DPoP proof from the instance key, answering `{"token","expires_at"}`. Claims: `iss`, `aud`, `exp`, `iat`, `jti`, `sid`, `cnf.jkt`, instance, parent, assurance, tier, `token_use: "identity"`. No scope and no operation.

- [ ] **Step 1: Write failing tests:** another instance's proof gets 401; a revoked instance or frozen fleet gets 403; the token has `cnf.jkt` equal to the instance's and no scope; `minter.Verify` and the gateway's `verifyGrantRequest` both reject it as a grant.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement with the grant signing key, so gateways verify it with keys they already fetch. Apply the same workstation block checks as `handleSVIDIssue`. Keep `binary_hash` on the instance record.
- [ ] **Step 4:** Run. Expected: `ok`. Commit.

### Task 5: The control plane decides for a gateway

**Files:** Create `api/gateway_decide.go` and test. Modify `handlers.go`, `route_access_test.go`, `api/oauth.go` (share the spend-one-use code).

**Interfaces:** `POST /api/v1/gateway/decide` behind `requireGatewayOrAdmin`. Form fields `token`, `dpop`, `htm`, `htu`, `action`, `resource`, `session_id`, `request_digest`, `fields`. Answers the same shape as introspection: `active` true with the grant claims, or `active` false with `bap_reason`.

Order: verify token signature, type, audience and expiry; refuse a registered gateway that does not serve that audience (`callingGateway(r).serves(aud)`); verify the proof against `cnf.jkt`, `htm`, `htu` and mark its `jti` used; check the instance is usable and its workstation not blocked; `grantRuleRefusal`; `accessFor`; `issueGrant` with `ForInstance` and `authz.NotAfter(use.until)`; spend the one use; `recordAgentCall` for both outcomes; `auditGateway`.

Spending: `authorizePresented` checks a proof made over the grant. Here the proof is over the identity token. Split `consumePresentedGrant` into "check the proof" and "spend", so both paths share `gateCall` (call rules on `fields`), the spend, containment and `recordConsumedRequest`. Never skip one of these for a pulled decision.

- [ ] **Step 1: Write failing tests:** allowed rule answers `active`; no rule answers inactive with the reason; another gateway's audience is inactive and spends nothing; a call rule on a field refuses a pulled decision as it refuses a grant; a use limit counts pulled decisions; an approved access that has ended no longer allows; the same proof twice is refused; after `instances/revoke`, and separately after a fleet freeze and a workstation block, the next call is inactive; the action is recorded once.
- [ ] **Step 2:** Run. Expected: 404.
- [ ] **Step 3:** Implement. No caching of decisions.
- [ ] **Step 4:** Run. Expected: `ok`. Commit.

### Task 6: The gateway accepts an identity and pulls

**Files:** Create `bap-gateway/identity_pull.go` and test. Modify `grantverify.go`, `main.go`, `docs/CLI_REFERENCE.md`.

**Interfaces:** `pullDecision(cfg GatewayConfig, token string, v *verifiedGrant, method, action, resource, sessionID, requestDigest string) (*TokenClaims, error)`. `validateGrantWithDetails` chooses by token type, so both guarded handlers get it.

- [ ] **Step 1: Write failing tests:** with a stub control plane, an identity token is forwarded and an `active` answer passes; inactive, HTTP 500 and unreachable all refuse; a wrong audience, expired token, wrong key or changed body is refused before any call; without central consumption it is refused; MCP and S3 paths refuse an identity token.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement. Move the shared signature, audience, expiry and proof checks out of `verifyGrantRequest` so both token types use them. Rate limits, call fields and headers run on the returned claims as today.
- [ ] **Step 4:** Run `go -C bap-gateway test ./...`. Expected: `ok`. Commit.

### Task 7: The identity attaches by itself

**Files:** Create `identityd/attach.go` and test. Modify `identityd/service.go`, `cmd/identity_cmd.go`, the agent launch environment in `cmd/claude_identity.go`.

**Interfaces:** `bapedge identity serve --gateway URL --audience URN`; the service serves `/gw/<path>` on its loopback listener; launched agents get `BAP_GATEWAY_LOCAL=http://127.0.0.1:<port>/gw`. A program uses that as its base URL and sends a normal request.

- [ ] **Step 1: Write failing tests:** an instance's plain `GET` arrives at a stub gateway with `Authorization`, `DPoP` and a valid proof; a process that is no instance gets 403 and nothing is forwarded; a request with an `Origin` header, or a `Host` that is not the loopback address, gets 403; incoming `Authorization`, `DPoP`, `Signature*` and `Content-Digest` are replaced; a redirect is returned, not followed; a streamed response arrives in pieces; a body over 8 MB gets 413; an `X-BAP-Target-URL` header is forwarded and covered by the signature.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement with `instanceFor` and `proofkey.Headers`. Reuse a token until 30 seconds before it expires.
- [ ] **Step 4:** Run. Expected: `ok`. Commit.

### Task 8: A gateway can require an enterprise identity

**Files:** Modify `bap-gateway/assurance.go`, `main.go`, `grantverify.go`. Test `identity_tier_test.go`.

**Interfaces:** `--identity any|enterprise` (`BAP_GATEWAY_IDENTITY`); `checkIdentityTier(required, have string) error`.

- [ ] **Step 1: Write the failing test**

```go
func TestCheckIdentityTier(t *testing.T) {
	for _, c := range []struct {
		required, have string
		ok             bool
	}{
		{"", "", true}, {"any", "local", true}, {"enterprise", "enterprise", true},
		{"enterprise", "local", false}, {"enterprise", "", false}, {"enterprize", "enterprise", false},
	} {
		if err := checkIdentityTier(c.required, c.have); (err == nil) != c.ok {
			t.Errorf("%q %q: %v", c.required, c.have, err)
		}
	}
}
```

- [ ] **Step 2:** Run. Expected: build fails.
- [ ] **Step 3:** Implement for grants and identity tokens. Text: `this API accepts only enterprise identities; this program has a local one`.
- [ ] **Step 4:** Run. Expected: `ok`. Commit.

### Task 9: The command gate follows the owner's rules

**Files:** Modify `bap-edge/internal/authz/handoff.go`, the same guidance text in `cchook`, their tests, `CHANGELOG.md`.

| Command | Result |
|---|---|
| `git status`, `git add`, `git commit`, a script in the project | Runs |
| `rm`, `git reset`, `git clean`, force push | The user runs it |
| `git push` | Approval request; runs once approved |
| A write to `.git/hooks`, `.git/config` or `core.hooksPath` | The user runs it |
| Inline code (`python -c`), anything BAP cannot parse | The user runs it |

- [ ] **Step 1: Write failing tests**, one per row, through `evaluateWithBapedgeTool` as `handoff_test.go` does. Each part of a chained command is checked and the strictest result wins.
- [ ] **Step 2:** Run `go -C bap-edge test ./...`. Expected: FAIL on commit, push and scripts.
- [ ] **Step 3:** Implement. Check each row with `bapedge policy test`. Where `policy.cedar` decides a row, stop and give the owner the exact text. Network commands stay behind permission.
- [ ] **Step 4:** Run. Expected: `ok`. Commit.

### Task 10: Show it in the console

**Files:** Modify `web/setup.js`, `calls.js`, `nav.js`, `v4.html`, `CHANGELOG.md`, `tests/test_console_setup.cjs`, `tests/test_console_calls.cjs`.

- [ ] **Step 1:** Write failing tests: a call shows `Enterprise identity` or `Local identity`; **Setup → Trusted places** saves one folder per line and shows `No places set. Every program has a local identity.` when empty.
- [ ] **Step 2:** Run with `node`. Expected: FAIL.
- [ ] **Step 3:** Add `['setup/places', 'Setup', 'Trusted places', 'A']` and the screen. Escape every value.
- [ ] **Step 4:** Run every `.cjs` test and `go -C bap-controlplane test ./...`. Expected: pass. Commit.

### Task 11: End to end

**Files:** Create `tests/test_gateway_pull_e2e.py`, `docs/qualification/program-identity.md`.

- [ ] **Step 1:** Write a test that starts a control plane, an identity service and a gateway, then runs a plain script that only calls `BAP_GATEWAY_LOCAL`. Assert in order: allowed by a rule; refused without a rule; refused after revoke; a `local` script refused by `--identity enterprise`; a direct call to the gateway with no identity gets 401.
- [ ] **Step 2:** Run `python -m pytest tests/test_gateway_pull_e2e.py -q` after `.\update_binaries.ps1`. Expected: PASS.
- [ ] **Step 3:** Record only what was seen to pass. Commit.
