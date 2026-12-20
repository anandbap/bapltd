# Try enrollment, identity and roles by hand

Everything runs in `%TEMP%\bap-try` on port 18080. Your real enrollment, policy and installed
`bapedge` are not touched. The secrets below are throwaway test values.

Use four PowerShell 7 windows, all opened in the repository root. Each is a normal terminal of
yours, not an agent session.

## 0. In every window

```powershell
Get-ChildItem env:BAP_* | Remove-Item
$try = "$env:TEMP\bap-try"; $edge = "$try\bapedge.exe"; $cp = "http://127.0.0.1:18080"
$env:BAP_STATE_DIR = "$try\edge-state"
```

## 1. Window 1: build and start the control plane

```powershell
New-Item -ItemType Directory -Force "$try\edge-state", "$try\cp-state" | Out-Null
go build -C bap-controlplane -o "$try\cp.exe" ./cmd/server
go build -C bap-edge -o $edge .
$env:BAP_STATE_DIR = "$try\cp-state"; $env:BAP_ISSUER_URL = $cp; $env:BAP_ENFORCEMENT_MODE = "enforce"
& "$try\cp.exe" -port 18080 -mode dev -secret demo-signing-secret-0123456789abcdef -admin-token demo-admin-token-0123456789abcdef -db "$try\cp.db"
```

## 2. Window 4 (admin): helpers and rules

<!-- admin -->
```powershell
$h = @{ "X-BAP-Admin-Token" = "demo-admin-token-0123456789abcdef" }
function Send-Bap($path, $body) { Invoke-RestMethod "$cp$path" -Method Post -Headers $h -ContentType application/json -Body ($body | ConvertTo-Json -Depth 6) }
function Get-Roles { (Invoke-RestMethod "$cp/api/v1/admin/agent-approvals" -Headers $h).approvals | Format-Table id, name, status, host, only_host, parent_role }
function Set-Role($name, $decision = "approve", $extra = @{}) {
  $all = (Invoke-RestMethod "$cp/api/v1/admin/agent-approvals" -Headers $h).approvals | Where-Object name -eq $name
  foreach ($a in $all) { Send-Bap /api/v1/admin/agent-approvals (@{ id = $a.id; decision = $decision } + $extra) | Out-Null }
}
Send-Bap /api/v1/admin/policy/settings @{ grant_rules = @{ approve_agents = $true; enforce = $true; rules = @(
  @{ agent_type = "planner"; action = "GET"; resource = "/orders/*" }
  @{ agent_type = "builder"; action = "GET"; resource = "/orders/*" }) } } | Out-Null
```

`Set-Role` decides every entry with that name. To decide one entry, post its `id`.

## 3. Window 2: enroll a new workstation and start the identity service

```powershell
$h = @{ "X-BAP-Admin-Token" = "demo-admin-token-0123456789abcdef" }
$code = (Invoke-RestMethod "$cp/api/v1/agents/pre-register" -Method Post -Headers $h -ContentType application/json -Body (@{ app_id = "try"; owner_email = "me@example.test"; agent_name = "TryBox"; env_profile = "test"; permitted_scopes = @("GET", "/orders*") } | ConvertTo-Json)).one_time_code
& $edge register --server $cp --code $code
& $edge identity serve --controlplane $cp
```

**Expect:** `register` prints an Agent ID and a SPIFFE ID. That is the new workstation. The
machine id is derived from your hardware, so it stays the same if you enroll again.

## 4. Window 3: the test agent

This writes a small agent that holds no secret and asks BAP for everything.

```powershell
@'
import subprocess, sys
edge, me = sys.argv[1], sys.argv[2]
while True:
    print(me + "> ", end="", flush=True)
    word = sys.stdin.readline().split()
    if not word or word[0] == "quit":
        break
    if word[0] == "whoami":
        subprocess.run([edge, "identity", "whoami", "--wait", "5s"])
    elif word[0] == "grant":
        subprocess.run([edge, "identity", "grant", "--action", "GET", "--resource", "/orders/1001", "--max-uses", "1"])
    elif word[0] == "child":
        subprocess.run([edge, "identity", "spawn", "--definition", "builder", "--", sys.executable, __file__, edge, "builder"])
    print(flush=True)
'@ | Set-Content "$try\agent.py"
$py = python -c "import sys; print(sys._base_executable)"
function Start-Agent($role = "planner") { & $edge identity run --definition $role -- $py "$try\agent.py" $edge $role }
Start-Agent
```

At the prompt type `whoami`, `grant`, `child` or `quit`. `child` starts a `builder` subagent with
its own prompt.

## 5. Roles, one check at a time

| # | Window 3 | Window 4 | Expect |
|---|---|---|---|
| 1 | `grant` | `Get-Roles` | It runs "without an identity" and the grant fails. `planner` is `pending` |
| 2 | `quit`, then after approving: `Start-Agent`, `whoami`, `grant` | `Set-Role planner` | ID ends `/role/planner/session/<random>`. A token comes back |
| 3 | `child`, then `quit` | `Get-Roles` | `builder` runs without an identity and is `pending` |
| 4 | `child`, `whoami`, `grant` | before it: `Set-Role builder approve @{ parent_role = "planner" }` | The builder has its own ID and gets a token |
| 5 | at `builder>`: `grant` | `Set-Role planner block` | Refused. Blocking the parent stops the child |
| 6 | `quit` (to `planner>`), `child`, `quit` | | The blocked planner cannot start a builder |
| 7 | `child`, `grant`, `quit` | `Set-Role planner`, then `Set-Role builder approve @{ parent_role = "planner"; only_host = "nope" }` | Builder refused: wrong workstation |
| 8 | `child`, `grant`, `quit` | `Set-Role builder approve @{ parent_role = "planner"; only_host = "" }` | Works again |
| 9 | `quit`, then `Start-Agent other` and `quit` | `Set-Role other` | `other` is now approved |
| 10 | `Start-Agent other`, `child`, `grant`, `quit`, `quit` | `Get-Roles` | `builder` under `other` is refused |
| 11 | `Add-Content "$try\agent.py" "# changed"`, `Start-Agent`, `grant` | `Get-Roles` | Changed code gets no identity and a new `pending` entry |

A caller that no entry trusts adds a `pending` entry, and `Set-Role` decides every entry with that
name. That is why the `builder` rows always state `parent_role`: without it, a leftover entry
would be approved with no condition.

To end a running session, take its `instance_id` from `whoami`:

```powershell
Send-Bap /api/v1/instances/revoke @{ instance_id = "<paste it>"; reason = "test" }
```

## 6. Automated checks

```powershell
go test -C bap-controlplane ./...
```

```powershell
python scripts/spiffe_envoy_demo.py
```

The second needs Docker or Podman. It enrolls its own workstation, approves an agent, attacks the
grant in 13 ways and writes `demo-report.html`.

## Clean up

Stop windows 1 and 2 with Ctrl+C, then:

```powershell
Remove-Item -Recurse -Force "$env:TEMP\bap-try"
```
