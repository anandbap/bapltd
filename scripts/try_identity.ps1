# A private BAP sandbox for trying workstation enrollment, agent identity and roles.
#   .\scripts\try_identity.ps1              build, start the control plane, enroll, start the identity service
#   .\scripts\try_identity.ps1 agent        start a test agent (role "planner")
#   .\scripts\try_identity.ps1 agent other  the same program asking for another role
#   .\scripts\try_identity.ps1 stop         stop what "setup" started
# Everything lives in -Dir. Your real enrollment and installed bapedge are never used or changed:
# the BAP_* variables are set for this script only and put back when it ends. See
# docs/TRY_IDENTITY_AND_ROLES.md.
param(
    [ValidateSet("setup", "agent", "stop")][string]$Do = "setup",
    [string]$Role = "planner",
    [string]$Dir = "$env:USERPROFILE\bap-try",
    [switch]$NoBuild
)
$ErrorActionPreference = "Stop"
$repo = Split-Path $PSScriptRoot
$cp = "http://127.0.0.1:18080"
$token = "demo-admin-token-0123456789abcdef"   # a throwaway value for this sandbox only
$edge = "$Dir\bapedge.exe"
$pids = "$Dir\pids.txt"

function Stop-Sandbox {
    if (-not (Test-Path $pids)) { return }
    foreach ($id in Get-Content $pids) {
        # Only a program running from the sandbox folder is one this script started.
        Get-Process -Id $id -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$Dir\*" } | Stop-Process -Force
    }
    Remove-Item $pids
    Start-Sleep -Seconds 1
}

$saved = @(Get-ChildItem env:BAP_*)
$saved | ForEach-Object { Remove-Item "env:$($_.Name)" }
try {
    if ($Do -eq "stop") { Stop-Sandbox; "Stopped. Delete $Dir when you no longer want it."; return }

    if ($Do -eq "agent") {
        if (-not (Test-Path "$Dir\edge-state\credentials.json")) { throw "Run .\scripts\try_identity.ps1 first." }
        $env:BAP_STATE_DIR = "$Dir\edge-state"
        $py = (Get-Content "$Dir\python.txt")
        & $edge identity run --definition $Role -- $py -I "$Dir\agent.py" $edge $Role
        return
    }

    Stop-Sandbox
    New-Item -ItemType Directory -Force $Dir | Out-Null
    # Each setup starts from nothing.
    foreach ($old in "$Dir\edge-state", "$Dir\cp-state", "$Dir\cp.db", "$Dir\cp.db-wal", "$Dir\cp.db-shm") {
        if (Test-Path $old) { Remove-Item -Recurse -Force $old }
    }
    New-Item -ItemType Directory -Force "$Dir\edge-state", "$Dir\cp-state" | Out-Null

    $built = @{ "$repo\bap-controlplane\dist\bapcontrolplane-try.exe" = "$Dir\cp.exe"; "$repo\bap-edge\dist\bapedge-try.exe" = $edge }
    if (-not $NoBuild) {
        "Building in the repository (bap-controlplane\dist, bap-edge\dist)..."
        go build -C "$repo\bap-controlplane" -o dist\bapcontrolplane-try.exe ./cmd/server
        if ($LASTEXITCODE) { throw "The control plane did not build." }
        go build -C "$repo\bap-edge" -o dist\bapedge-try.exe .
        if ($LASTEXITCODE) { throw "bapedge did not build." }
    }
    "Copying the two programs to $Dir..."
    foreach ($from in $built.Keys) { Copy-Item $from $built[$from] -Force }

    $py = python -c "import sys; print(sys._base_executable)"   # the real python.exe, not a venv or Store shim
    Set-Content "$Dir\python.txt" $py
    @'
import subprocess, sys
edge, me = sys.argv[1], sys.argv[2]
print("commands: whoami, grant, ask, child, quit", flush=True)
while True:
    print(me + "> ", end="", flush=True)
    word = sys.stdin.readline().split()
    if not word or word[0] == "quit":
        break
    if word[0] == "whoami":
        subprocess.run([edge, "identity", "whoami", "--wait", "5s"])
    elif word[0] == "grant":
        subprocess.run([edge, "identity", "grant", "--action", "GET", "--resource", "/orders/1001", "--max-uses", "1"])
    elif word[0] == "ask":
        subprocess.run([edge, "access", "request", "--action", "GET", "--resource", "/orders-archive", "--why", "trying access requests"])
    elif word[0] == "child":
        subprocess.run([edge, "identity", "spawn", "--definition", "builder", "--", sys.executable, "-I", __file__, edge, "builder"])
    print(flush=True)
'@ | Set-Content "$Dir\agent.py"

    $env:BAP_STATE_DIR = "$Dir\cp-state"; $env:BAP_ISSUER_URL = $cp; $env:BAP_ENFORCEMENT_MODE = "enforce"
    $server = Start-Process "$Dir\cp.exe" -PassThru -WindowStyle Hidden -WorkingDirectory $Dir `
        -ArgumentList "-port", "18080", "-mode", "dev", "-secret", "demo-signing-secret-0123456789abcdef", "-admin-token", $token, "-db", "`"$Dir\cp.db`"" `
        -RedirectStandardOutput "$Dir\cp.out.log" -RedirectStandardError "$Dir\cp.log"
    Set-Content $pids $server.Id
    Remove-Item env:BAP_ISSUER_URL, env:BAP_ENFORCEMENT_MODE
    $up = $false
    foreach ($i in 1..50) {
        try { Invoke-RestMethod "$cp/health" | Out-Null; $up = $true; break } catch { Start-Sleep -Milliseconds 200 }
    }
    if (-not $up -or $server.HasExited) { throw "The control plane did not start (is port 18080 in use?). See $Dir\cp.log" }

    $env:BAP_STATE_DIR = "$Dir\edge-state"
    $body = @{ app_id = "try"; owner_email = "me@example.test"; agent_name = "TryBox"; env_profile = "test"; permitted_scopes = @("GET", "/orders*") }
    $code = (Invoke-RestMethod "$cp/api/v1/agents/pre-register" -Method Post -Headers @{ "X-BAP-Admin-Token" = $token } -ContentType application/json -Body ($body | ConvertTo-Json)).one_time_code
    & $edge register --server $cp --code $code
    if ($LASTEXITCODE) { throw "Enrollment failed." }
    $identity = Start-Process $edge -PassThru -WindowStyle Hidden -WorkingDirectory $Dir `
        -ArgumentList "identity", "serve", "--controlplane", $cp `
        -RedirectStandardOutput "$Dir\identity.out.log" -RedirectStandardError "$Dir\identity.log"
    Add-Content $pids $identity.Id
    Start-Sleep -Seconds 2
    if ($identity.HasExited) { throw "The identity service did not start. See $Dir\identity.log" }

    ""
    "Ready."
    "  Admin page:   $cp/dashboard/#agents"
    "  Admin token:  $token"
    "  Next:         run  .\scripts\try_identity.ps1 agent"
    "                Approval is required: that first run is refused and files a request."
    "                Approve it on the admin page, then run the same command again."
    "                The child command inside needs its own approval (role builder) the same way."
}
finally {
    Get-ChildItem env:BAP_* | ForEach-Object { Remove-Item "env:$($_.Name)" }
    $saved | ForEach-Object { Set-Item "env:$($_.Name)" $_.Value }
}
