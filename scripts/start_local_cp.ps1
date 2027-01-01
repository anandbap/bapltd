# Starts a control plane for local trial use, in this window. Stop it with Ctrl+C.
#
#   .\scripts\start_local_cp.ps1                 # port 8080
#   .\scripts\start_local_cp.ps1 -Port 18443 -Exe C:\path\bapcontrolplane.exe
#   .\scripts\start_local_cp.ps1 -Https          # https://localhost:8443, self-signed
#
# State, including the SQLite database, is kept in -StateDir.
#
# Development mode: never use it for a pilot or a shared host. It listens on all network
# interfaces, so decline the Windows Firewall prompt unless other machines must reach it.
param(
    [int]$Port = 8080,
    [string]$StateDir = (Join-Path $HOME ".bap-local-cp"),
    [string]$Exe = "",
    [switch]$Https
)
$ErrorActionPreference = "Stop"
if ($Https -and -not $PSBoundParameters.ContainsKey("Port")) { $Port = 8443 }

$repo = Split-Path $PSScriptRoot -Parent
# Without -Exe: the one on PATH, else the newest build in this checkout.
if (-not $Exe) {
    $found = Get-Command bapcontrolplane -ErrorAction SilentlyContinue
    if ($found) {
        $Exe = $found.Source
    } else {
        $builds = "bap-controlplane", ".", "dist\windows-amd64" |
            ForEach-Object { Join-Path $repo "$_\bapcontrolplane.exe" } |
            Where-Object { Test-Path $_ }
        if (-not $builds) {
            throw "No bapcontrolplane found. Build it first: go -C bap-controlplane build -o bapcontrolplane.exe ./cmd/server"
        }
        $Exe = ($builds | Get-Item | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
    }
}
# A full path, because the server is started from the state folder.
$Exe = (Get-Command $Exe).Source
Write-Host "Program:     $Exe"
New-Item -ItemType Directory -Force $StateDir | Out-Null

# The signing secret must survive restarts, or enrolled machines have to register again.
# The script's own secret always wins: the database refuses to open with a different one.
$keyFile = Join-Path $StateDir "secret.key"
if (-not (Test-Path $keyFile)) {
    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    Set-Content $keyFile (($bytes | ForEach-Object { $_.ToString("x2") }) -join "") -Encoding ascii
}
# These override where the server keeps its keys and data. Left over in a terminal, they make it
# load another instance's signing key, so they are cleared for this run and restored afterwards.
$previousEnv = @{}
foreach ($name in "BAP_STATE_DIR", "BAP_POLICY_SIGNING_SEED", "BAP_POLICY_SIGNING_SEED_PREVIOUS", "BAP_DB_URL") {
    $previousEnv[$name] = [Environment]::GetEnvironmentVariable($name)
    if ($previousEnv[$name]) {
        Write-Host "Ignoring $name from this terminal"
        [Environment]::SetEnvironmentVariable($name, $null)
    }
}
$previousSecret = $env:BAP_SECRET_KEY
$env:BAP_SECRET_KEY = (Get-Content $keyFile -Raw).Trim()

# The server keeps its admin token and TLS pair in its own private folder, and reuses the pair
# on the next start. A pair already in -StateDir, from an earlier version of this script, still wins.
$privateDir = Join-Path ([Environment]::GetFolderPath("ApplicationData")) "bap\controlplane\private"
$tlsArgs = @()
if ($Https) {
    $cert = Join-Path $StateDir "controlplane-cert.pem"
    $certKey = Join-Path $StateDir "controlplane-key.pem"
    if ((Test-Path $cert) -and (Test-Path $certKey)) {
        $tlsArgs = "--tls-cert", $cert, "--tls-key", $certKey
    } else {
        $tlsArgs = @("--tls")
        $cert = Join-Path $privateDir "controlplane-cert.pem"
    }
    Write-Host "URL:         https://localhost:$Port"
    Write-Host "Certificate: $cert"
}

Write-Host "State:       $StateDir"
Write-Host "Admin token: $(Join-Path $privateDir '.bap-admin-token')"

# The server looks for the policy relative to the working directory (denying everything if none
# is found), so the policy is named here.
Push-Location $StateDir
try {
    & $Exe start --mode dev --port $Port --durable --initialize-authority `
        --db (Join-Path $StateDir "bap-controlplane.db") `
        --policy (Join-Path $repo "bap-edge\policy.cedar") `
        --schema (Join-Path $repo "bap-edge\schema.json") `
        @tlsArgs
}
finally {
    Pop-Location
    $env:BAP_SECRET_KEY = $previousSecret
    foreach ($name in $previousEnv.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previousEnv[$name])
    }
}
