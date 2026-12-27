# Starts a control plane for local trial use, in this window. Stop it with Ctrl+C.
#
#   .\scripts\start_local_cp.ps1                 # port 8080
#   .\scripts\start_local_cp.ps1 -Port 18443 -Exe C:\path\bapcontrolplane.exe
#
# Development mode: never use it for a pilot or a shared host. It listens on all network
# interfaces, so decline the Windows Firewall prompt unless other machines must reach it.
param(
    [int]$Port = 8080,
    [string]$StateDir = (Join-Path $HOME ".bap-local-cp"),
    [string]$Exe = ""
)
$ErrorActionPreference = "Stop"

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
$previousSecret = $env:BAP_SECRET_KEY
$env:BAP_SECRET_KEY = (Get-Content $keyFile -Raw).Trim()

Write-Host "State:       $StateDir"
Write-Host "Admin token: $(Join-Path $StateDir '.bap-admin-token')"

# The server writes its admin token into the working directory, and looks for the policy
# relative to it (allowing everything if none is found), so both are set here.
Push-Location $StateDir
try {
    & $Exe start --mode dev --port $Port --durable --initialize-authority `
        --db (Join-Path $StateDir "bap-controlplane.db") `
        --policy (Join-Path $repo "bap-edge\policy.cedar") `
        --schema (Join-Path $repo "bap-edge\schema.json")
}
finally {
    Pop-Location
    $env:BAP_SECRET_KEY = $previousSecret
}
