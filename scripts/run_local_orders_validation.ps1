param([switch]$SkipExpiryWait)

$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
Push-Location $taskRoot
try {
    $taskState = Join-Path $taskRoot '.test-tmp/local-validation'
    $taskBin = Join-Path $taskState 'bin'
    New-Item -ItemType Directory -Force $taskBin | Out-Null
    $env:TEMP = $taskState
    $env:TMP = $taskState
    $env:GOCACHE = Join-Path $taskState 'go-cache'
    $env:GOPROXY = 'off'
    $env:GOSUMDB = 'off'
    $env:GOTOOLCHAIN = 'local'
    $taskSystemGo = (Get-Command go -ErrorAction Stop).Source
    $taskControlGo = Join-Path $env:USERPROFILE 'go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.0.windows-amd64/bin/go.exe'
    if (-not (Test-Path -LiteralPath $taskControlGo)) {
        $taskControlGo = $taskSystemGo
    }
    git rev-parse HEAD
    git status --short
    & $taskControlGo -C bap-controlplane test -count=1 ./internal/authz ./internal/api ./internal/contractsuite ./internal/authority ./pkg/workloadproto
    if ($LASTEXITCODE -ne 0) { throw 'Control-plane tests failed; Go 1.27 and cached dependencies are required.' }
    & $taskControlGo -C bap-controlplane build -o (Join-Path $taskBin 'bapcontrolplane.exe') ./cmd/server
    if ($LASTEXITCODE -ne 0) { throw 'Control-plane build failed.' }
    & $taskSystemGo -C bap-gateway test -count=1 ./...
    if ($LASTEXITCODE -ne 0) { throw 'Gateway tests failed.' }
    & $taskSystemGo -C bap-gateway build -o (Join-Path $taskBin 'bapgateway.exe') .
    if ($LASTEXITCODE -ne 0) { throw 'Gateway build failed.' }
    $taskArgs = @('scripts/validate_local_orders.py', '--presenter', '--binary-dir', $taskBin,
        '--output', '.test-tmp/local-validation/after-fix-final')
    if (-not $SkipExpiryWait) { $taskArgs += '--expiry-wait' }
    & python @taskArgs
    if ($LASTEXITCODE -ne 0) { throw 'Local validation failed; inspect results.json.' }
} finally {
    Pop-Location
}
