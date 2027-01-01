# Runs the Python tests in a throwaway copy of the code, with its own user profile, so that they
# neither read nor change this checkout, your installed BAP, your folder trusts or your state.
#
#   .\scripts\test_portable.ps1                                   # the whole suite
#   .\scripts\test_portable.ps1 tests/test_mcp_server.py -k shell # any pytest arguments
#
# It builds test-harness binaries (headless step-up) inside the copy only; nothing is installed.
# The copy is kept after the run so that failures can be inspected; delete it when you are done.
# Not isolated: ports, the registry, antivirus, and the processes above this shell. Run it from a
# plain PowerShell window, because from inside an agent's terminal BAP sees the agent as the caller.
$ErrorActionPreference = "Stop"

$source = Split-Path -Parent $PSScriptRoot
$sandbox = Join-Path $env:TEMP ("bap-portable-" + (Get-Date -Format "yyyyMMdd-HHmmss"))
$repo = Join-Path $sandbox "repo"
$profileDir = Join-Path $sandbox "profile"
New-Item -ItemType Directory -Force $repo, "$profileDir\AppData\Roaming", "$profileDir\AppData\Local", "$sandbox\tmp" | Out-Null

# Tracked and new files, without local BAP state, binaries or keys.
Write-Host ">>> Copying the code to $repo" -ForegroundColor Cyan
$files = git -C $source -c core.quotepath=off ls-files --cached --others --exclude-standard
if ($LASTEXITCODE -ne 0) { throw "git ls-files failed" }
foreach ($file in $files) {
    if ($file -match '^\.bap/' -and $file -ne '.bap/pins.json') { continue }
    if ($file -match '^\.claude/worktrees/|\.(exe|key)$|-key\.pem$|(^|/)(\.env|\.bap-admin-token)$|\.jsonl$') { continue }
    $from = Join-Path $source $file
    if (-not (Test-Path -LiteralPath $from -PathType Leaf)) { continue }
    $to = Join-Path $repo $file
    New-Item -ItemType Directory -Force (Split-Path -Parent $to) | Out-Null
    Copy-Item -LiteralPath $from -Destination $to
}

# Asked for before the profile moves: these locations are found through it.
$python = (Get-Command python -CommandType Application | Select-Object -First 1).Source
$keep = @{
    PYTHONUSERBASE = (& $python -m site --user-base)
    GOPATH         = (go env GOPATH)
    GOCACHE        = (go env GOCACHE)
    GOMODCACHE     = (go env GOMODCACHE)
    GOENV          = (go env GOENV)
}

$saved = @{}
Get-ChildItem env: | ForEach-Object { $saved[$_.Name] = $_.Value }
$code = 1
Push-Location $repo
try {
    Get-ChildItem env: | Where-Object { $_.Name -match '^(BAP_|LTD_|CLAUDE|CODEX|GEMINI|COPILOT|ANTIGRAVITY|CURSOR|OPENCODE)' } |
        ForEach-Object { Remove-Item "env:$($_.Name)" }
    # No installed BAP on PATH.
    $installed = @("$($saved['USERPROFILE'])\.bap", "$($saved['USERPROFILE'])\bin", $source)
    $env:PATH = (($env:PATH -split ';') | Where-Object {
        $entry = $_
        $entry -and -not ($installed | Where-Object { $entry.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) })
    }) -join ';'
    foreach ($name in $keep.Keys) { Set-Item "env:$name" $keep[$name] }
    $env:USERPROFILE = $profileDir
    $env:HOME = $profileDir
    $env:HOMEDRIVE = Split-Path -Qualifier $profileDir
    $env:HOMEPATH = Split-Path -NoQualifier $profileDir
    $env:APPDATA = "$profileDir\AppData\Roaming"
    $env:LOCALAPPDATA = "$profileDir\AppData\Local"
    $env:TEMP = "$sandbox\tmp"
    $env:TMP = "$sandbox\tmp"
    # The same settings CI runs the tests with.
    $env:BAP_MODE = "dev"
    $env:BAP_TELEMETRY_CONTENT = "redacted"
    $env:BAP_STATE_DIR = "$sandbox\state"

    # A commit of its own, for the build stamp and for tests that expect a git checkout.
    git init -q
    git -c core.autocrlf=false add -A
    git -c core.autocrlf=false -c user.name=test -c user.email=test@localhost commit -qm snapshot
    if ($LASTEXITCODE -ne 0) { throw "could not prepare the copy" }

    New-Item -ItemType Directory -Force "dist\windows-amd64\claude-client" | Out-Null
    & "$repo\update_binaries.ps1" -AllowDevOverrides "false" -HeadlessStepUp "true" -SkipUserInstall
    # The package's copies of the tools are generated, not committed, and some tests import them.
    & $python scripts\build_wheel.py --stage-only
    if ($LASTEXITCODE -ne 0) { throw "could not stage the package tools" }

    $pytestArgs = $args
    if ($pytestArgs.Count -eq 0) {
        $pytestArgs = @("tests", "-q", "--ignore=tests/test_python_agent.py", "--ignore=tests/test_gateway_pep.py")
    }
    & $python -m pytest @pytestArgs
    $code = $LASTEXITCODE
} finally {
    Pop-Location
    Get-ChildItem env: | Where-Object { -not $saved.ContainsKey($_.Name) } | ForEach-Object { Remove-Item "env:$($_.Name)" }
    foreach ($name in $saved.Keys) { Set-Item "env:$name" $saved[$name] }
    Write-Host ">>> Test copy kept at $sandbox" -ForegroundColor Cyan
}
exit $code
