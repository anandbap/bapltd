param(
    [string]$Version = "",
    [string]$AllowDevOverrides = "true",
    # "true" compiles the test-harness-only BAP_STEPUP_DECISION/--stepup-decision path (BAP-1096).
    # Never use it for a binary that is installed, packaged or published; CI rebuilds with it only
    # for the Python test run.
    [string]$HeadlessStepUp = "false",
    # Audit (shadow) mode is in every build by default. -UnlinkAudit compiles it out of bapedge and
    # the hook (-tags unlinkaudit): "audit"/"shadow" configuration is then ignored and enforced.
    [switch]$UnlinkAudit,
    [switch]$SkipUserInstall
)
$ErrorActionPreference = "Stop"
$rootDir = $PSScriptRoot
if (-not $rootDir) { $rootDir = (Get-Location).Path }
Set-Location $rootDir
$env:GOFLAGS = "-buildvcs=false"

if (-not $Version) {
    # Extract version from bap-edge/pkg/version/version.go
    if (Test-Path "bap-edge\pkg\version\version.go") {
        $vMatch = Select-String -Path "bap-edge\pkg\version\version.go" -Pattern 'Version\s*=\s*"(v?[0-9]+\.[0-9]+\.[0-9]+)"'
        if ($vMatch) { $Version = $vMatch.Matches[0].Groups[1].Value }
    }
    if (-not $Version) { $Version = "v1.1.0" }
}
if (-not $Version.StartsWith("v")) { $Version = "v$Version" }

$gitCommit = try { (git rev-parse --short HEAD 2>$null) } catch { "dev" }
if (-not $gitCommit) { $gitCommit = "dev" }
$buildDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

function Invoke-CheckedGoBuild {
    param([Parameter(Mandatory = $true)][string[]]$BuildArguments)
    & go @BuildArguments
    if ($LASTEXITCODE -ne 0) {
        throw "Go build failed with exit code $LASTEXITCODE. Binary deployment stopped."
    }
}

Write-Host ">>> Compiling Windows AMD64 Binaries ($Version, Commit: $gitCommit)..." -ForegroundColor Cyan

# 1. Compile bapedge
Push-Location "bap-edge"
try {
    $ldflags = "-s -w -X bap-edge/pkg/version.Version=$Version -X bap-edge/pkg/version.GitCommit=$gitCommit -X bap-edge/pkg/version.BuildDate=$buildDate -X bap-edge/pkg/version.AllowDevOverrides=$AllowDevOverrides"
    Remove-Item -Force "bapedge.exe" -ErrorAction SilentlyContinue
    # Developer override is compiled in only with -tags devoverride (local developer machine). CI passes "false".
    $tagList = @()
    if ($AllowDevOverrides -eq "true") { $tagList += "devoverride" }
    if ($HeadlessStepUp -eq "true") { $tagList += "headlessstepup" }
    if ($UnlinkAudit) { $tagList += "unlinkaudit" }
    $tagArgs = @()
    if ($tagList.Count -gt 0) { $tagArgs = @("-tags", ($tagList -join ",")) }
    Invoke-CheckedGoBuild -BuildArguments (@("build") + $tagArgs + @("-ldflags", $ldflags, "-o", "bapedge.exe", "."))
    $zspHelp = & .\bapedge.exe zsp --help 2>&1
    if ($LASTEXITCODE -ne 0 -or ($zspHelp -join "`n") -notmatch '(?m)^\s+inbox\s') {
        throw "Rebuilt edge does not expose zsp inbox; refusing to deploy stale or incomplete binaries."
    }
} finally {
    Pop-Location
}

# 2. Compile bapcontrolplane and bapdashboard
Push-Location "bap-controlplane"
try {
    $ldflags = "-s -w -X bap-controlplane/pkg/version.Version=$Version -X bap-controlplane/pkg/version.GitCommit=$gitCommit -X bap-controlplane/pkg/version.BuildDate=$buildDate"
    Invoke-CheckedGoBuild -BuildArguments @("build", "-ldflags", $ldflags, "-o", "bapcontrolplane.exe", "./cmd/server")
    Invoke-CheckedGoBuild -BuildArguments @("build", "-ldflags", $ldflags, "-o", "bapdashboard.exe", "./cmd/dashboard")
} finally {
    Pop-Location
}

# 3. Compile bapgateway
Push-Location "bap-gateway"
try {
    $ldflags = "-s -w -X bap-gateway/pkg/version.Version=$Version -X bap-gateway/pkg/version.GitCommit=$gitCommit -X bap-gateway/pkg/version.BuildDate=$buildDate"
    Invoke-CheckedGoBuild -BuildArguments @("build", "-ldflags", $ldflags, "-o", "bapgateway.exe", ".")
} finally {
    Pop-Location
}

# 3b. Compile cchook interceptor
Push-Location "cchook"
try {
    $ldflags = "-s -w -X 'main.AllowDevOverrides=$AllowDevOverrides'"
    $hookTagList = @()
    if ($HeadlessStepUp -eq "true") { $hookTagList += "headlessstepup" }
    if ($UnlinkAudit) { $hookTagList += "unlinkaudit" }
    $hookTags = @()
    if ($hookTagList.Count -gt 0) { $hookTags = @("-tags", ($hookTagList -join ",")) }
    Invoke-CheckedGoBuild -BuildArguments (@("build") + $hookTags + @("-ldflags", $ldflags, "-o", "interceptor.exe", "."))
} finally {
    Pop-Location
}

# 4. Safe copy function with file lock handling
function Safe-Copy($src, $dst) {
    if (-not (Test-Path $src)) { return }
    $dstDir = Split-Path -Parent $dst
    if ($dstDir -and -not (Test-Path $dstDir)) {
        New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
    }
    try {
        Copy-Item -Force $src $dst
    } catch {
        $oldFile = "$dst.old.$PID.$([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())"
        try {
            Move-Item -Force $dst $oldFile -ErrorAction Stop
            Copy-Item -Force $src $dst
            Remove-Item -Force $oldFile -ErrorAction SilentlyContinue
        } catch {
            Write-Warning "Could not overwrite locked binary $dst (stop running processes first): $($_.Exception.Message)"
            throw "Binary deployment failed for $dst; update is incomplete. $($_.Exception.Message)"
        }
    }
}

# 5. Rotate and update root binaries
Safe-Copy "bap-edge\bapedge.exe" "bapedge.exe"
Safe-Copy "bap-edge\bapedge.exe" "bap.exe"
Safe-Copy "bap-edge\bapedge.exe" "bapmcp.exe"
Safe-Copy "bap-edge\bapedge.exe" "ltd-agent.exe"
Safe-Copy "bap-controlplane\bapcontrolplane.exe" "bapcontrolplane.exe"
Safe-Copy "bap-controlplane\bapdashboard.exe" "bapdashboard.exe"
Safe-Copy "bap-gateway\bapgateway.exe" "bapgateway.exe"
if (Test-Path "cchook\interceptor.exe") {
    Safe-Copy "cchook\interceptor.exe" "interceptor.exe"
    Safe-Copy "cchook\interceptor.exe" "cchook-interceptor.exe"
}

# 6. Update dist/windows-amd64 binaries
if (Test-Path "dist\windows-amd64") {
    Safe-Copy "bap-edge\bapedge.exe" "dist\windows-amd64\bapedge.exe"
    Safe-Copy "bap-edge\bapedge.exe" "dist\windows-amd64\bapmcp.exe"
    Safe-Copy "bap-controlplane\bapcontrolplane.exe" "dist\windows-amd64\bapcontrolplane.exe"
    Safe-Copy "bap-controlplane\bapdashboard.exe" "dist\windows-amd64\bapdashboard.exe"
    Safe-Copy "bap-gateway\bapgateway.exe" "dist\windows-amd64\bapgateway.exe"
    Safe-Copy "policy.cedar" "dist\windows-amd64\policy.cedar"
    Safe-Copy "schema.json" "dist\windows-amd64\schema.json"
    Safe-Copy "bap-config.json" "dist\windows-amd64\bap-config.json"
    if (Test-Path "dist\windows-amd64\controlplane") {
        Safe-Copy "bap-controlplane\bapcontrolplane.exe" "dist\windows-amd64\controlplane\bapcontrolplane.exe"
    }
    if (Test-Path "dist\windows-amd64\dashboard") {
        Safe-Copy "bap-controlplane\bapdashboard.exe" "dist\windows-amd64\dashboard\bapdashboard.exe"
    }
    if (Test-Path "dist\windows-amd64\claude-client") {
        Safe-Copy "bap-edge\bapedge.exe" "dist\windows-amd64\claude-client\bapedge.exe"
        if (Test-Path "cchook\interceptor.exe") {
            Safe-Copy "cchook\interceptor.exe" "dist\windows-amd64\claude-client\interceptor.exe"
            Safe-Copy "cchook\interceptor.exe" "dist\windows-amd64\claude-client\cchook\interceptor.exe"
        }
    }
    if (Test-Path "cchook\interceptor.exe") {
        Safe-Copy "cchook\interceptor.exe" "dist\windows-amd64\interceptor.exe"
        Safe-Copy "cchook\interceptor.exe" "dist\windows-amd64\cchook-interceptor.exe"
    }
}

# 6b. Update plugin hook adapters inside workspace
if (Test-Path "plugins") {
    Get-ChildItem -Path "plugins" -Filter "bap-hook-adapter.exe" -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
        Safe-Copy "bap-edge\bapedge.exe" $_.FullName
    }
}

# 7. Update every installed copy, so `bap` on PATH is never left on an older build.
#    Install locations: %USERPROFILE%\.bap\bin (what `bap install` uses and the agent hooks call),
#    %USERPROFILE%\bin, and any other PATH directory holding a bapedge build (e.g. a Python
#    Scripts directory a wheel copied binaries into). In each one, every BAP file already there is
#    refreshed; the core binaries are always written to %USERPROFILE%\.bap\bin.
$installSources = [ordered]@{
    "bap.exe"                 = "bap-edge\bapedge.exe"
    "bapedge.exe"             = "bap-edge\bapedge.exe"
    "bapmcp.exe"              = "bap-edge\bapedge.exe"
    "ltd-agent.exe"           = "bap-edge\bapedge.exe"
    "bap-hook-adapter.exe"    = "bap-edge\bapedge.exe"
    "interceptor.exe"         = "cchook\interceptor.exe"
    "cchook-interceptor.exe"  = "cchook\interceptor.exe"
    "bapcontrolplane.exe"     = "bap-controlplane\bapcontrolplane.exe"
    "bapdashboard.exe"        = "bap-controlplane\bapdashboard.exe"
    "bapgateway.exe"          = "bap-gateway\bapgateway.exe"
    "review_session.ps1"      = "bap\review_session.ps1"
    "review_session_impl.ps1" = "bap\review_session_impl.ps1"
    "session_calls.ps1"       = "bap\session_calls.ps1"
    "review_session.bat"      = "bap\review_session.bat"
    "review_session.sh"       = "bap\review_session.sh"
    "policy.cedar"            = "policy.cedar"
    "schema.json"             = "schema.json"
    "bap-config.json"         = "bap-config.json"
}
$alwaysInstall = @("bap.exe", "bapedge.exe", "bapmcp.exe", "interceptor.exe")

function Test-IsBapEdgeBuild($exe) {
    # A wheel may install a Python launcher under the same name; only a bapedge build reports this.
    try { return ((& $exe version 2>$null | Out-String) -match '^\s*bapedge v') } catch { return $false }
}

function Remove-StaleCopies($dir) {
    # Safe-Copy (and older installers) park locked binaries as <name>.old or <name>.old.<pid>.<ms>.
    Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '\.old(\.\d+\.\d+)?$' } |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
}

$installDirs = @()
if (-not $SkipUserInstall) {
    $bapHomeBin = Join-Path $env:USERPROFILE ".bap\bin"
    $installDirs += $bapHomeBin
    $userBin = Join-Path $env:USERPROFILE "bin"
    if (Test-Path $userBin) { $installDirs += $userBin }
    foreach ($cmd in (Get-Command bap, bapedge -All -CommandType Application -ErrorAction SilentlyContinue)) {
        $dir = Split-Path -Parent $cmd.Source
        if ($dir -and ($dir -ne $rootDir) -and (Test-IsBapEdgeBuild $cmd.Source)) { $installDirs += $dir }
    }
    $installDirs = @($installDirs | ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\') } | Select-Object -Unique)

    foreach ($dir in $installDirs) {
        foreach ($name in $installSources.Keys) {
            $src = $installSources[$name]
            $dst = Join-Path $dir $name
            $wanted = (Test-Path $dst) -or (($dir -eq $bapHomeBin) -and ($alwaysInstall -contains $name))
            if ($wanted -and (Test-Path $src)) { Safe-Copy $src $dst }
        }
        Remove-StaleCopies $dir
        Write-Host "    updated $dir"
    }
}

# 8. Always update Python wheel package staging directory so 'bap install' / wheels never use stale binaries
New-Item -ItemType Directory -Path "bap\bin\windows-amd64" -Force | Out-Null
Safe-Copy "bap-edge\bapedge.exe" "bap\bin\windows-amd64\bapedge.exe"
Safe-Copy "bap-edge\bapedge.exe" "bap\bin\windows-amd64\bapmcp.exe"
Safe-Copy "bap-controlplane\bapcontrolplane.exe" "bap\bin\windows-amd64\bapcontrolplane.exe"
Safe-Copy "bap-gateway\bapgateway.exe" "bap\bin\windows-amd64\bapgateway.exe"
if (Test-Path "cchook\interceptor.exe") {
    Safe-Copy "cchook\interceptor.exe" "bap\bin\windows-amd64\interceptor.exe"
    Safe-Copy "cchook\interceptor.exe" "bap\bin\windows-amd64\cchook-interceptor.exe"
}
Safe-Copy "policy.cedar" "bap\bin\windows-amd64\policy.cedar"
Safe-Copy "schema.json" "bap\bin\windows-amd64\schema.json"
Safe-Copy "bap-config.json" "bap\bin\windows-amd64\bap-config.json"

# Purge stale backup copies left beside the binaries this script wrote
foreach ($dir in @($rootDir, "dist\windows-amd64", "dist\windows-amd64\claude-client", "bap\bin\windows-amd64")) {
    if (Test-Path $dir) { Remove-StaleCopies $dir }
}

# 9. Verify: every installed bapedge copy, and whatever `bap` resolves to, must be this build.
if (-not $SkipUserInstall) {
    $stale = @()
    $checked = @($installDirs | ForEach-Object { Join-Path $_ "bap.exe"; Join-Path $_ "bapedge.exe" } | Where-Object { Test-Path $_ })
    # Only a bapedge build can be checked; a Python launcher of the same name reports no commit.
    $onPath = Get-Command bap -CommandType Application -All -ErrorAction SilentlyContinue |
        Where-Object { Test-IsBapEdgeBuild $_.Source } | Select-Object -First 1
    if ($onPath) { $checked += $onPath.Source }
    foreach ($exe in ($checked | Select-Object -Unique)) {
        $reported = (& $exe version 2>$null | Out-String).Trim()
        if ($reported -notmatch [regex]::Escape("commit: $gitCommit,")) { $stale += "$exe -> $reported" }
    }
    if ($stale.Count -gt 0) {
        throw "Installed binaries are not the new build ($gitCommit):`n  $($stale -join "`n  ")"
    }
    if ($onPath) { Write-Host "    bap on PATH: $($onPath.Source) ($gitCommit)" }
}

Write-Host ">>> Binaries successfully compiled and updated to version $Version." -ForegroundColor Green

