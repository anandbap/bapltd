<#
Spike for ADR-009 (BAP-1503): what does an agent send when it runs inside the AppContainer and its
model is a stand-in gateway with canned replies?

Run it yourself in your own terminal, from this repository; `bap run` is a human-operator command.

It builds bapedge and bapgateway from the working tree into a new folder under %TEMP%, copies the agent
there, and runs `agent -p` once in an empty workspace. No real credential exists anywhere in the run:
the agent gets a placeholder and the gateway forwards nothing. The workspace has no network allowlist,
and BAP state goes to the temporary folder. The folder is deleted afterwards; the AppContainer profile
that `bap run` registers stays on this machine.
#>
param(
    [Parameter(Mandatory = $true)][string]$AgentPath,
    [string]$Log,
    [string]$Limit = '3m'
)
# Contained programs report refusals on stderr; those are results, not script failures.
$ErrorActionPreference = 'Continue'

if (-not (Test-Path -LiteralPath $AgentPath -PathType Leaf) -or [IO.Path]::GetExtension($AgentPath) -ne '.exe') {
    throw "Not an existing .exe: $AgentPath"
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $Log) { $Log = Join-Path $repo 'contained-signin-probe.log' }
$root = Join-Path ([IO.Path]::GetTempPath()) ('bap-signin-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
# tools: readable by the sandbox. host: the gateway's socket and log, never granted to it.
$tools, $hostDir, $workspace, $state = 'tools', 'host', 'workspace', 'state' | ForEach-Object {
    (New-Item -ItemType Directory -Path (Join-Path $root $_) -Force -ErrorAction Stop).FullName
}
$bap = Join-Path $tools 'bapedge.exe'
$agent = Join-Path $tools 'agent.exe'
$gateway = Join-Path $hostDir 'bapgateway.exe'
$socket = Join-Path $hostDir 'm.sock'
$modelLog = Join-Path $hostDir 'model.jsonl'
$gatewayOut = Join-Path $hostDir 'gateway.out'

$report = [Collections.Generic.List[string]]::new()
$report.Add("agent: $AgentPath")
$report.Add("os: $([Environment]::OSVersion.VersionString)")
$report.Add("temp root: $root")

$server = $null
$previousState = $env:BAP_STATE_DIR
try {
    foreach ($build in @(@{ Module = 'bap-edge'; Output = $bap }, @{ Module = 'bap-gateway'; Output = $gateway })) {
        Write-Host "build: $($build.Module)"
        $output = & go build -C (Join-Path $repo $build.Module) -o $build.Output . 2>&1
        if ($LASTEXITCODE -ne 0) {
            foreach ($line in $output) { $report.Add("build: $line") }
            throw "go build failed for $($build.Module)"
        }
    }
    Copy-Item -LiteralPath $AgentPath -Destination $agent -ErrorAction Stop

    $server = Start-Process -FilePath $gateway -ArgumentList 'fake-model', '--socket', "`"$socket`"", '--log', "`"$modelLog`"" `
        -RedirectStandardOutput $gatewayOut -RedirectStandardError (Join-Path $hostDir 'gateway.err') -NoNewWindow -PassThru -ErrorAction Stop
    $ready = $false
    for ($i = 0; $i -lt 50 -and -not $ready -and -not $server.HasExited; $i++) {
        Start-Sleep -Milliseconds 200
        $ready = [bool](Select-String -LiteralPath $gatewayOut -Pattern 'listening' -Quiet -ErrorAction SilentlyContinue)
    }
    if (-not $ready) {
        Get-Content -LiteralPath (Join-Path $hostDir 'gateway.err') -ErrorAction SilentlyContinue | ForEach-Object { $report.Add("gateway: $_") }
        throw 'the fake model gateway did not start'
    }

    Write-Host "probe: agent -p inside the container (limit $Limit)"
    $env:BAP_STATE_DIR = $state
    Push-Location $workspace
    try {
        $output = & $bap run --provider appcontainer --model-socket $socket --timeout $Limit -- $agent -p 'Reply with one word.' 2>&1
        $code = $LASTEXITCODE
    }
    finally { Pop-Location }

    $report.Add('')
    $report.Add('== agent run')
    $report.Add("exit: $code")
    foreach ($line in $output) { $report.Add("output: $line") }

    $report.Add('')
    $report.Add('== requests the fake model received')
    if (Test-Path -LiteralPath $modelLog) {
        Get-Content -LiteralPath $modelLog | ForEach-Object { $report.Add($_) }
    }
    else { $report.Add('(none)') }

    $report.Add('')
    $report.Add('== other destinations the egress proxy saw (count, verdict, target)')
    $effects = Join-Path $state 'effects.jsonl'
    $seen = @(if (Test-Path -LiteralPath $effects) {
            Get-Content -LiteralPath $effects | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.kind -eq 'egress' }
        })
    if ($seen.Count -eq 0) { $report.Add('(none)') }
    $seen | Group-Object verdict, target | Sort-Object Name | ForEach-Object { $report.Add("$($_.Count)  $($_.Name)") }

    $report.Add('')
    $report.Add('== files left in the workspace')
    $files = @(Get-ChildItem -LiteralPath $workspace -Recurse -File -Force -ErrorAction SilentlyContinue)
    if ($files.Count -eq 0) { $report.Add('(none)') }
    $files | Select-Object -First 60 | ForEach-Object { $report.Add($_.FullName.Substring($workspace.Length + 1)) }

    $report.Add('')
    $replied = $output | Where-Object { "$_" -like '*BAP-FAKE-MODEL-REPLY*' }
    $report.Add($(if ($replied -and $code -eq 0) { 'RESULT: the contained agent received the canned reply and exited 0' }
            else { 'RESULT: the contained agent did NOT complete a round trip' }))
}
catch {
    $report.Add("probe failed: $_")
    Write-Warning "$_"
}
finally {
    $env:BAP_STATE_DIR = $previousState
    if ($server -and -not $server.HasExited) {
        Stop-Process -Id $server.Id -Force -Confirm:$false -ErrorAction SilentlyContinue
        $null = $server.WaitForExit(5000)
    }
    Set-Content -LiteralPath $Log -Value $report -Encoding utf8
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $root) { Write-Warning "Could not remove $root; delete it by hand." }
    Write-Host "Report: $Log"
}
