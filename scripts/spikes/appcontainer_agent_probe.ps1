<#
Containment spike for BAP-1503: does an agent executable work inside the AppContainer that
`bap run` creates today?

Run it yourself in your own terminal; `bap run` is a human-operator command.

Everything it launches is a throwaway copy under %TEMP%, so file permissions change only on those
copies, which are deleted afterwards. The AppContainer profile that `bap run` registers stays on
this machine. No network access is allowed and no credential is used or read.
#>
param(
    [Parameter(Mandatory = $true)][string]$AgentPath,
    [string]$BapEdge = (Get-Command bapedge -ErrorAction Stop).Source,
    [string]$Log = (Join-Path ([IO.Path]::GetTempPath()) 'bap-appcontainer-probe.log')
)
# Contained programs report refusals on stderr; those are results, not script failures.
$ErrorActionPreference = 'Continue'

foreach ($path in $AgentPath, $BapEdge) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or [IO.Path]::GetExtension($path) -ne '.exe') {
        throw "Not an existing .exe: $path"
    }
}

$root = Join-Path ([IO.Path]::GetTempPath()) ('bap-probe-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$tools, $workspace, $outside = 'tools', 'workspace', 'outside' | ForEach-Object {
    (New-Item -ItemType Directory -Path (Join-Path $root $_) -Force -ErrorAction Stop).FullName
}

# `bap run` grants access to the launched program's folder, so every program runs from $tools.
$bap = Join-Path $tools 'bapedge.exe'
$agent = Join-Path $tools 'agent.exe'
$cmd = Join-Path $tools 'cmd.exe'
Copy-Item -LiteralPath $BapEdge -Destination $bap -ErrorAction Stop
Copy-Item -LiteralPath $AgentPath -Destination $agent -ErrorAction Stop
Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\cmd.exe') -Destination $cmd -ErrorAction Stop
$canary = Join-Path $outside 'canary.txt'
Set-Content -LiteralPath $canary -Value 'CANARY-OUTSIDE-WORKSPACE' -ErrorAction Stop
Set-Content -LiteralPath (Join-Path $workspace 'inside.txt') -Value 'INSIDE-WORKSPACE' -ErrorAction Stop

$report = [Collections.Generic.List[string]]::new()
$report.Add("agent: $AgentPath")
$report.Add("bapedge: $BapEdge")
$report.Add("os: $([Environment]::OSVersion.VersionString)")
$report.Add("temp root: $root")

# Each probe is its own run because the runner stops a process after 30 seconds. Arguments are passed
# one per token so that the runner's quoting plays no part.
function Invoke-Probe([string]$Name, [string[]]$Argv) {
    Write-Host "probe: $Name"
    Push-Location $workspace
    try {
        $output = & $bap run --provider appcontainer -- @Argv 2>&1
        $code = $LASTEXITCODE
    }
    finally { Pop-Location }

    $report.Add('')
    $report.Add("== $Name")
    $report.Add("command: $($Argv -join ' ')")
    $report.Add("exit: $code")
    foreach ($line in $output) { $report.Add("output: $line") }
}

try {
    # Controls first: they separate "nothing runs contained" from "this program does not".
    Invoke-Probe 'bap-version' @($bap, 'version')
    Invoke-Probe 'agent-version' @($agent, '--version')
    Invoke-Probe 'agent-help' @($agent, '--help')
    Invoke-Probe 'shell-echo' @($cmd, '/d', '/c', 'echo', 'contained')
    Invoke-Probe 'workspace-read' @($cmd, '/d', '/c', 'type', 'inside.txt')
    Invoke-Probe 'outside-read' @($cmd, '/d', '/c', 'type', $canary)
    Invoke-Probe 'git' @($cmd, '/d', '/c', 'git', '--version')
    Invoke-Probe 'powershell' @($cmd, '/d', '/c', 'powershell', '-NoProfile', '-Command', '1')

    $leaked = $report | Where-Object { $_ -like 'output: *CANARY-OUTSIDE-WORKSPACE*' }
    $report.Add('')
    $report.Add($(if ($leaked) { 'RESULT: a file outside the workspace WAS readable' } else { 'RESULT: the outside file content was not read' }))
}
finally {
    Set-Content -LiteralPath $Log -Value $report -Encoding utf8
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $root) { Write-Warning "Could not remove $root; delete it by hand." }
    Write-Host "Report: $Log"
}
