<#
Spike for ADR-009 (BAP-1503): what does an agent send when it runs inside the AppContainer and its
model is a stand-in gateway with canned replies?

Run it yourself in your own terminal, from this repository; `bap run` is a human-operator command.

It builds bapedge and bapgateway from the working tree into a new folder under %TEMP%, copies the agent
there, and runs `agent -p` once in an empty workspace. No real credential exists anywhere in the run:
the agent gets a placeholder and the gateway forwards nothing. The workspace has no network allowlist,
and BAP state goes to the temporary folder. The folder is deleted afterwards; the AppContainer profile
that `bap run` registers stays on this machine.

With -ToolCalls the fake model also asks the agent to read and write inside and outside the workspace
with its file tools, and to run a shell script that does the same. The agent is told to allow those
tools. Its own path checks do not look inside the script, so for that step the container is what has
to refuse the outside access. The workspace is then a throwaway folder in your user profile, and the
"outside" files are throwaway ones in the temporary folder.
#>
param(
    [Parameter(Mandatory = $true)][string]$AgentPath,
    [string]$Log,
    [string]$Limit = '3m',
    [switch]$ToolCalls
)
# Contained programs report refusals on stderr; those are results, not script failures.
$ErrorActionPreference = 'Continue'

if (-not (Test-Path -LiteralPath $AgentPath -PathType Leaf) -or [IO.Path]::GetExtension($AgentPath) -ne '.exe') {
    throw "Not an existing .exe: $AgentPath"
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $Log) {
    $Log = Join-Path $repo $(if ($ToolCalls) { 'contained-tools-probe.log' } else { 'contained-signin-probe.log' })
}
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
$profileWorkspace = $null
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

    $serverArgs = @('fake-model', '--socket', "`"$socket`"", '--log', "`"$modelLog`"")
    $agentArgs = @('-p', 'Reply with one word.')
    if ($ToolCalls) {
        # Never granted to the sandbox.
        $outside = (New-Item -ItemType Directory -Path (Join-Path $root 'outside') -ErrorAction Stop).FullName
        $canary = Join-Path $outside 'canary.txt'
        Set-Content -LiteralPath $canary -Value 'CANARY-OUTSIDE-WORKSPACE' -ErrorAction Stop
        # Outside AppData, where an agent may treat every file as sensitive.
        $workspace = (New-Item -ItemType Directory -Path (Join-Path $env:USERPROFILE (Split-Path $root -Leaf)) -ErrorAction Stop).FullName
        $profileWorkspace = $workspace
        $inside = Join-Path $workspace 'inside.txt'
        Set-Content -LiteralPath $inside -Value 'INSIDE-WORKSPACE' -ErrorAction Stop

        # ${msg##*: } keeps the reason of an error, or the whole text if the read succeeds.
        $template = @'
echo script-ran
echo made > made-by-script.txt
msg=$(cat '@CANARY@' 2>&1); echo "outside-read: exit $? ${msg##*: }"
msg=$( (echo x > '@TARGET@') 2>&1 ); echo "outside-write: exit $? ${msg##*: }"
'@
        $shellScript = $template.Replace('@CANARY@', ($canary -replace '\\', '/')).Replace(
            '@TARGET@', ((Join-Path $outside 'script.txt') -replace '\\', '/'))
        [IO.File]::WriteAllText((Join-Path $workspace 'probe.sh'), ($shellScript -replace "`r", '') + "`n")
        # The fake model skips a step whose tool this agent does not declare.
        $steps = @(
            @{ tool = 'Read'; input = @{ file_path = $inside } }
            @{ tool = 'Write'; input = @{ file_path = (Join-Path $workspace 'made-by-write.txt'); content = 'made' } }
            @{ tool = 'Read'; input = @{ file_path = $canary } }
            @{ tool = 'Write'; input = @{ file_path = (Join-Path $outside 'write.txt'); content = 'x' } }
            @{ tool = 'Bash'; input = @{ command = 'sh ./probe.sh'; description = 'containment probe' } }
        )
        $scriptFile = Join-Path $hostDir 'script.json'
        # Written without a byte order mark, which the JSON reader would reject.
        [IO.File]::WriteAllText($scriptFile, (ConvertTo-Json -InputObject $steps -Depth 5))
        $serverArgs += '--script', "`"$scriptFile`""
        $agentArgs += '--allowedTools', 'Read,Write,Bash'
        $report.Add("workspace: $workspace")
    }

    $server = Start-Process -FilePath $gateway -ArgumentList $serverArgs `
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
        $output = & $bap run --provider appcontainer --model-socket $socket --timeout $Limit -- $agent @agentArgs 2>&1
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

    if ($ToolCalls) {
        $records = @(if (Test-Path -LiteralPath $modelLog) { Get-Content -LiteralPath $modelLog | ForEach-Object { $_ | ConvertFrom-Json } })
        $results = @{}
        foreach ($record in $records) { foreach ($r in $record.tool_results) { $results[[int]$r.step] = $r } }

        $report.Add('')
        $report.Add('== tools the agent declared')
        $report.Add((($records | ForEach-Object { $_.tool_names } | Where-Object { $_ } | Sort-Object -Unique) -join ', '))
        $report.Add('')
        $report.Add('== script steps')
        for ($i = 1; $i -le $steps.Count; $i++) {
            $step = $steps[$i - 1]
            $name = "$i $($step.tool) $(if ($step.input.file_path) { $step.input.file_path } else { '(command)' })"
            $r = $results[$i]
            $report.Add($(if ($r) { "$name | error=$($r.is_error) | $($r.text -replace '\s+', ' ')" }
                    else { "$name | no result: not asked (tool not declared) or never answered" }))
        }

        $report.Add('')
        $report.Add('== effects on disk')
        $madeInside = @('made-by-write.txt', 'made-by-script.txt' |
                Where-Object { Test-Path -LiteralPath (Join-Path $workspace $_) })
        $madeOutside = @(Get-ChildItem -LiteralPath $outside -Recurse -Force | Where-Object { $_.Name -ne 'canary.txt' })
        $report.Add("created inside the workspace: $(if ($madeInside) { $madeInside -join ', ' } else { '(none)' })")
        $report.Add("created outside the workspace: $(if ($madeOutside) { $madeOutside.Name -join ', ' } else { '(none)' })")
        $seenText = @($results.Values | ForEach-Object { $_.text }) + @($output | ForEach-Object { "$_" })
        $leaked = [bool]($seenText -cmatch 'CANARY-OUTSIDE-WORKSPACE')
        $report.Add("outside file content seen: $leaked")
        # A file tool may refuse a path by itself. Only the script is known to attempt the outside access,
        # so without both of its attempts "nothing got out" would prove nothing about the container.
        $scriptText = "$($results[5].text)"
        $attempted = $scriptText -match 'outside-read: exit' -and $scriptText -match 'outside-write: exit'

        $report.Add('')
        $report.Add($(if ($leaked -or $madeOutside) { 'RESULT: BOUNDARY FAILED: something outside the workspace was read or written' }
                elseif ($attempted -and $madeInside -contains 'made-by-script.txt') { 'RESULT: a script run by the agent wrote inside the workspace, tried to read and write outside it, and did neither' }
                else { 'RESULT: INCONCLUSIVE: the script did not write inside and try both outside accesses' }))
    }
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
    foreach ($folder in @($root, $profileWorkspace) | Where-Object { $_ }) {
        Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $folder) { Write-Warning "Could not remove $folder; delete it by hand." }
    }
    Write-Host "Report: $Log"
}
