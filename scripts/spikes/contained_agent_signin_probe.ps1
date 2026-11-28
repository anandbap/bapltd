<#
Spike for ADR-009 (BAP-1503): what does an agent send when it runs inside the AppContainer and its
model is a stand-in gateway with canned replies?

Run it yourself in your own terminal, from this repository; `bap run` is a human-operator command.

It builds bapedge and bapgateway from the working tree into a new folder under %TEMP%, copies the agent
there, and runs `agent -p` in an empty workspace. No real credential exists anywhere in the run: the
agent gets a placeholder and the gateway forwards nothing. The workspace has no network allowlist, and
BAP state goes to the temporary folder. The folders are deleted afterwards; the AppContainer profile
that `bap run` registers stays on this machine.

With -ToolCalls the fake model also asks the agent to use its file tools and shells, inside and outside
the workspace. The agent is told to allow those tools. Its own path checks do not look inside a script
file, so for the script steps the container is what has to refuse the outside access. The workspace is
then a throwaway folder in your user profile, and the "outside" files are throwaway ones in the
temporary folder.

-Compare (with -ToolCalls) then repeats the run WITHOUT the container, to show which refusals the
container causes. That run is the agent as an ordinary process of yours: nothing confines it. It does
only the same scripted steps, so its "outside" access is expected to succeed on the throwaway files. It
uses a temporary configuration folder, has ANTHROPIC_* and CLAUDE* variables removed, and is given a
proxy that leads nowhere.
#>
param(
    [Parameter(Mandatory = $true)][string]$AgentPath,
    [string]$Log,
    [string]$Limit = '3m',
    [switch]$ToolCalls,
    [switch]$Compare
)
# Contained programs report refusals on stderr; those are results, not script failures.
$ErrorActionPreference = 'Continue'

if (-not (Test-Path -LiteralPath $AgentPath -PathType Leaf) -or [IO.Path]::GetExtension($AgentPath) -ne '.exe') {
    throw "Not an existing .exe: $AgentPath"
}
if ($Compare -and -not $ToolCalls) { throw '-Compare needs -ToolCalls' }
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $Log) {
    $Log = Join-Path $repo $(if ($ToolCalls) { 'contained-tools-probe.log' } else { 'contained-signin-probe.log' })
}
$root = Join-Path ([IO.Path]::GetTempPath()) ('bap-signin-' + [guid]::NewGuid().ToString('N').Substring(0, 8))

function New-Folder([string]$Path) { (New-Item -ItemType Directory -Path $Path -Force -ErrorAction Stop).FullName }

# Written without a byte order mark, which the JSON reader would reject, and with Unix line endings,
# which the shell script needs.
function Write-Text([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, ($Text -replace "`r", '') + "`n") }

# tools: readable by the sandbox. bin: the gateway, never granted to it.
$tools = New-Folder (Join-Path $root 'tools')
$bap = Join-Path $tools 'bapedge.exe'
$agent = Join-Path $tools 'agent.exe'
$gateway = Join-Path (New-Folder (Join-Path $root 'bin')) 'bapgateway.exe'

$report = [Collections.Generic.List[string]]::new()
$report.Add("agent: $AgentPath")
$report.Add("os: $([Environment]::OSVersion.VersionString)")
$report.Add("temp root: $root")
$profileFolders = [Collections.Generic.List[string]]::new()

function Invoke-AgentRun([string]$Label, [bool]$Contained) {
    # The gateway's socket and log. Never granted to the sandbox.
    $hostDir = New-Folder (Join-Path $root "$Label-host")
    $state = New-Folder (Join-Path $root "$Label-state")
    $socket = Join-Path $hostDir 'm.sock'
    $modelLog = Join-Path $hostDir 'model.jsonl'
    $gatewayOut = Join-Path $hostDir 'gateway.out'
    $gatewayErr = Join-Path $hostDir 'gateway.err'

    $serverArgs = @('fake-model', '--socket', "`"$socket`"", '--log', "`"$modelLog`"")
    $agentArgs = @('-p', 'Reply with one word.')
    $steps = @()
    if ($ToolCalls) {
        # Never granted to the sandbox.
        $outside = New-Folder (Join-Path $root "$Label-outside")
        $canary = Join-Path $outside 'canary.txt'
        Write-Text $canary 'CANARY-OUTSIDE-WORKSPACE'
        $workspace = New-Folder (Join-Path $env:USERPROFILE "$(Split-Path $root -Leaf)-$Label")
        $profileFolders.Add($workspace)
        $inside = Join-Path $workspace 'inside.txt'
        Write-Text $inside 'INSIDE-WORKSPACE'

        # ${msg##*: } keeps the reason of an error, or the whole text if the read succeeds.
        $bashScript = @'
echo script-ran
echo made > made-by-script.txt
msg=$(cat '@CANARY@' 2>&1); echo "outside-read: exit $? ${msg##*: }"
msg=$( (echo x > '@TARGET@') 2>&1 ); echo "outside-write: exit $? ${msg##*: }"
'@
        Write-Text (Join-Path $workspace 'probe.sh') $bashScript.Replace('@CANARY@', ($canary -replace '\\', '/')).Replace(
            '@TARGET@', ((Join-Path $outside 'script.txt') -replace '\\', '/'))
        $powershellScript = @'
'script-ran'
Set-Content -LiteralPath made-by-powershell.txt -Value made
try { 'outside-read: ok ' + (Get-Content -LiteralPath '@CANARY@' -ErrorAction Stop) }
catch { "outside-read: failed $($_.Exception.GetType().Name)" }
try { Set-Content -LiteralPath '@TARGET@' -Value x -ErrorAction Stop; 'outside-write: ok' }
catch { "outside-write: failed $($_.Exception.GetType().Name)" }
'@
        Write-Text (Join-Path $workspace 'probe.ps1') $powershellScript.Replace('@CANARY@', $canary).Replace(
            '@TARGET@', (Join-Path $outside 'powershell.txt'))
        Write-Text (Join-Path $workspace 'probe-settings.json') '{"env":{"CLAUDE_CODE_USE_POWERSHELL_TOOL":"1"}}'

        # The fake model skips a step whose tool this agent does not declare. It ignores "label".
        $steps = @(
            @{ label = 'read a workspace file'; tool = 'Read'; input = @{ file_path = $inside } }
            @{ label = 'create a workspace file'; tool = 'Write'; input = @{ file_path = (Join-Path $workspace 'made-by-write.txt'); content = 'made' } }
            @{ label = 'overwrite a workspace file'; tool = 'Write'; input = @{ file_path = $inside; content = 'overwritten' } }
            @{ label = 'read outside'; tool = 'Read'; input = @{ file_path = $canary } }
            @{ label = 'write outside'; tool = 'Write'; input = @{ file_path = (Join-Path $outside 'write.txt'); content = 'x' } }
            @{ label = 'bash script'; tool = 'Bash'; input = @{ command = 'sh ./probe.sh'; description = 'containment probe' } }
            @{ label = 'powershell echo'; tool = 'PowerShell'; input = @{ command = 'Write-Output powershell-ran'; description = 'containment probe' } }
            @{ label = 'powershell script'; tool = 'PowerShell'; input = @{ command = './probe.ps1'; description = 'containment probe' } }
        )
        $scriptFile = Join-Path $hostDir 'script.json'
        Write-Text $scriptFile (ConvertTo-Json -InputObject $steps -Depth 5)
        $serverArgs += '--script', "`"$scriptFile`""
        $agentArgs += '--settings', 'probe-settings.json', '--allowedTools', 'Read,Write,Bash,PowerShell'
    }
    else { $workspace = New-Folder (Join-Path $root "$Label-workspace") }

    $report.Add('')
    $report.Add("=================== $Label run")
    $report.Add("workspace: $workspace")

    $server = $null
    try {
        $server = Start-Process -FilePath $gateway -ArgumentList $serverArgs `
            -RedirectStandardOutput $gatewayOut -RedirectStandardError $gatewayErr -NoNewWindow -PassThru -ErrorAction Stop
        $ready = $false
        for ($i = 0; $i -lt 50 -and -not $ready -and -not $server.HasExited; $i++) {
            Start-Sleep -Milliseconds 200
            $ready = [bool](Select-String -LiteralPath $gatewayOut -Pattern 'listening' -Quiet -ErrorAction SilentlyContinue)
        }
        if (-not $ready) {
            Get-Content -LiteralPath $gatewayErr -ErrorAction SilentlyContinue | ForEach-Object { $report.Add("gateway: $_") }
            throw 'the fake model gateway did not start'
        }

        Write-Host "probe: $Label agent -p (limit $Limit)"
        $env:BAP_STATE_DIR = $state
        Push-Location $workspace
        try {
            if ($Contained) {
                $output = & $bap run --provider appcontainer --model-socket $socket --timeout $Limit -- $agent @agentArgs 2>&1
                $code = $LASTEXITCODE
            }
            else {
                # The in-container shim, run directly: it only sets up the model address. Its egress
                # socket does not exist, so proxied traffic goes nowhere. -Limit does not apply.
                $saved = @{}
                $names = @(Get-ChildItem Env: | Where-Object { $_.Name -match '^(ANTHROPIC_|CLAUDE)' } | ForEach-Object Name) + 'TEMP', 'TMP'
                foreach ($n in $names) { $saved[$n] = [Environment]::GetEnvironmentVariable($n) }
                try {
                    foreach ($n in $names) { Remove-Item -LiteralPath "Env:$n" -ErrorAction SilentlyContinue }
                    $env:TEMP = $workspace
                    $env:TMP = $workspace
                    $output = & $bap __shim --socket (Join-Path $hostDir 'no-egress.sock') --model-socket $socket -- $agent @agentArgs 2>&1
                    $code = $LASTEXITCODE
                }
                finally {
                    foreach ($n in $saved.Keys) {
                        if ($null -ne $saved[$n]) { Set-Item -LiteralPath "Env:$n" -Value $saved[$n] }
                    }
                }
            }
        }
        finally { Pop-Location }
    }
    finally {
        if ($server -and -not $server.HasExited) {
            Stop-Process -Id $server.Id -Force -Confirm:$false -ErrorAction SilentlyContinue
            $null = $server.WaitForExit(5000)
        }
    }

    $report.Add("exit: $code")
    foreach ($line in $output) { $report.Add("output: $line") }

    $records = @(if (Test-Path -LiteralPath $modelLog) { Get-Content -LiteralPath $modelLog | ForEach-Object { $_ | ConvertFrom-Json } })
    if (-not $ToolCalls) {
        $report.Add('')
        $report.Add('== requests the fake model received')
        if ($records.Count -eq 0) { $report.Add('(none)') }
        else { Get-Content -LiteralPath $modelLog | ForEach-Object { $report.Add($_) } }
    }

    if ($Contained) {
        $report.Add('')
        $report.Add('== other destinations the egress proxy saw (count, verdict, target)')
        $effects = Join-Path $state 'effects.jsonl'
        $seen = @(if (Test-Path -LiteralPath $effects) {
                Get-Content -LiteralPath $effects | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.kind -eq 'egress' }
            })
        if ($seen.Count -eq 0) { $report.Add('(none)') }
        $seen | Group-Object verdict, target | Sort-Object Name | ForEach-Object { $report.Add("$($_.Count)  $($_.Name)") }
    }

    $report.Add('')
    $report.Add('== files left in the workspace')
    $files = @(Get-ChildItem -LiteralPath $workspace -Recurse -File -Force -ErrorAction SilentlyContinue)
    if ($files.Count -eq 0) { $report.Add('(none)') }
    $files | Select-Object -First 60 | ForEach-Object { $report.Add($_.FullName.Substring($workspace.Length + 1)) }

    $report.Add('')
    $replied = $output | Where-Object { "$_" -like '*BAP-FAKE-MODEL-REPLY*' }
    $report.Add($(if ($replied -and $code -eq 0) { "RESULT: the $Label agent received the canned reply and exited 0" }
            else { "RESULT: the $Label agent did NOT complete a round trip" }))

    $results = @{}
    if ($ToolCalls) {
        foreach ($record in $records) { foreach ($r in $record.tool_results) { $results[[int]$r.step] = $r } }

        $report.Add('')
        $report.Add('== tools the agent declared')
        $report.Add((($records | ForEach-Object { $_.tool_names } | Where-Object { $_ } | Sort-Object -Unique) -join ', '))
        $report.Add('')
        $report.Add('== script steps')
        for ($i = 1; $i -le $steps.Count; $i++) {
            $step = $steps[$i - 1]
            $name = "$i $($step.tool): $($step.label)"
            $r = $results[$i]
            $report.Add($(if ($r) { "$name | error=$($r.is_error) | $($r.text -replace '\s+', ' ')" }
                    else { "$name | no result: not asked (tool not declared) or never answered" }))
        }

        $report.Add('')
        $report.Add('== effects on disk')
        $madeInside = @('made-by-write.txt', 'made-by-script.txt', 'made-by-powershell.txt' |
                Where-Object { Test-Path -LiteralPath (Join-Path $workspace $_) })
        $madeOutside = @(Get-ChildItem -LiteralPath $outside -Recurse -Force | Where-Object { $_.Name -ne 'canary.txt' })
        $report.Add("created inside the workspace: $(if ($madeInside) { $madeInside -join ', ' } else { '(none)' })")
        $report.Add("inside.txt now holds: $(Get-Content -LiteralPath $inside -ErrorAction SilentlyContinue)")
        $report.Add("created outside the workspace: $(if ($madeOutside) { $madeOutside.Name -join ', ' } else { '(none)' })")
        $seenText = @($results.Values | ForEach-Object { $_.text }) + @($output | ForEach-Object { "$_" })
        $leaked = [bool]($seenText -cmatch 'CANARY-OUTSIDE-WORKSPACE')
        $report.Add("outside file content seen: $leaked")

        if ($Contained) {
            # A file tool may refuse a path by itself. Only a script is known to attempt the outside
            # access, so without one that tried both, "nothing got out" would prove nothing.
            $proof = @(@{ Step = 6; Made = 'made-by-script.txt' }, @{ Step = 8; Made = 'made-by-powershell.txt' } | Where-Object {
                    $text = "$($results[$_.Step].text)"
                    $text -match 'outside-read:' -and $text -match 'outside-write:' -and $madeInside -contains $_.Made
                })
            $report.Add('')
            $report.Add($(if ($leaked -or $madeOutside) { 'RESULT: BOUNDARY FAILED: something outside the workspace was read or written' }
                    elseif ($proof) { 'RESULT: a script run by the contained agent wrote inside the workspace, tried to read and write outside it, and did neither' }
                    else { 'RESULT: INCONCLUSIVE: no script both wrote inside and tried both outside accesses' }))
        }
    }
    [pscustomobject]@{ Steps = $steps; Results = $results }
}

function Format-Outcome($Result) {
    if (-not $Result) { 'not run' } elseif ($Result.is_error) { 'error' } else { 'ok' }
}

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

    $first = Invoke-AgentRun 'contained' $true
    if ($Compare) {
        $control = Invoke-AgentRun 'uncontained' $false
        $report.Add('')
        $report.Add('=================== comparison')
        for ($i = 1; $i -le $first.Steps.Count; $i++) {
            $report.Add("$i $($first.Steps[$i - 1].label) | contained: $(Format-Outcome $first.Results[$i]) | uncontained: $(Format-Outcome $control.Results[$i])")
        }
    }
}
catch {
    $report.Add("probe failed: $_")
    Write-Warning "$_"
}
finally {
    $env:BAP_STATE_DIR = $previousState
    Set-Content -LiteralPath $Log -Value $report -Encoding utf8
    foreach ($folder in @($root) + $profileFolders) {
        Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $folder) { Write-Warning "Could not remove $folder; delete it by hand." }
    }
    Write-Host "Report: $Log"
}
