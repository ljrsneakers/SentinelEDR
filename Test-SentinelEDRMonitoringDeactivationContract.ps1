[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$deactivation = Join-Path $repoRoot 'Disable-SentinelEDRMonitoring.ps1'
$engine = (Get-Process -Id $PID).Path

function Fail([string]$Category) {
    throw "SentinelEDR monitoring deactivation contract failed: $Category"
}

if (-not (Test-Path -LiteralPath $deactivation -PathType Leaf)) { Fail 'fixture-missing' }
$sourceBytes = [IO.File]::ReadAllBytes($deactivation)
$sourceText = [Text.Encoding]::ASCII.GetString($sourceBytes)
if (@($sourceBytes | Where-Object { $_ -gt 127 }).Count -ne 0 -or
    $sourceText -notmatch [regex]::Escape('APPROVE SENTINELEDR MONITORING STOP AND REMOVE CONTAINERS') -or
    $sourceText -notmatch [regex]::Escape("@('stop','-t','10','prometheus','node-exporter')") -or
    $sourceText -notmatch [regex]::Escape("@('rm','-f','-s','prometheus','node-exporter')") -or
    $sourceText -match "@\('down'|@\('kill'|@\('restart'|@\('pull'|@\('up'|@\('image','rm'|@\('volume','rm'|@\('network','rm'|@\('rm','-f','-s','-v'" ) {
    Fail 'static-boundary'
}

$entryCandidates = @(Get-ChildItem -LiteralPath $repoRoot -File -Filter '*.cmd' | Where-Object {
    [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($_.FullName)).Contains(
        'Disable-SentinelEDRMonitoring.ps1')
})
if ($entryCandidates.Count -ne 1) { Fail 'entry-missing' }
$entryBytes = [IO.File]::ReadAllBytes($entryCandidates[0].FullName)
$entryText = [Text.Encoding]::ASCII.GetString($entryBytes)
if (@($entryBytes | Where-Object { $_ -gt 127 }).Count -ne 0 -or
    $entryText -match '(?<!\r)\n' -or $entryText -notmatch '\r\n' -or
    $entryText -notmatch 'powershell\.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Disable-SentinelEDRMonitoring\.ps1" %\*' -or
    $entryText -match 'ApproveMonitoringDeactivation') {
    Fail 'entry-boundary'
}

$realDocker = Get-Command docker -ErrorAction SilentlyContinue
$runtimeBefore = $null
if ($null -ne $realDocker) {
    $running = @(& $realDocker.Source ps -q --filter 'label=com.docker.compose.project=sentineledr-m4306' 2>$null)
    $monitoring = @(& $realDocker.Source ps -aq --filter 'label=com.docker.compose.project=sentineledr-m4306' `
        --filter 'label=com.docker.compose.service=node-exporter' 2>$null;
        & $realDocker.Source ps -aq --filter 'label=com.docker.compose.project=sentineledr-m4306' `
        --filter 'label=com.docker.compose.service=prometheus' 2>$null)
    $images = @(& $realDocker.Source image ls 'prom/prometheus:v3.5.5' --format '{{.ID}}' 2>$null;
        & $realDocker.Source image ls 'prom/node-exporter:v1.12.1' --format '{{.ID}}' 2>$null)
    $runtimeBefore = (($running | Sort-Object) -join ',') + '|' +
        (($monitoring | Sort-Object) -join ',') + '|' + (($images | Sort-Object) -join ',')
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('sedr monitoring deactivation ' + [Guid]::NewGuid().ToString('N'))
$copyRoot = Join-Path $testRoot 'repo'
$copyDeploy = Join-Path $copyRoot 'deploy'
$fakeBin = Join-Path $testRoot 'bin'
$copyScript = Join-Path $copyRoot 'Disable-SentinelEDRMonitoring.ps1'
$copyPreflight = Join-Path $copyRoot 'Test-SentinelEDRMonitoringActivationReadiness.ps1'
$copyProfile = Join-Path $copyRoot 'Get-SentinelEDRMonitoringProfileState.ps1'
$copyCompose = Join-Path $copyDeploy 'docker-compose.yml'
$dockerLog = Join-Path $testRoot 'docker.log'
$preflightCount = Join-Path $testRoot 'preflight.count'
[IO.Directory]::CreateDirectory($copyDeploy) | Out-Null
[IO.Directory]::CreateDirectory($fakeBin) | Out-Null
[IO.File]::Copy($deactivation, $copyScript)
[IO.File]::WriteAllText($copyCompose, "services:`n", [Text.Encoding]::ASCII)

$fakePreflight = @'
$count = 0
if (Test-Path -LiteralPath $env:SENTINELEDR_DEACTIVATION_PREFLIGHT_COUNT) {
    $count = [int][IO.File]::ReadAllText($env:SENTINELEDR_DEACTIVATION_PREFLIGHT_COUNT)
}
$count++
[IO.File]::WriteAllText($env:SENTINELEDR_DEACTIVATION_PREFLIGHT_COUNT, [string]$count)
$value = if ($count -eq 1) { $env:SENTINELEDR_DEACTIVATION_PREFLIGHT_INITIAL } elseif ($count -eq 2) {
    $env:SENTINELEDR_DEACTIVATION_PREFLIGHT_POST
} else { $env:SENTINELEDR_DEACTIVATION_PREFLIGHT_FINAL }
$parts = $value -split ':'
$state = $parts[0]
$reason = $parts[1]
$profileState = $parts[2]
$profileRunning = [int]$parts[3]
$composeState = $parts[4]
$code = switch ($state) { 'ready' { 0 }; 'already-running' { 1 }; 'blocked' { 2 }; default { 3 } }
[pscustomobject][ordered]@{
    schema = 'sentineledr-monitoring-activation-readiness-v1'
    checked_at = '2026-08-26T00:00:00Z'
    state = $state
    reason = $reason
    compose_state = $composeState
    profile_state = $profileState
    profile_running = $profileRunning
    profile_expected = 2
    port_state = 'available'
    images_cached = 2
    images_expected = 2
    boundaries = @('read_only')
} | ConvertTo-Json -Compress
exit $code
'@
[IO.File]::WriteAllText($copyPreflight, $fakePreflight, [Text.UTF8Encoding]::new($false))

[IO.File]::WriteAllText($copyProfile, "# fixed fixture presence only`n", [Text.Encoding]::ASCII)

$fakeDocker = @'
[IO.File]::AppendAllText($env:SENTINELEDR_DEACTIVATION_DOCKER_LOG, (($args -join ' ') + [Environment]::NewLine),
    [Text.Encoding]::UTF8)
$joined = $args -join ' '
if ($joined -eq 'compose ls --format json') {
    $escaped = $env:SENTINELEDR_DEACTIVATION_COMPOSE_FILE.Replace('\', '\\')
    Write-Output ('[{"Name":"sentineledr-contract","ConfigFiles":"' + $escaped + '"}]')
    exit 0
}
if ($args -contains 'stop') {
    if ($env:SENTINELEDR_DEACTIVATION_FAIL_STAGE -eq 'stop') {
        Write-Error 'secret-stop-error-sentinel' -ErrorAction Continue
        exit 1
    }
    exit 0
}
if ($args -contains 'rm') {
    if ($env:SENTINELEDR_DEACTIVATION_FAIL_STAGE -eq 'rm') {
        Write-Error 'secret-rm-error-sentinel' -ErrorAction Continue
        exit 1
    }
    exit 0
}
Write-Error 'secret-unexpected-command-sentinel' -ErrorAction Continue
exit 1
'@
[IO.File]::WriteAllText((Join-Path $fakeBin 'docker.ps1'), $fakeDocker,
    [Text.UTF8Encoding]::new($false))

$oldPath = [Environment]::GetEnvironmentVariable('PATH', 'Process')
$variableNames = @('SENTINELEDR_DEACTIVATION_DOCKER_LOG','SENTINELEDR_DEACTIVATION_COMPOSE_FILE',
    'SENTINELEDR_DEACTIVATION_PREFLIGHT_COUNT','SENTINELEDR_DEACTIVATION_PREFLIGHT_INITIAL',
    'SENTINELEDR_DEACTIVATION_PREFLIGHT_POST','SENTINELEDR_DEACTIVATION_PREFLIGHT_FINAL',
    'SENTINELEDR_DEACTIVATION_FAIL_STAGE')
$oldValues = @{}
foreach ($name in $variableNames) { $oldValues[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }

function Invoke-Scenario([string]$Name, [string]$Initial, [string]$Post, [string]$Final,
    [int]$ExpectedCode, [string[]]$ExpectedCommands, [bool]$Approved = $true,
    [string]$InputText = '', [bool]$AutoProject = $false, [string]$FailureStage = '') {
    [IO.File]::WriteAllText($dockerLog, '', [Text.UTF8Encoding]::new($false))
    foreach ($file in @($preflightCount)) {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
    }
    [Environment]::SetEnvironmentVariable('SENTINELEDR_DEACTIVATION_PREFLIGHT_INITIAL', $Initial, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_DEACTIVATION_PREFLIGHT_POST', $Post, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_DEACTIVATION_PREFLIGHT_FINAL', $Final, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_DEACTIVATION_FAIL_STAGE', $FailureStage, 'Process')
    $arguments = @('-NoProfile','-ExecutionPolicy','Bypass','-File',$copyScript)
    if (-not $AutoProject) { $arguments += @('-ProjectName','sentineledr-contract') }
    if ($Approved) { $arguments += '-ApproveMonitoringDeactivation' }
    if ($Approved) { $output = @(& $engine @arguments 2>&1) }
    else { $output = @($InputText | & $engine @arguments 2>&1) }
    $code = $LASTEXITCODE
    $text = $output -join "`n"
    if ($code -ne $ExpectedCode) { Fail ('code-' + $Name + '-' + $code) }
    if ([Text.Encoding]::UTF8.GetByteCount($text) -gt 4096 -or
        $text -match '(?i)(secret-|sentineledr-contract|sedr monitoring deactivation|docker compose|[a-f0-9]{64})') {
        Fail ('output-boundary-' + $Name)
    }
    $actual = @([IO.File]::ReadAllLines($dockerLog) | Where-Object { $_ -ne '' })
    if (($actual -join "`n") -cne ($ExpectedCommands -join "`n")) {
        Fail ('commands-' + $Name + '-' + ($actual -join '|'))
    }
    foreach ($command in $actual) {
        if ($command -match '(?i)(^| )(api|worker|ingest|postgres|redis|web|migrate|dbroles|pdf-renderer|installer-renderer)( |$)' -or
            $command -match '(?i)(^| )(down|kill|restart|pull|up|build|remove-orphans|prune|image rm|volume rm|network rm)( |$)' -or
            $command -match '(?i)(^| )-v( |$)') {
            Fail ('command-scope-' + $Name)
        }
    }
}

function Get-BaseCommand([string]$Tail) {
    return "compose -p sentineledr-contract -f $copyCompose --profile monitoring $Tail"
}

try {
    [Environment]::SetEnvironmentVariable('PATH', ($fakeBin + [IO.Path]::PathSeparator + $oldPath), 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_DEACTIVATION_DOCKER_LOG', $dockerLog, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_DEACTIVATION_COMPOSE_FILE', $copyCompose, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_DEACTIVATION_PREFLIGHT_COUNT', $preflightCount, 'Process')

    $stop = Get-BaseCommand 'stop -t 10 prometheus node-exporter'
    $remove = Get-BaseCommand 'rm -f -s prometheus node-exporter'
    $list = 'compose ls --format json'
    $running = 'already-running:already-running:running:2:valid'
    $abnormal = 'blocked:profile-abnormal:abnormal:1:valid'
    $disabled = 'ready:none:disabled:0:valid'

    Invoke-Scenario 'already-disabled' $disabled $disabled $disabled 0 @() -Approved $false
    Invoke-Scenario 'compose-invalid' 'blocked:compose-invalid:unavailable:0:invalid' $disabled $disabled 2 @()
    Invoke-Scenario 'state-unavailable' 'unknown:unavailable:unavailable:0:valid' $disabled $disabled 2 @()
    Invoke-Scenario 'approval-mismatch' $running $running $disabled 2 @() -Approved $false `
        -InputText 'APPROVE SENTINELEDR MONITORING STOP'
    Invoke-Scenario 'approval-exact' $running $running $disabled 0 @($stop,$remove) -Approved $false `
        -InputText 'APPROVE SENTINELEDR MONITORING STOP AND REMOVE CONTAINERS'
    Invoke-Scenario 'running' $running $running $disabled 0 @($stop,$remove)
    Invoke-Scenario 'abnormal' $abnormal $abnormal $disabled 0 @($stop,$remove)
    Invoke-Scenario 'auto-project' $running $running $disabled 0 @($list,$stop,$remove) -AutoProject $true
    Invoke-Scenario 'concurrent-disabled' $running $disabled $disabled 0 @()
    Invoke-Scenario 'post-unavailable' $running 'unknown:unavailable:unavailable:0:valid' $disabled 2 @()
    Invoke-Scenario 'stop-failure-converged' $running $running $disabled 0 @($stop,$remove) -FailureStage 'stop'
    Invoke-Scenario 'rm-error-converged' $running $running $disabled 0 @($stop,$remove) -FailureStage 'rm'
    Invoke-Scenario 'rm-failure' $running $running $running 2 @($stop,$remove) -FailureStage 'rm'
    Invoke-Scenario 'final-state-unavailable' $running $running 'unknown:unavailable:unavailable:0:valid' 2 @($stop,$remove)
}
finally {
    [Environment]::SetEnvironmentVariable('PATH', $oldPath, 'Process')
    foreach ($name in $variableNames) {
        [Environment]::SetEnvironmentVariable($name, $oldValues[$name], 'Process')
    }
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
}

if ($null -ne $runtimeBefore) {
    $runningAfter = @(& $realDocker.Source ps -q --filter 'label=com.docker.compose.project=sentineledr-m4306' 2>$null)
    $monitoringAfter = @(& $realDocker.Source ps -aq --filter 'label=com.docker.compose.project=sentineledr-m4306' `
        --filter 'label=com.docker.compose.service=node-exporter' 2>$null;
        & $realDocker.Source ps -aq --filter 'label=com.docker.compose.project=sentineledr-m4306' `
        --filter 'label=com.docker.compose.service=prometheus' 2>$null)
    $imagesAfter = @(& $realDocker.Source image ls 'prom/prometheus:v3.5.5' --format '{{.ID}}' 2>$null;
        & $realDocker.Source image ls 'prom/node-exporter:v1.12.1' --format '{{.ID}}' 2>$null)
    $runtimeAfter = (($runningAfter | Sort-Object) -join ',') + '|' +
        (($monitoringAfter | Sort-Object) -join ',') + '|' + (($imagesAfter | Sort-Object) -join ',')
    if ($runtimeAfter -cne $runtimeBefore) { Fail 'runtime-mutated' }
}

Write-Output 'SENTINELEDR MONITORING DEACTIVATION CONTRACT OK'
