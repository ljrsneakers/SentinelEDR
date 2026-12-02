[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$preflight = Join-Path $repoRoot 'Test-SentinelEDRMonitoringActivationReadiness.ps1'
$profileHelper = Join-Path $repoRoot 'Get-SentinelEDRMonitoringProfileState.ps1'

function Fail([string]$Category) {
    throw "SentinelEDR monitoring activation readiness contract failed: $Category"
}

function Test-ExactKeys($Object, [string[]]$Expected) {
    if ($null -eq $Object) { return $false }
    $actual = @($Object.PSObject.Properties.Name | Sort-Object)
    return -not [bool](Compare-Object ($Expected | Sort-Object) $actual)
}

if (-not (Test-Path -LiteralPath $preflight -PathType Leaf) -or
    -not (Test-Path -LiteralPath $profileHelper -PathType Leaf)) { Fail 'fixture-missing' }
$preflightBytes = [IO.File]::ReadAllBytes($preflight)
if (@($preflightBytes | Where-Object { $_ -gt 127 }).Count -ne 0) { Fail 'preflight-non-ascii' }
$entryCandidates = @(Get-ChildItem -LiteralPath $repoRoot -File -Filter '*.cmd' | Where-Object {
    [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($_.FullName)).Contains(
        'Test-SentinelEDRMonitoringActivationReadiness.ps1')
})
if ($entryCandidates.Count -ne 1) { Fail 'entry-missing' }
$entryBytes = [IO.File]::ReadAllBytes($entryCandidates[0].FullName)
$entryText = [Text.Encoding]::ASCII.GetString($entryBytes)
if (@($entryBytes | Where-Object { $_ -gt 127 }).Count -ne 0 -or
    $entryText -match '(?<!\r)\n' -or $entryText -notmatch '\r\n' -or
    $entryText -match '(?i)(pull|up|start|restart|stop|down|reload|password|secret|token)') {
    Fail 'entry-boundary'
}

$realDocker = (Get-Command docker -ErrorAction Stop).Source
$runningBefore = @(& $realDocker ps -q --filter 'label=com.docker.compose.project=sentineledr-m4306')
$imagesBefore = @(& $realDocker image ls 'prom/prometheus:v3.5.5' --format '{{.ID}}';
    & $realDocker image ls 'prom/node-exporter:v1.12.1' --format '{{.ID}}')
if ($LASTEXITCODE -ne 0) { Fail 'runtime-snapshot' }

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('sedr monitoring preflight ' + [Guid]::NewGuid().ToString('N'))
$copyRoot = Join-Path $testRoot 'repo'
$copyDeploy = Join-Path $copyRoot 'deploy'
$fakeBin = Join-Path $testRoot 'bin'
$copyPreflight = Join-Path $copyRoot 'Test-SentinelEDRMonitoringActivationReadiness.ps1'
$copyHelper = Join-Path $copyRoot 'Get-SentinelEDRMonitoringProfileState.ps1'
$copyCompose = Join-Path $copyDeploy 'docker-compose.yml'
$copyEnv = Join-Path $copyDeploy '.env'
$dockerLog = Join-Path $testRoot 'docker.log'
[IO.Directory]::CreateDirectory($copyDeploy) | Out-Null
[IO.Directory]::CreateDirectory($fakeBin) | Out-Null
[IO.File]::Copy($preflight, $copyPreflight)
[IO.File]::Copy($profileHelper, $copyHelper)
[IO.File]::WriteAllText($copyCompose, "services:`n", [Text.Encoding]::ASCII)

$fakeDocker = @'
[IO.File]::AppendAllText($env:SENTINELEDR_PREFLIGHT_DOCKER_LOG, (($args -join ' ') + [Environment]::NewLine),
    [Text.Encoding]::UTF8)
$stage = $env:SENTINELEDR_PREFLIGHT_FAIL_STAGE
if (($stage -eq 'info' -and $args[0] -eq 'info') -or
    ($stage -eq 'version' -and ($args -join ' ') -eq 'compose version') -or
    ($stage -eq 'config' -and $args -contains '--quiet') -or
    ($stage -eq 'ps' -and $args -contains 'ps')) {
    Write-Error 'secret-error-sentinel' -ErrorAction Continue
    exit 1
}
if ($args[0] -eq 'info') { Write-Output '27.0.0'; exit 0 }
if (($args -join ' ') -eq 'compose version') { Write-Output 'Docker Compose version v2.0.0'; exit 0 }
if ($args[0] -eq 'image' -and $args[1] -eq 'inspect') {
    $cached = [int]$env:SENTINELEDR_PREFLIGHT_CACHED
    $isPrometheus = $args[2] -eq 'prom/prometheus:v3.5.5'
    $isExporter = $args[2] -eq 'prom/node-exporter:v1.12.1'
    if (($isPrometheus -and $cached -ge 1) -or ($isExporter -and $cached -ge 2)) {
        Write-Output ('a' * 64)
        exit 0
    }
    Write-Error 'secret-image-miss-sentinel' -ErrorAction Continue
    exit 1
}
if ($args[0] -eq 'compose') {
    if ($args[1] -eq 'ls') {
        $escaped = $env:SENTINELEDR_PREFLIGHT_COMPOSE_FILE.Replace('\', '\\')
        Write-Output ('[{"Name":"sentineledr-contract","ConfigFiles":"' + $escaped + '"}]')
        exit 0
    }
    if ($args -contains '--quiet') { exit 0 }
    if ($args -contains 'config' -and $args -contains '--services') {
        $services = @('api','dbroles','ingest','installer-renderer','migrate','pdf-renderer','postgres','redis','web','worker')
        if ($args -contains '--profile') { $services += @('node-exporter','prometheus') }
        if ($env:SENTINELEDR_PREFLIGHT_DRIFT -eq '1') { $services = @($services | Where-Object { $_ -ne 'prometheus' }) }
        foreach ($service in $services) { Write-Output $service }
        exit 0
    }
    if ($args -contains 'ps') {
        $value = if ($args -contains '-a') {
            $env:SENTINELEDR_PREFLIGHT_PRESENT
        } else {
            $env:SENTINELEDR_PREFLIGHT_RUNNING
        }
        if (-not [string]::IsNullOrEmpty($value)) {
            foreach ($service in ($value -split ',')) { Write-Output $service }
        }
        exit 0
    }
}
Write-Error 'secret-unexpected-command-sentinel' -ErrorAction Continue
exit 1
'@
[IO.File]::WriteAllText((Join-Path $fakeBin 'docker.ps1'), $fakeDocker,
    [Text.UTF8Encoding]::new($false))

$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
$testPort = ([Net.IPEndPoint]$listener.LocalEndpoint).Port
$listener.Stop()

$oldPath = [Environment]::GetEnvironmentVariable('PATH', 'Process')
$variables = @('SENTINELEDR_PREFLIGHT_DOCKER_LOG','SENTINELEDR_PREFLIGHT_FAIL_STAGE',
    'SENTINELEDR_PREFLIGHT_CACHED','SENTINELEDR_PREFLIGHT_DRIFT',
    'SENTINELEDR_PREFLIGHT_PRESENT','SENTINELEDR_PREFLIGHT_RUNNING',
    'SENTINELEDR_PREFLIGHT_COMPOSE_FILE')
$oldValues = @{}
foreach ($name in $variables) { $oldValues[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
$engine = (Get-Process -Id $PID).Path

function Invoke-Scenario([string]$Name, [string]$ExpectedState, [string]$ExpectedReason,
    [int]$ExpectedCode, [int]$Cached, [string]$Present, [string]$Running,
    [string]$FailureStage = '', [bool]$Drift = $false, [bool]$BusyPort = $false,
    [bool]$InvalidEnvironment = $false, [bool]$AutoProject = $false) {
    [IO.File]::WriteAllText($dockerLog, '', [Text.UTF8Encoding]::new($false))
    [Environment]::SetEnvironmentVariable('SENTINELEDR_PREFLIGHT_CACHED', [string]$Cached, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_PREFLIGHT_PRESENT', $Present, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_PREFLIGHT_RUNNING', $Running, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_PREFLIGHT_FAIL_STAGE', $FailureStage, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_PREFLIGHT_DRIFT', $(if ($Drift) { '1' } else { '0' }), 'Process')
    $bind = if ($InvalidEnvironment) { '0.0.0.0' } else { '127.0.0.1' }
    [IO.File]::WriteAllText($copyEnv, "PROMETHEUS_BIND_HOST=$bind`nPROMETHEUS_PORT=$testPort`n",
        [Text.Encoding]::ASCII)

    $busyListener = $null
    if ($BusyPort) {
        $busyListener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $testPort)
        $busyListener.Start()
    }
    try {
        $arguments = @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$copyPreflight)
        if (-not $AutoProject) { $arguments += @('-ProjectName','sentineledr-contract') }
        $arguments += '-Json'
        $output = @(& $engine @arguments 2>&1)
        $code = $LASTEXITCODE
    } finally {
        if ($null -ne $busyListener) { $busyListener.Stop() }
    }
    $text = $output -join "`n"
    if ($text -match '(?i)(secret-|docker compose|[a-f0-9]{64})') { Fail ("output-secret-" + $Name) }
    try { $result = $text | ConvertFrom-Json } catch { Fail ("json-" + $Name) }
    if ($code -ne $ExpectedCode) {
        Fail ("output-code-" + $Name + '-' + $code + '-' + [string]$result.reason)
    }
    $keys = @('boundaries','checked_at','compose_state','images_cached','images_expected',
        'port_state','profile_expected','profile_running','profile_state','reason','schema','state')
    $expectedReportedCached = if ($Name -in @('compose-drift','configuration-invalid','daemon-failure')) {
        0
    } else { $Cached }
    if (-not (Test-ExactKeys $result $keys) -or $result.state -cne $ExpectedState -or
        $result.reason -cne $ExpectedReason -or [int]$result.images_cached -ne $expectedReportedCached -or
        [int]$result.images_expected -ne 2 -or [int]$result.profile_expected -ne 2) {
        Fail ("contract-" + $Name)
    }
    $commands = @([IO.File]::ReadAllLines($dockerLog) | Where-Object { $_ -ne '' })
    foreach ($command in $commands) {
        if ($command -match '(?i)(^| )(pull|up|create|start|restart|stop|down|rm|reload|run|exec)( |$)' -or
            $command -notmatch '^(info|compose (version|ls |-p )|image inspect )') {
            Fail ("command-" + $Name)
        }
    }
}

try {
    [Environment]::SetEnvironmentVariable('PATH', ($fakeBin + [IO.Path]::PathSeparator + $oldPath), 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_PREFLIGHT_DOCKER_LOG', $dockerLog, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_PREFLIGHT_COMPOSE_FILE', $copyCompose, 'Process')
    Invoke-Scenario 'ready' 'ready' 'none' 0 2 '' ''
    Invoke-Scenario 'auto-project' 'ready' 'none' 0 2 '' '' -AutoProject $true
    Invoke-Scenario 'pull-required-zero' 'blocked' 'pull-required' 2 0 '' ''
    Invoke-Scenario 'pull-required-one' 'blocked' 'pull-required' 2 1 '' ''
    Invoke-Scenario 'already-running' 'already-running' 'already-running' 1 2 `
        'node-exporter,prometheus' 'node-exporter,prometheus' -BusyPort $true
    Invoke-Scenario 'profile-abnormal' 'blocked' 'profile-abnormal' 2 2 `
        'node-exporter,prometheus' 'node-exporter'
    Invoke-Scenario 'port-occupied' 'blocked' 'port-occupied' 2 2 '' '' -BusyPort $true
    Invoke-Scenario 'compose-drift' 'blocked' 'compose-invalid' 2 2 '' '' -Drift $true
    Invoke-Scenario 'configuration-invalid' 'blocked' 'configuration-invalid' 2 2 '' '' `
        -InvalidEnvironment $true
    Invoke-Scenario 'daemon-failure' 'unknown' 'unavailable' 3 0 '' '' -FailureStage 'info'
    Invoke-Scenario 'profile-failure' 'unknown' 'unavailable' 3 2 '' '' -FailureStage 'ps'
}
finally {
    [Environment]::SetEnvironmentVariable('PATH', $oldPath, 'Process')
    foreach ($name in $variables) {
        [Environment]::SetEnvironmentVariable($name, $oldValues[$name], 'Process')
    }
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
}

$runningAfter = @(& $realDocker ps -q --filter 'label=com.docker.compose.project=sentineledr-m4306')
$imagesAfter = @(& $realDocker image ls 'prom/prometheus:v3.5.5' --format '{{.ID}}';
    & $realDocker image ls 'prom/node-exporter:v1.12.1' --format '{{.ID}}')
if ((($runningBefore | Sort-Object) -join ',') -cne (($runningAfter | Sort-Object) -join ',') -or
    (($imagesBefore | Sort-Object) -join ',') -cne (($imagesAfter | Sort-Object) -join ',')) {
    Fail 'runtime-mutated'
}
Write-Output 'SENTINELEDR MONITORING ACTIVATION READINESS CONTRACT OK'
