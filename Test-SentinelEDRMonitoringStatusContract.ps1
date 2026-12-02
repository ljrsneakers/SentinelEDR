[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$helper = Join-Path $repoRoot 'Get-SentinelEDRMonitoringProfileState.ps1'
$statusScript = Join-Path $repoRoot 'Get-SentinelEDRStatus.ps1'
$composeFile = [IO.Path]::GetFullPath((Join-Path $repoRoot 'deploy\docker-compose.yml'))

function Fail([string]$Category) {
    throw "SentinelEDR monitoring status contract failed: $Category"
}

function Test-ExactKeys($Object, [string[]]$Expected) {
    if ($null -eq $Object) { return $false }
    $actual = @($Object.PSObject.Properties.Name | Sort-Object)
    return -not [bool](Compare-Object ($Expected | Sort-Object) $actual)
}

if (-not (Test-Path -LiteralPath $helper -PathType Leaf) -or
    -not (Test-Path -LiteralPath $statusScript -PathType Leaf) -or
    -not (Test-Path -LiteralPath $composeFile -PathType Leaf)) { Fail 'fixture-missing' }

$realDocker = (Get-Command docker -ErrorAction Stop).Source
$runningBefore = @(& $realDocker ps -q)
if ($LASTEXITCODE -ne 0) { Fail 'runtime-snapshot' }

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('sedr-monitoring-status-' + [Guid]::NewGuid().ToString('N'))
$fakeBin = Join-Path $testRoot 'bin'
$dockerLog = Join-Path $testRoot 'docker.log'
[IO.Directory]::CreateDirectory($fakeBin) | Out-Null
$fakeDocker = @'
$line = $args -join ' '
[IO.File]::AppendAllText($env:SENTINELEDR_MONITORING_DOCKER_LOG, $line + [Environment]::NewLine,
    [Text.Encoding]::UTF8)
if ($env:SENTINELEDR_MONITORING_FAIL -eq '1') { exit 1 }
$value = if ($args -contains '-a') {
    $env:SENTINELEDR_MONITORING_PRESENT
} else {
    $env:SENTINELEDR_MONITORING_RUNNING
}
if (-not [string]::IsNullOrEmpty($value)) {
    foreach ($entry in ($value -split ',')) { Write-Output $entry }
}
exit 0
'@
[IO.File]::WriteAllText((Join-Path $fakeBin 'docker.ps1'), $fakeDocker,
    [Text.UTF8Encoding]::new($false))

$oldPath = [Environment]::GetEnvironmentVariable('PATH', 'Process')
$oldLog = [Environment]::GetEnvironmentVariable('SENTINELEDR_MONITORING_DOCKER_LOG', 'Process')
$oldPresent = [Environment]::GetEnvironmentVariable('SENTINELEDR_MONITORING_PRESENT', 'Process')
$oldRunning = [Environment]::GetEnvironmentVariable('SENTINELEDR_MONITORING_RUNNING', 'Process')
$oldFail = [Environment]::GetEnvironmentVariable('SENTINELEDR_MONITORING_FAIL', 'Process')

$scenarios = @(
    @{ name = 'disabled'; present = ''; running = ''; fail = '0'; state = 'disabled'; count = 0 },
    @{ name = 'running'; present = 'redis,node-exporter,prometheus'; running = 'redis,node-exporter,prometheus'; fail = '0'; state = 'running'; count = 2 },
    @{ name = 'one-running'; present = 'node-exporter'; running = 'node-exporter'; fail = '0'; state = 'abnormal'; count = 1 },
    @{ name = 'partial'; present = 'node-exporter,prometheus'; running = 'node-exporter'; fail = '0'; state = 'abnormal'; count = 1 },
    @{ name = 'stopped'; present = 'node-exporter,prometheus'; running = ''; fail = '0'; state = 'abnormal'; count = 0 },
    @{ name = 'extra-service'; present = 'api,rogue,node-exporter,prometheus'; running = 'api,rogue,node-exporter,prometheus'; fail = '0'; state = 'running'; count = 2 },
    @{ name = 'duplicate'; present = 'node-exporter,node-exporter'; running = ''; fail = '0'; state = 'unavailable'; count = 0 },
    @{ name = 'malformed'; present = 'node-exporter,bad service'; running = ''; fail = '0'; state = 'unavailable'; count = 0 },
    @{ name = 'running-not-present'; present = 'node-exporter'; running = 'node-exporter,prometheus'; fail = '0'; state = 'unavailable'; count = 0 },
    @{ name = 'command-failure'; present = ''; running = ''; fail = '1'; state = 'unavailable'; count = 0 }
)

try {
    [Environment]::SetEnvironmentVariable('PATH', ($fakeBin + [IO.Path]::PathSeparator + $oldPath), 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_MONITORING_DOCKER_LOG', $dockerLog, 'Process')
    foreach ($scenario in $scenarios) {
        [IO.File]::WriteAllText($dockerLog, '', [Text.UTF8Encoding]::new($false))
        [Environment]::SetEnvironmentVariable('SENTINELEDR_MONITORING_PRESENT', $scenario.present, 'Process')
        [Environment]::SetEnvironmentVariable('SENTINELEDR_MONITORING_RUNNING', $scenario.running, 'Process')
        [Environment]::SetEnvironmentVariable('SENTINELEDR_MONITORING_FAIL', $scenario.fail, 'Process')
        $result = & $helper -ProjectName 'sentineledr-contract' -ComposeFile $composeFile
        if (-not (Test-ExactKeys $result @('expected','running','state')) -or
            $result.state -cne $scenario.state -or [int]$result.running -ne [int]$scenario.count -or
            [int]$result.expected -ne 2) { Fail ("scenario-" + $scenario.name) }

        $commands = @([IO.File]::ReadAllLines($dockerLog) | Where-Object { $_ -ne '' })
        $expectedCalls = if ($scenario.fail -eq '1' -or
            $scenario.name -in @('duplicate','malformed')) { 1 } else { 2 }
        if ($commands.Count -ne $expectedCalls) { Fail ("command-count-" + $scenario.name) }
        foreach ($command in $commands) {
            if ($command -notmatch '^compose -p sentineledr-contract -f .+ --profile monitoring ps ' -or
                $command -match '(?i)(^| )(pull|up|start|restart|stop|down|reload|run|exec)( |$)') {
                Fail ("command-boundary-" + $scenario.name)
            }
        }
    }
}
finally {
    [Environment]::SetEnvironmentVariable('PATH', $oldPath, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_MONITORING_DOCKER_LOG', $oldLog, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_MONITORING_PRESENT', $oldPresent, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_MONITORING_RUNNING', $oldRunning, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_MONITORING_FAIL', $oldFail, 'Process')
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
}

$live = & $helper -ProjectName 'sentineledr-m4306' -ComposeFile $composeFile
if (-not (Test-ExactKeys $live @('expected','running','state')) -or
    @('disabled','running','abnormal','unavailable') -notcontains [string]$live.state) { Fail 'live-helper' }
$jsonText = (@(& $statusScript -ProjectName 'sentineledr-m4306' -Json) -join "`n")
try { $json = $jsonText | ConvertFrom-Json } catch { Fail 'json-parse' }
if ($json.schema -ne 'sentineledr-operational-status-v1' -or
    -not (Test-ExactKeys $json @('backup','backup_storage','boundaries','checked_at','overall',
        'postgres','project','redis','schema','services')) -or
    $null -ne $json.PSObject.Properties['monitoring']) { Fail 'json-v1-compatibility' }

$human = @(& $statusScript -ProjectName 'sentineledr-m4306')
$expectedLine = "MONITORING      $($live.state) | containers $($live.running)/2 | optional profile; runtime health not claimed"
if ($human -cnotcontains $expectedLine -or ($human -join "`n") -match
    '(?i)(postgres://|redis://|jwt_secret|requirepass|[0-9a-f]{64})') { Fail 'human-output' }

$runningAfter = @(& $realDocker ps -q)
if ($LASTEXITCODE -ne 0 -or
    (($runningBefore | Sort-Object) -join ',') -cne (($runningAfter | Sort-Object) -join ',')) {
    Fail 'runtime-mutated'
}
Write-Output 'SENTINELEDR MONITORING STATUS CONTRACT OK'
