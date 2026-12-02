[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$ComposeFile = Join-Path $RepoRoot 'deploy\docker-compose.yml'
$InstallerFile = Join-Path $RepoRoot 'Install-SentinelEDR.ps1'
$PrometheusFile = Join-Path $RepoRoot 'deploy\monitoring\prometheus.yml'
$TextfileDirectory = Join-Path $RepoRoot 'deploy\monitoring\textfile'

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Assert-Equal([object]$Actual, [object]$Expected, [string]$Message) {
    if ([string]$Actual -cne [string]$Expected) {
        throw $Message
    }
}

function Get-NormalizedLines([object[]]$Lines) {
    return ,@($Lines | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -ne '' })
}

function Invoke-IsolatedNoStart([bool]$EnableMonitoring) {
    $tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('sentineledr-monitoring-contract-' + [Guid]::NewGuid().ToString('N'))
    $fakeBin = Join-Path $tempRoot 'bin'
    $copyRoot = Join-Path $tempRoot 'repo'
    $copyDeploy = Join-Path $copyRoot 'deploy'
    $dockerLog = Join-Path $tempRoot 'docker.log'
    [IO.Directory]::CreateDirectory($fakeBin) | Out-Null
    [IO.Directory]::CreateDirectory($copyDeploy) | Out-Null
    [IO.File]::Copy($InstallerFile, (Join-Path $copyRoot 'Install-SentinelEDR.ps1'))

    $fakeDocker = @'
@echo off
echo %*>>"%SENTINELEDR_FAKE_DOCKER_LOG%"
if "%1"=="info" echo 27.0.0
exit /b 0
'@
    [IO.File]::WriteAllText((Join-Path $fakeBin 'docker.cmd'), $fakeDocker, [Text.Encoding]::ASCII)

    $oldPath = [Environment]::GetEnvironmentVariable('PATH', 'Process')
    $oldLog = [Environment]::GetEnvironmentVariable('SENTINELEDR_FAKE_DOCKER_LOG', 'Process')
    try {
        [Environment]::SetEnvironmentVariable('PATH', ($fakeBin + [IO.Path]::PathSeparator + $oldPath), 'Process')
        [Environment]::SetEnvironmentVariable('SENTINELEDR_FAKE_DOCKER_LOG', $dockerLog, 'Process')
        $engine = (Get-Process -Id $PID).Path
        $arguments = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $copyRoot 'Install-SentinelEDR.ps1'), '-NoStart')
        if ($EnableMonitoring) { $arguments += '-WithMonitoring' }
        $output = @(& $engine @arguments 2>&1)
        Assert-Equal $LASTEXITCODE 0 'isolated installer -NoStart failed'

        $logLines = Get-NormalizedLines ([IO.File]::ReadAllLines($dockerLog))
        Assert-Equal $logLines.Count 1 '-NoStart invoked Docker more than once'
        Assert-True ($logLines[0] -match '^info --format .+ServerVersion.+$') '-NoStart invoked a Docker mutation or an unexpected command'

        $envPath = Join-Path $copyDeploy '.env'
        Assert-True (Test-Path -LiteralPath $envPath -PathType Leaf) 'isolated installer did not create .env'
        $envLines = [IO.File]::ReadAllLines($envPath)
        $monitoringLines = @($envLines | Where-Object { $_ -match '^PROMETHEUS_' })
        if ($EnableMonitoring) {
            Assert-Equal $monitoringLines.Count 3 'monitoring mode did not create exactly three Prometheus settings'
            Assert-True ($monitoringLines -ccontains 'PROMETHEUS_BIND_HOST=127.0.0.1') 'monitoring bind host is not loopback'
            Assert-True ($monitoringLines -ccontains 'PROMETHEUS_PORT=9090') 'monitoring port default drifted'
            Assert-True ($monitoringLines -ccontains 'PROMETHEUS_RETENTION_TIME=15d') 'monitoring retention default drifted'
        }
        else {
            Assert-Equal $monitoringLines.Count 0 'default installer unexpectedly added monitoring configuration'
        }

        foreach ($line in $envLines) {
            if ($line -match '^(JWT_SECRET|AI_SETTINGS_MASTER_KEY|ALERT_CREDENTIALS_MASTER_KEY|ALERT_OUTBOX_MASTER_KEY|EVENTS_HMAC_KEYS)=(.+)$') {
                Assert-True (-not (($output -join "`n").Contains($Matches[2]))) 'installer output exposed generated secret material'
            }
        }
    }
    finally {
        [Environment]::SetEnvironmentVariable('PATH', $oldPath, 'Process')
        [Environment]::SetEnvironmentVariable('SENTINELEDR_FAKE_DOCKER_LOG', $oldLog, 'Process')
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force
        }
    }
}

Assert-True (Test-Path -LiteralPath $ComposeFile -PathType Leaf) 'Compose file is missing'
Assert-True (Test-Path -LiteralPath $InstallerFile -PathType Leaf) 'installer is missing'
Assert-True (Test-Path -LiteralPath $PrometheusFile -PathType Leaf) 'Prometheus base configuration is missing'
Assert-True (Test-Path -LiteralPath $TextfileDirectory -PathType Container) 'textfile directory is missing'

$tokens = $null
$parseErrors = $null
[void][Management.Automation.Language.Parser]::ParseFile($InstallerFile, [ref]$tokens, [ref]$parseErrors)
Assert-Equal $parseErrors.Count 0 'installer does not parse in the current PowerShell engine'

$compose = [IO.File]::ReadAllText($ComposeFile)
$installer = [IO.File]::ReadAllText($InstallerFile)
$prometheus = [IO.File]::ReadAllText($PrometheusFile)

Assert-Equal ([regex]::Matches($compose, '(?m)^\s+profiles: \["monitoring"\]\s*$').Count) 2 'monitoring profile must be attached to exactly two services'
Assert-True ($compose.Contains('image: prom/prometheus:v3.5.5')) 'Prometheus image is not exactly pinned'
Assert-True ($compose.Contains('image: prom/node-exporter:v1.12.1')) 'node_exporter image is not exactly pinned'
Assert-True (-not $compose.Contains(':latest')) 'monitoring profile must not use latest tags'
Assert-True ($compose.Contains('--collector.disable-defaults')) 'node_exporter default collectors are not disabled'
Assert-True ($compose.Contains('--collector.textfile')) 'node_exporter textfile collector is not explicitly enabled'
Assert-True ($compose.Contains('source: ./monitoring/textfile')) 'textfile directory is not mounted'
Assert-True ($compose.Contains('host_ip: "${PROMETHEUS_BIND_HOST:-127.0.0.1}"')) 'Prometheus published port is not loopback by default'
Assert-True (-not $compose.Contains('--web.enable-lifecycle')) 'Prometheus HTTP reload lifecycle must remain disabled'
Assert-True ($compose -match '(?ms)^\s{2}monitoring:\s*\r?\n\s{4}driver: bridge\s*\r?\n\s{4}internal: true\s*$') 'monitoring network is not internal'

$nodeStart = $compose.IndexOf("`n  node-exporter:", [StringComparison]::Ordinal)
$prometheusStart = $compose.IndexOf("`n  prometheus:", [StringComparison]::Ordinal)
Assert-True ($nodeStart -ge 0 -and $prometheusStart -gt $nodeStart) 'monitoring service blocks are missing or reordered'
$nodeBlock = $compose.Substring($nodeStart, $prometheusStart - $nodeStart)
Assert-True (-not ($nodeBlock -match '(?m)^\s{4}ports:')) 'node_exporter must not publish a host port'

$expectedPrometheus = @'
global:
  scrape_interval: 30s
  scrape_timeout: 10s
  evaluation_interval: 30s

scrape_configs:
  - job_name: sentineledr-operational
    honor_labels: false
    scheme: http
    metrics_path: /metrics
    static_configs:
      - targets:
          - node-exporter:9100
'@ -replace "`r`n", "`n"
$actualPrometheus = $prometheus -replace "`r`n", "`n"
Assert-Equal $actualPrometheus ($expectedPrometheus + "`n") 'Prometheus base configuration drifted'
Assert-True (-not $actualPrometheus.Contains('rule_files:')) 'base configuration must not auto-load alert rules'

Assert-True ($installer -match '(?m)^\s*\[switch\]\$WithMonitoring\s*$') 'installer does not expose explicit -WithMonitoring'
Assert-True ($installer.Contains("if (`$WithMonitoring) { `$composeUpArgs += @('--profile', 'monitoring') }")) 'installer does not gate the profile on -WithMonitoring'
Assert-True ($installer.Contains("`$composeUpArgs += @('up', '-d', '--build')")) 'installer core start command drifted'

$runningBefore = @(& docker ps --format '{{.ID}}')
Assert-Equal $LASTEXITCODE 0 'could not snapshot running containers'
Push-Location (Join-Path $RepoRoot 'deploy')
try {
    $defaultServices = Get-NormalizedLines @(& docker compose config --services)
    Assert-Equal $LASTEXITCODE 0 'default Compose config validation failed'
    $profileServices = Get-NormalizedLines @(& docker compose --profile monitoring config --services)
    Assert-Equal $LASTEXITCODE 0 'monitoring Compose config validation failed'
}
finally {
    Pop-Location
}
Assert-True (-not ($defaultServices -ccontains 'prometheus')) 'default Compose unexpectedly enables Prometheus'
Assert-True (-not ($defaultServices -ccontains 'node-exporter')) 'default Compose unexpectedly enables node_exporter'
Assert-True ($profileServices -ccontains 'prometheus') 'monitoring profile does not enable Prometheus'
Assert-True ($profileServices -ccontains 'node-exporter') 'monitoring profile does not enable node_exporter'

Invoke-IsolatedNoStart $false
Invoke-IsolatedNoStart $true

$runningAfter = @(& docker ps --format '{{.ID}}')
Assert-Equal $LASTEXITCODE 0 'could not re-snapshot running containers'
Assert-Equal (($runningAfter | Sort-Object) -join ',') (($runningBefore | Sort-Object) -join ',') 'contract changed the running container set'
Assert-Equal (@(Get-ChildItem -LiteralPath $TextfileDirectory -Filter '*.prom' -File -Force).Count) 0 'contract left a runtime .prom artifact'

Write-Output 'SENTINELEDR MONITORING PROFILE CONTRACT OK'
