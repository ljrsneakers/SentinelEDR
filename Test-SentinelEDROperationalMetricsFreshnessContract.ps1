[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational metrics freshness contract test failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-metrics-fresh-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
$statusFile = Join-Path $testRoot 'status.json'
$metricsFile = Join-Path $testRoot 'sentineledr_operational.prom'
$oversizedFile = Join-Path $testRoot 'oversized.prom'
$exporter = Join-Path $PSScriptRoot 'Export-SentinelEDROperationalMetrics.ps1'
$checker = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalMetricsFreshness.ps1'

function New-HealthyStatus {
    $now = [DateTimeOffset]::UtcNow
    return [pscustomobject][ordered]@{
        schema = 'sentineledr-operational-status-v1'
        checked_at = $now.ToString('yyyy-MM-ddTHH:mm:ssZ')
        overall = 'healthy'
        project = 'sentineledr-freshness-contract'
        services = [pscustomobject][ordered]@{
            state = 'healthy'; running = 8; expected = 8; missing = @()
        }
        backup = [pscustomobject][ordered]@{
            state = 'healthy'; created_at = $now.AddHours(-1).ToString('yyyy-MM-ddTHH:mm:ssZ')
            age_hours = 1.0; size_bytes = [int64]1024; hash_verified = $true
            restore_verified_at = $now.AddMinutes(-30).ToString('yyyy-MM-ddTHH:mm:ssZ')
            migration_version = [int64]79; manifest_candidates = 1; valid_manifests = 1
            manifest_rejection = 'none'; directory_total_bytes = [int64]100000
            directory_free_bytes = [int64]25000; directory_free_percent = 25.0
        }
        backup_storage = [pscustomobject][ordered]@{
            state = 'healthy'; total_bytes = [int64]100000
            free_bytes = [int64]25000; free_percent = 25.0
        }
        postgres = [pscustomobject][ordered]@{
            state = 'healthy'; size_bytes = [int64]4096; migration_count = [int64]79
            migration_max = [int64]79; postgres_major = 16
        }
        redis = [pscustomobject][ordered]@{
            state = 'healthy'; used_memory_bytes = [int64]1024; maxmemory_bytes = [int64]524288
            usage_percent = 0.2; aof_enabled = $true; aof_rewrite_status = 'ok'
        }
        boundaries = @('read_only','no_delete','no_restore','no_upload','no_consistency_claim')
    }
}

function Write-Status($Status) {
    [IO.File]::WriteAllText($statusFile, (($Status | ConvertTo-Json -Depth 6 -Compress) + "`n"),
        [Text.UTF8Encoding]::new($false))
}

function Invoke-Export([string]$Engine, $Status) {
    Write-Status $Status
    $output = @(& $Engine -NoProfile -File $exporter -StatusFile $statusFile `
        -OutputFile $metricsFile 2>$null)
    if ($LASTEXITCODE -notin @(0, 1, 2, 3) -or
        ($output -join "`n") -ne 'SENTINELEDR_OPERATIONAL_METRICS_WRITTEN') { Fail 'export' }
}

function Invoke-Check([string]$Engine, [string]$File = $metricsFile, [int]$MaxAge = 60) {
    $output = @(& $Engine -NoProfile -File $checker -MetricsFile $File -MaxAgeSeconds $MaxAge 2>$null)
    return [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($output -join "`n") }
}

function Assert-Unknown($Result, [string]$Category) {
    if ($Result.Code -ne 3 -or $Result.Text -cne
        'SENTINELEDR METRICS UNKNOWN - metrics unavailable, invalid, or stale') { Fail $Category }
}

function Set-MetricValue([string]$Name, [string]$Value) {
    $text = [IO.File]::ReadAllText($metricsFile, [Text.Encoding]::ASCII)
    $pattern = "(?m)^$([regex]::Escape($Name)) [^`n]+$"
    $updated = [regex]::Replace($text, $pattern, "$Name $Value")
    if ($updated -ceq $text) { Fail 'metric-rewrite' }
    [IO.File]::WriteAllText($metricsFile, $updated, [Text.Encoding]::ASCII)
}

$engines = [Collections.Generic.List[string]]::new()
foreach ($name in @('pwsh','pwsh.exe','powershell.exe')) {
    $command = Get-Command $name -ErrorAction SilentlyContinue
    if ($null -ne $command -and -not $engines.Contains($command.Source)) { $engines.Add($command.Source) }
}
if ($engines.Count -lt 1) { Fail 'engine-missing' }

try {
    foreach ($engine in $engines) {
        $healthy = New-HealthyStatus
        Invoke-Export $engine $healthy
        $result = Invoke-Check $engine
        if ($result.Code -ne 0 -or $result.Text -notmatch
            '^SENTINELEDR METRICS OK - status=healthy; age=\d+s; services=8/8; storage_free=25%; postgres=79/79; redis_aof=ok$') {
            Fail 'fresh-healthy'
        }

        $warning = New-HealthyStatus
        $warning.overall = 'warning'
        $warning.backup_storage.state = 'warning'
        $warning.backup_storage.free_bytes = [int64]15600
        $warning.backup_storage.free_percent = 15.6
        $warning.backup.directory_free_bytes = [int64]15600
        $warning.backup.directory_free_percent = 15.6
        Invoke-Export $engine $warning
        $result = Invoke-Check $engine
        if ($result.Code -ne 1 -or $result.Text -notmatch
            '^SENTINELEDR METRICS WARNING - status=warning; age=\d+s; services=8/8; storage_free=15\.6%; postgres=79/79; redis_aof=ok$') {
            Fail 'fresh-warning'
        }

        $critical = New-HealthyStatus
        $critical.overall = 'critical'
        $critical.services.state = 'critical'
        $critical.services.running = 7
        $critical.services.missing = @('web')
        Invoke-Export $engine $critical
        $result = Invoke-Check $engine
        if ($result.Code -ne 2 -or $result.Text -notmatch
            '^SENTINELEDR METRICS CRITICAL - status=critical; age=\d+s; services=7/8;') {
            Fail 'fresh-critical'
        }

        $invalid = New-HealthyStatus
        $invalid.redis | Add-Member -NotePropertyName diagnostic -NotePropertyValue 'secret-sentinel'
        Invoke-Export $engine $invalid
        Assert-Unknown (Invoke-Check $engine) 'upstream-unknown'

        Invoke-Export $engine $healthy
        $old = [DateTimeOffset]::UtcNow.AddSeconds(-120).ToUnixTimeSeconds()
        Set-MetricValue 'sentineledr_operational_probe_timestamp_seconds' $old
        [IO.File]::SetLastWriteTimeUtc($metricsFile, [DateTime]::UtcNow)
        Assert-Unknown (Invoke-Check $engine $metricsFile 60) 'stale-mtime-refresh'

        Invoke-Export $engine $healthy
        $future = [DateTimeOffset]::UtcNow.AddHours(1).ToUnixTimeSeconds()
        Set-MetricValue 'sentineledr_operational_probe_timestamp_seconds' $future
        Assert-Unknown (Invoke-Check $engine) 'future-time'

        Invoke-Export $engine $healthy
        [IO.File]::SetLastWriteTimeUtc($metricsFile, [DateTime]::UtcNow.AddMinutes(-2))
        Assert-Unknown (Invoke-Check $engine) 'mtime-regression'

        Invoke-Export $engine $healthy
        Set-MetricValue 'sentineledr_operational_status_code' '2'
        Assert-Unknown (Invoke-Check $engine) 'status-relationship'

        Invoke-Export $engine $healthy
        $text = [IO.File]::ReadAllText($metricsFile, [Text.Encoding]::ASCII)
        $text = $text.Replace('sentineledr_operational_services_running 8',
            'sentineledr_operational_services_running{secret="secret-sentinel"} 8')
        [IO.File]::WriteAllText($metricsFile, $text, [Text.Encoding]::ASCII)
        $result = Invoke-Check $engine
        Assert-Unknown $result 'label'
        if ($result.Text -match 'secret-sentinel') { Fail 'label-leak' }

        Invoke-Export $engine $healthy
        $text = [IO.File]::ReadAllText($metricsFile, [Text.Encoding]::ASCII)
        $group = "# HELP sentineledr_secret secret-sentinel`n# TYPE sentineledr_secret gauge`nsentineledr_secret 1`n"
        $text = $text.Replace('# HELP sentineledr_operational_probe_timestamp_seconds',
            $group + '# HELP sentineledr_operational_probe_timestamp_seconds')
        [IO.File]::WriteAllText($metricsFile, $text, [Text.Encoding]::ASCII)
        $result = Invoke-Check $engine
        Assert-Unknown $result 'extra-metric'
        if ($result.Text -match 'secret-sentinel') { Fail 'extra-leak' }

        Invoke-Export $engine $healthy
        $text = [IO.File]::ReadAllText($metricsFile, [Text.Encoding]::ASCII)
        $duplicate = "# HELP sentineledr_operational_probe_success Whether the operational probe returned a valid known status.`n# TYPE sentineledr_operational_probe_success gauge`nsentineledr_operational_probe_success 1`n"
        $text = $text.Replace('# HELP sentineledr_operational_status_code',
            $duplicate + '# HELP sentineledr_operational_status_code')
        [IO.File]::WriteAllText($metricsFile, $text, [Text.Encoding]::ASCII)
        Assert-Unknown (Invoke-Check $engine) 'duplicate'

        Invoke-Export $engine $healthy
        Set-MetricValue 'sentineledr_operational_backup_storage_free_percent' 'NaN'
        Assert-Unknown (Invoke-Check $engine) 'nan'

        Invoke-Export $engine $healthy
        Set-MetricValue 'sentineledr_operational_redis_memory_usage_percent' 'Inf'
        Assert-Unknown (Invoke-Check $engine) 'inf'

        [IO.File]::WriteAllText($oversizedFile, ('x' * 16385), [Text.Encoding]::ASCII)
        Assert-Unknown (Invoke-Check $engine $oversizedFile) 'oversized'

        Assert-Unknown (Invoke-Check $engine 'relative.prom') 'relative'
    }

    Write-Output 'SENTINELEDR_OPERATIONAL_METRICS_FRESHNESS_CONTRACT_TEST_OK'
} finally {
    if (Test-Path -LiteralPath $testRoot -PathType Container) {
        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.PSIsContainer) { Fail 'unexpected-test-directory' }
            Remove-Item -LiteralPath $artifact.FullName -Force
        }
        if (@(Get-ChildItem -LiteralPath $testRoot -Force).Count -eq 0) {
            Remove-Item -LiteralPath $testRoot -Force
        }
    }
}
