[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational metrics contract test failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-metrics-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
$statusFile = Join-Path $testRoot 'status.json'
$outputFile = Join-Path $testRoot 'sentineledr_operational.prom'
$badFile = Join-Path $testRoot 'not-managed.prom'
$exporter = Join-Path $PSScriptRoot 'Export-SentinelEDROperationalMetrics.ps1'

function New-HealthyStatus {
    $now = [DateTimeOffset]::UtcNow
    return [pscustomobject][ordered]@{
        schema = 'sentineledr-operational-status-v1'
        checked_at = $now.ToString('yyyy-MM-ddTHH:mm:ssZ')
        overall = 'healthy'
        project = 'sentineledr-metrics-contract'
        services = [pscustomobject][ordered]@{
            state = 'healthy'; running = 7; expected = 7; missing = @()
        }
        backup = [pscustomobject][ordered]@{
            state = 'healthy'; created_at = $now.AddHours(-1).ToString('yyyy-MM-ddTHH:mm:ssZ')
            age_hours = 1.5; size_bytes = [int64]1024; hash_verified = $true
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

function Invoke-Exporter([string]$Engine, [bool]$ToFile = $false, [string]$Target = '') {
    $arguments = @('-NoProfile', '-File', $exporter, '-StatusFile', $statusFile)
    if ($ToFile) { $arguments += @('-OutputFile', $Target) }
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = @(& $Engine @arguments 2>$null)
    } finally { $ErrorActionPreference = $previousPreference }
    return [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($output -join "`n") }
}

function Assert-Metrics([string]$Text, [int]$StatusCode, [int]$ProbeSuccess) {
    if (-not $Text.StartsWith("# SentinelEDR operational metrics v1 - managed file`n",
            [StringComparison]::Ordinal) -or
        $Text -notmatch "(?m)^sentineledr_operational_probe_success $ProbeSuccess$" -or
        $Text -notmatch "(?m)^sentineledr_operational_status_code $StatusCode$" -or
        $Text -match '[{}]' -or $Text -match '(?i)project|hostname|container|sha256|password|token|secret-sentinel' -or
        [Text.Encoding]::ASCII.GetByteCount($Text) -gt 16384) { Fail 'metrics-shape' }
    $samples = @($Text -split "`n" | Where-Object { $_ -match '^sentineledr_' })
    foreach ($sample in $samples) {
        if ($sample -notmatch '^sentineledr_[a-z0-9_]+ (0|[1-9][0-9]*)(\.[0-9]+)?$') {
            Fail 'sample-format'
        }
    }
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
        Write-Status $healthy
        $result = Invoke-Exporter $engine
        if ($result.Code -ne 0) { Fail 'healthy-code' }
        Assert-Metrics $result.Text 0 1
        if ($result.Text -notmatch '(?m)^sentineledr_operational_backup_age_seconds 5400$' -or
            $result.Text -notmatch '(?m)^sentineledr_operational_postgres_migration_count 79$' -or
            $result.Text -notmatch '(?m)^sentineledr_operational_redis_aof_rewrite_ok 1$') {
            Fail 'healthy-values'
        }

        $warning = New-HealthyStatus
        $warning.overall = 'warning'
        $warning.backup_storage.state = 'warning'
        $warning.backup_storage.free_bytes = [int64]15600
        $warning.backup_storage.free_percent = 15.6
        $warning.backup.directory_free_bytes = [int64]15600
        $warning.backup.directory_free_percent = 15.6
        Write-Status $warning
        $result = Invoke-Exporter $engine $true $outputFile
        if ($result.Code -ne 1 -or $result.Text -ne 'SENTINELEDR_OPERATIONAL_METRICS_WRITTEN') {
            Fail 'warning-write'
        }
        $bytes = [IO.File]::ReadAllBytes($outputFile)
        if ($bytes -contains 13 -or @($bytes | Where-Object { $_ -gt 127 }).Count -ne 0) {
            Fail 'ascii-lf'
        }
        $metrics = [Text.Encoding]::ASCII.GetString($bytes)
        Assert-Metrics $metrics 1 1
        if ($metrics -notmatch '(?m)^sentineledr_operational_backup_storage_free_percent 15\.6$') {
            Fail 'warning-values'
        }

        $invalid = New-HealthyStatus
        $invalid.redis | Add-Member -NotePropertyName diagnostic -NotePropertyValue 'secret-sentinel'
        Write-Status $invalid
        $result = Invoke-Exporter $engine $true $outputFile
        if ($result.Code -ne 3) { Fail 'unknown-code' }
        $unknown = [IO.File]::ReadAllText($outputFile, [Text.Encoding]::ASCII)
        Assert-Metrics $unknown 3 0
        if ($unknown -match 'services_running|backup_age|postgres_migration|redis_memory|secret-sentinel') {
            Fail 'unknown-minimal'
        }

        [IO.File]::WriteAllText($badFile, "do-not-overwrite`n", [Text.UTF8Encoding]::new($false))
        $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $badFile).Hash
        $result = Invoke-Exporter $engine $true $badFile
        if ($result.Code -ne 4 -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $badFile).Hash -cne $before) {
            Fail 'foreign-target'
        }
        Remove-Item -LiteralPath $badFile -Force

        $previousPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $relative = @(& $engine -NoProfile -File $exporter -StatusFile $statusFile `
                -OutputFile 'relative.prom' 2>$null)
        } finally { $ErrorActionPreference = $previousPreference }
        if ($LASTEXITCODE -ne 4 -or (Test-Path -LiteralPath 'relative.prom')) { Fail 'relative-target' }

        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.Name -match '\.(tmp|bak)$') { Fail 'temporary-residue' }
        }
    }

    $warning = New-HealthyStatus
    $warning.overall = 'warning'
    $warning.backup_storage.state = 'warning'
    $warning.backup_storage.free_bytes = [int64]15600
    $warning.backup_storage.free_percent = 15.6
    $warning.backup.directory_free_bytes = [int64]15600
    $warning.backup.directory_free_percent = 15.6
    Write-Status $warning
    $raceOut1 = Join-Path $testRoot 'race-1.out'
    $raceOut2 = Join-Path $testRoot 'race-2.out'
    $raceErr1 = Join-Path $testRoot 'race-1.err'
    $raceErr2 = Join-Path $testRoot 'race-2.err'
    $raceArgs = @('-NoProfile','-File',$exporter,'-StatusFile',$statusFile,
        '-OutputFile',$outputFile,'-LockTimeoutSeconds','10')
    $process1 = Start-Process -FilePath $engines[0] -ArgumentList $raceArgs -PassThru `
        -RedirectStandardOutput $raceOut1 -RedirectStandardError $raceErr1
    $process2 = Start-Process -FilePath $engines[0] -ArgumentList $raceArgs -PassThru `
        -RedirectStandardOutput $raceOut2 -RedirectStandardError $raceErr2
    [void]$process1.Handle
    [void]$process2.Handle
    $process1.WaitForExit()
    $process2.WaitForExit()
    $process1.Refresh()
    $process2.Refresh()
    if ($process1.ExitCode -ne 1 -or $process2.ExitCode -ne 1) { Fail 'concurrent-code' }
    Assert-Metrics ([IO.File]::ReadAllText($outputFile, [Text.Encoding]::ASCII)) 1 1
    if (@(Get-ChildItem -LiteralPath $testRoot -Force | Where-Object { $_.Name -match '\.(tmp|bak)$' }).Count -ne 0) {
        Fail 'concurrent-residue'
    }

    Write-Output 'SENTINELEDR_OPERATIONAL_METRICS_CONTRACT_TEST_OK'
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
