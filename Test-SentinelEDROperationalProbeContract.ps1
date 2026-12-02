[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational probe contract test failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-probe-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
$statusFile = Join-Path $testRoot 'status.json'
$oversizedFile = Join-Path $testRoot 'oversized.json'
$probe = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalReadiness.ps1'

function New-HealthyStatus {
    $now = [DateTimeOffset]::UtcNow
    return [pscustomobject][ordered]@{
        schema = 'sentineledr-operational-status-v1'
        checked_at = $now.ToString('yyyy-MM-ddTHH:mm:ssZ')
        overall = 'healthy'
        project = 'sentineledr-contract'
        services = [pscustomobject][ordered]@{
            state = 'healthy'; running = 7; expected = 7; missing = @()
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

function Invoke-Probe([string]$Engine) {
    $output = @(& $Engine -NoProfile -File $probe -StatusFile $statusFile 2>$null)
    return [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($output -join "`n") }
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
        $result = Invoke-Probe $engine
        if ($result.Code -ne 0 -or $result.Text -notmatch '^SENTINELEDR OK - services=7/7;' -or
            $result.Text.Length -gt 1024) { Fail 'healthy' }

        $warning = New-HealthyStatus
        $warning.overall = 'warning'
        $warning.backup_storage.state = 'warning'
        $warning.backup_storage.free_bytes = [int64]15600
        $warning.backup_storage.free_percent = 15.6
        $warning.backup.directory_free_bytes = [int64]15600
        $warning.backup.directory_free_percent = 15.6
        Write-Status $warning
        $result = Invoke-Probe $engine
        if ($result.Code -ne 1 -or $result.Text -notmatch '^SENTINELEDR WARNING - ' -or
            $result.Text -notmatch 'storage=warning,free=15\.6%') { Fail 'warning' }

        $critical = New-HealthyStatus
        $critical.overall = 'critical'
        $critical.services.state = 'critical'
        $critical.services.running = 6
        $critical.services.missing = @('web')
        Write-Status $critical
        $result = Invoke-Probe $engine
        if ($result.Code -ne 2 -or $result.Text -notmatch '^SENTINELEDR CRITICAL - services=6/7;') {
            Fail 'critical'
        }

        $mismatch = New-HealthyStatus
        $mismatch.backup_storage.state = 'warning'
        $mismatch.backup_storage.free_bytes = [int64]15600
        $mismatch.backup_storage.free_percent = 15.6
        $mismatch.backup.directory_free_bytes = [int64]15600
        $mismatch.backup.directory_free_percent = 15.6
        Write-Status $mismatch
        $result = Invoke-Probe $engine
        if ($result.Code -ne 3 -or $result.Text -ne
            'SENTINELEDR UNKNOWN - operational status unavailable or invalid') { Fail 'mismatch' }

        $extra = New-HealthyStatus
        $extra.redis | Add-Member -NotePropertyName diagnostic -NotePropertyValue 'secret-sentinel'
        Write-Status $extra
        $result = Invoke-Probe $engine
        if ($result.Code -ne 3 -or $result.Text -match 'secret-sentinel') { Fail 'extra-field' }

        [IO.File]::WriteAllText($oversizedFile, ('x' * 1048577), [Text.UTF8Encoding]::new($false))
        $output = @(& $engine -NoProfile -File $probe -StatusFile $oversizedFile 2>$null)
        if ($LASTEXITCODE -ne 3 -or ($output -join "`n") -ne
            'SENTINELEDR UNKNOWN - operational status unavailable or invalid') { Fail 'oversized' }
    }
    Write-Output 'SENTINELEDR_OPERATIONAL_PROBE_CONTRACT_TEST_OK'
} finally {
    foreach ($path in @($statusFile,$oversizedFile)) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force }
    }
    if (Test-Path -LiteralPath $testRoot -PathType Container) {
        $remaining = @(Get-ChildItem -LiteralPath $testRoot -Force)
        if ($remaining.Count -eq 0) { Remove-Item -LiteralPath $testRoot -Force }
    }
}
