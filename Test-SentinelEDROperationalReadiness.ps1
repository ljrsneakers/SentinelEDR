[CmdletBinding()]
param(
    [string]$ProjectName = '',
    [ValidateRange(1, 720)] [int]$WarnBackupAgeHours = 24,
    [ValidateRange(2, 2160)] [int]$CriticalBackupAgeHours = 72,
    [ValidateRange(1048576, 8589934592)] [int64]$MaxHashBytes = 1073741824,
    [string]$BackupDirectory = '',
    [string]$StatusFile = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$maxStatusBytes = 1048576

function Exit-Probe([string]$Label, [string]$Message, [int]$Code) {
    Write-Output "SENTINELEDR $Label - $Message"
    exit $Code
}

function Unknown {
    Exit-Probe 'UNKNOWN' 'operational status unavailable or invalid' 3
}

function Test-ExactKeys($Object, [string[]]$Expected) {
    if ($null -eq $Object) { return $false }
    $actual = @($Object.PSObject.Properties.Name | Sort-Object)
    return -not [bool](Compare-Object ($Expected | Sort-Object) $actual)
}

function Convert-UTCField($Value) {
    if ($Value -is [DateTime]) {
        return [DateTimeOffset]::new(([DateTime]$Value).ToUniversalTime())
    }
    $text = [string]$Value
    if ($text -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { return $null }
    try {
        return [DateTimeOffset]::ParseExact($text, 'yyyy-MM-ddTHH:mm:ssZ',
            [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()
    } catch { return $null }
}

function Test-Integer($Value, [int64]$Minimum, [int64]$Maximum) {
    if ($null -eq $Value -or $Value -is [bool] -or $Value -isnot [ValueType]) { return $false }
    $text = [Convert]::ToString($Value, [Globalization.CultureInfo]::InvariantCulture)
    $parsed = [int64]0
    return $text -match '^-?\d{1,19}$' -and
        [int64]::TryParse($text, [Globalization.NumberStyles]::Integer,
            [Globalization.CultureInfo]::InvariantCulture, [ref]$parsed) -and
        $parsed -ge $Minimum -and $parsed -le $Maximum
}

function Test-Number($Value, [double]$Minimum, [double]$Maximum) {
    if ($null -eq $Value -or $Value -is [bool] -or $Value -isnot [ValueType]) { return $false }
    $text = [Convert]::ToString($Value, [Globalization.CultureInfo]::InvariantCulture)
    $parsed = [double]0
    return [double]::TryParse($text, [Globalization.NumberStyles]::Float,
            [Globalization.CultureInfo]::InvariantCulture, [ref]$parsed) -and
        -not [double]::IsNaN($parsed) -and -not [double]::IsInfinity($parsed) -and
        $parsed -ge $Minimum -and $parsed -le $Maximum
}

try {
    if ([string]::IsNullOrWhiteSpace($StatusFile)) {
        $statusScript = Join-Path $PSScriptRoot 'Get-SentinelEDRStatus.ps1'
        if (-not (Test-Path -LiteralPath $statusScript -PathType Leaf)) { Unknown }
        $arguments = @{
            WarnBackupAgeHours = $WarnBackupAgeHours
            CriticalBackupAgeHours = $CriticalBackupAgeHours
            MaxHashBytes = $MaxHashBytes
            Json = $true
        }
        if (-not [string]::IsNullOrWhiteSpace($ProjectName)) { $arguments.ProjectName = $ProjectName }
        if (-not [string]::IsNullOrWhiteSpace($BackupDirectory)) { $arguments.BackupDirectory = $BackupDirectory }
        $json = (@(& $statusScript @arguments 2>$null) -join "`n")
    } else {
        try { $statusPath = [IO.Path]::GetFullPath($StatusFile) } catch { Unknown }
        if (-not (Test-Path -LiteralPath $statusPath -PathType Leaf)) { Unknown }
        $statusInfo = Get-Item -LiteralPath $statusPath -Force
        if (($statusInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $statusInfo.Length -lt 2 -or $statusInfo.Length -gt $maxStatusBytes) { Unknown }
        $json = Get-Content -Raw -LiteralPath $statusPath
    }
    if ([Text.Encoding]::UTF8.GetByteCount($json) -lt 2 -or
        [Text.Encoding]::UTF8.GetByteCount($json) -gt $maxStatusBytes) { Unknown }
    try { $status = $json | ConvertFrom-Json } catch { Unknown }

    if (-not (Test-ExactKeys $status @('backup','backup_storage','boundaries','checked_at',
        'overall','postgres','project','redis','schema','services')) -or
        -not (Test-ExactKeys $status.services @('expected','missing','running','state')) -or
        -not (Test-ExactKeys $status.backup @('age_hours','created_at','directory_free_bytes',
            'directory_free_percent','directory_total_bytes','hash_verified','manifest_candidates',
            'manifest_rejection','migration_version','restore_verified_at','size_bytes','state',
            'valid_manifests')) -or
        -not (Test-ExactKeys $status.backup_storage @('free_bytes','free_percent','state','total_bytes')) -or
        -not (Test-ExactKeys $status.postgres @('migration_count','migration_max','postgres_major',
            'size_bytes','state')) -or
        -not (Test-ExactKeys $status.redis @('aof_enabled','aof_rewrite_status','maxmemory_bytes',
            'state','usage_percent','used_memory_bytes'))) { Unknown }

    if ($status.schema -ne 'sentineledr-operational-status-v1' -or
        [string]$status.project -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$' -or
        $null -eq (Convert-UTCField $status.checked_at)) { Unknown }
    $expectedBoundaries = @('read_only','no_delete','no_restore','no_upload','no_consistency_claim')
    if (@($status.boundaries).Count -ne $expectedBoundaries.Count -or
        (Compare-Object @($status.boundaries) $expectedBoundaries -SyncWindow 0)) { Unknown }

    $serviceStates = @('healthy','critical')
    $backupStates = @('healthy','warning','critical','invalid','missing','unverified_large')
    $storageStates = @('healthy','warning','critical','unavailable')
    $dataStates = @('healthy','warning','critical','unavailable')
    if ($serviceStates -notcontains [string]$status.services.state -or
        $backupStates -notcontains [string]$status.backup.state -or
        $storageStates -notcontains [string]$status.backup_storage.state -or
        $dataStates -notcontains [string]$status.postgres.state -or
        $dataStates -notcontains [string]$status.redis.state) { Unknown }

    if (-not (Test-Integer $status.services.expected 8 8) -or
        -not (Test-Integer $status.services.running 0 8)) { Unknown }
    $expectedServices = @('api','ingest','installer-renderer','pdf-renderer','postgres','redis','web','worker')
    $missing = @($status.services.missing)
    if ($missing.Count -ne (8 - [int]$status.services.running) -or
        @($missing | Sort-Object -Unique).Count -ne $missing.Count) { Unknown }
    foreach ($name in $missing) { if ($expectedServices -notcontains [string]$name) { Unknown } }
    if (($status.services.state -eq 'healthy') -ne ([int]$status.services.running -eq 8)) { Unknown }

    foreach ($value in @($status.backup.size_bytes,$status.backup.migration_version,
        $status.backup.manifest_candidates,$status.backup.valid_manifests,
        $status.backup.directory_total_bytes,$status.backup.directory_free_bytes,
        $status.backup_storage.total_bytes,$status.backup_storage.free_bytes,
        $status.postgres.size_bytes,$status.postgres.migration_count,$status.postgres.migration_max,
        $status.postgres.postgres_major,$status.redis.used_memory_bytes,$status.redis.maxmemory_bytes)) {
        if (-not (Test-Integer $value 0 ([int64]::MaxValue))) { Unknown }
    }
    foreach ($value in @($status.backup.directory_free_percent,$status.backup_storage.free_percent,
        $status.redis.usage_percent)) {
        if (-not (Test-Number $value 0 10000)) { Unknown }
    }
    if ($null -ne $status.backup.age_hours -and -not (Test-Number $status.backup.age_hours 0 10000000)) { Unknown }
    if ($status.backup.hash_verified -isnot [bool] -or $status.redis.aof_enabled -isnot [bool]) { Unknown }
    if (@('none','file','shape','schema','time','parse') -notcontains [string]$status.backup.manifest_rejection -or
        @('ok','err','unknown') -notcontains [string]$status.redis.aof_rewrite_status) { Unknown }
    if ([int64]$status.backup.directory_total_bytes -ne [int64]$status.backup_storage.total_bytes -or
        [int64]$status.backup.directory_free_bytes -ne [int64]$status.backup_storage.free_bytes -or
        [double]$status.backup.directory_free_percent -ne [double]$status.backup_storage.free_percent) { Unknown }
    if ([int64]$status.backup_storage.free_bytes -gt [int64]$status.backup_storage.total_bytes) { Unknown }

    if ($null -ne $status.backup.created_at -and $null -eq (Convert-UTCField $status.backup.created_at)) { Unknown }
    if ($null -ne $status.backup.restore_verified_at -and
        $null -eq (Convert-UTCField $status.backup.restore_verified_at)) { Unknown }
    if ($status.backup.state -eq 'healthy' -and
        (-not $status.backup.hash_verified -or $null -eq $status.backup.restore_verified_at)) { Unknown }
    if ($status.postgres.state -eq 'healthy' -and
        ([int]$status.postgres.postgres_major -ne 16 -or
         [int64]$status.postgres.migration_count -lt 1 -or
         [int64]$status.postgres.migration_count -ne [int64]$status.postgres.migration_max)) { Unknown }
    if ($status.redis.state -eq 'healthy' -and
        (-not $status.redis.aof_enabled -or $status.redis.aof_rewrite_status -ne 'ok')) { Unknown }

    $componentStates = @([string]$status.services.state,[string]$status.backup.state,
        [string]$status.backup_storage.state,[string]$status.postgres.state,[string]$status.redis.state)
    $computed = if ($componentStates | Where-Object { @('critical','invalid','missing','unavailable') -contains $_ }) {
        'critical'
    } elseif ($componentStates | Where-Object { @('warning','unverified_large') -contains $_ }) {
        'warning'
    } else { 'healthy' }
    if (@('healthy','warning','critical') -notcontains [string]$status.overall -or
        $status.overall -ne $computed) { Unknown }

    $age = if ($null -eq $status.backup.age_hours) { 'n/a' } else {
        [Convert]::ToString($status.backup.age_hours, [Globalization.CultureInfo]::InvariantCulture) + 'h'
    }
    $free = [Convert]::ToString($status.backup_storage.free_percent,
        [Globalization.CultureInfo]::InvariantCulture) + '%'
    $redisUsage = [Convert]::ToString($status.redis.usage_percent,
        [Globalization.CultureInfo]::InvariantCulture) + '%'
    $message = "services=$($status.services.running)/8; backup=$($status.backup.state),age=$age; " +
        "storage=$($status.backup_storage.state),free=$free; postgres=$($status.postgres.state)," +
        "schema=$($status.postgres.migration_count)/$($status.postgres.migration_max); " +
        "redis=$($status.redis.state),memory=$redisUsage,aof=$($status.redis.aof_rewrite_status)"
    switch ($computed) {
        'healthy' { Exit-Probe 'OK' $message 0 }
        'warning' { Exit-Probe 'WARNING' $message 1 }
        'critical' { Exit-Probe 'CRITICAL' $message 2 }
        default { Unknown }
    }
} catch {
    Unknown
}
