[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$MetricsFile,
    [Parameter(Mandatory)] [ValidateRange(1, 2592000)] [int]$MaxAgeSeconds
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$sentinel = '# SentinelEDR operational metrics v1 - managed file'
$maxMetricsBytes = 16384

function Exit-Check([string]$Label, [string]$Message, [int]$Code) {
    Write-Output "SENTINELEDR METRICS $Label - $Message"
    exit $Code
}

function Unknown {
    Exit-Check 'UNKNOWN' 'metrics unavailable, invalid, or stale' 3
}

function Convert-InvariantInt64([string]$Text, [int64]$Minimum, [int64]$Maximum) {
    if ($Text -notmatch '^(0|[1-9][0-9]{0,18})$') { return $null }
    $value = [int64]0
    if (-not [int64]::TryParse($Text, [Globalization.NumberStyles]::None,
            [Globalization.CultureInfo]::InvariantCulture, [ref]$value) -or
        $value -lt $Minimum -or $value -gt $Maximum) { return $null }
    return $value
}

function Convert-InvariantDouble([string]$Text, [double]$Minimum, [double]$Maximum) {
    if ($Text -notmatch '^(0|[1-9][0-9]{0,18})(\.[0-9]{1,16})?$') { return $null }
    $value = [double]0
    if (-not [double]::TryParse($Text, [Globalization.NumberStyles]::AllowDecimalPoint,
            [Globalization.CultureInfo]::InvariantCulture, [ref]$value) -or
        [double]::IsNaN($value) -or [double]::IsInfinity($value) -or
        $value -lt $Minimum -or $value -gt $Maximum) { return $null }
    return $value
}

function Test-ExactOrder([string[]]$Actual, [string[]]$Expected) {
    return $Actual.Count -eq $Expected.Count -and
        ($Actual -join "`n") -ceq ($Expected -join "`n")
}

try {
    if (-not [IO.Path]::IsPathRooted($MetricsFile) -or
        -not [IO.Path]::GetExtension($MetricsFile).Equals('.prom',
            [StringComparison]::OrdinalIgnoreCase)) { Unknown }
    try { $path = [IO.Path]::GetFullPath($MetricsFile) } catch { Unknown }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Unknown }
    $before = Get-Item -LiteralPath $path -Force
    if (($before.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $before.Length -lt ($sentinel.Length + 1) -or $before.Length -gt $maxMetricsBytes) { Unknown }

    $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ($stream.Length -ne $before.Length -or $stream.Length -gt $maxMetricsBytes) { Unknown }
        $bytes = [byte[]]::new([int]$stream.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $read = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            if ($read -le 0) { Unknown }
            $offset += $read
        }
        if ($stream.ReadByte() -ne -1) { Unknown }
    } finally { $stream.Dispose() }

    $after = Get-Item -LiteralPath $path -Force
    if (($after.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $after.Length -ne $before.Length -or
        $after.LastWriteTimeUtc.Ticks -ne $before.LastWriteTimeUtc.Ticks) { Unknown }
    if ($bytes[$bytes.Length - 1] -ne 10 -or ($bytes.Length -gt 1 -and
            $bytes[$bytes.Length - 2] -eq 10)) { Unknown }
    foreach ($byte in $bytes) {
        if ($byte -eq 13 -or $byte -gt 127 -or ($byte -lt 32 -and $byte -ne 10)) { Unknown }
    }
    $text = [Text.Encoding]::ASCII.GetString($bytes)
    $lines = @($text.Substring(0, $text.Length - 1).Split("`n"))
    if ($lines.Count -lt 10 -or $lines[0] -cne $sentinel -or
        (($lines.Count - 1) % 3) -ne 0) { Unknown }

    $help = [ordered]@{
        sentineledr_operational_probe_success = 'Whether the operational probe returned a valid known status.'
        sentineledr_operational_status_code = 'Operational status code: 0 healthy, 1 warning, 2 critical, 3 unknown.'
        sentineledr_operational_services_running = 'Number of expected SentinelEDR services currently running.'
        sentineledr_operational_services_expected = 'Number of SentinelEDR services expected by the operational contract.'
        sentineledr_operational_backup_status_code = 'Backup status code: 0 healthy, 1 warning, 2 critical, 3 unknown.'
        sentineledr_operational_backup_age_seconds = 'Age of the newest verified backup in seconds.'
        sentineledr_operational_backup_storage_status_code = 'Backup storage status code: 0 healthy, 1 warning, 2 critical, 3 unknown.'
        sentineledr_operational_backup_storage_free_percent = 'Free space percentage in the backup storage filesystem.'
        sentineledr_operational_postgres_status_code = 'PostgreSQL status code: 0 healthy, 1 warning, 2 critical, 3 unknown.'
        sentineledr_operational_postgres_migration_count = 'Number of applied PostgreSQL migrations.'
        sentineledr_operational_postgres_migration_max = 'Highest applied PostgreSQL migration version.'
        sentineledr_operational_redis_status_code = 'Redis status code: 0 healthy, 1 warning, 2 critical, 3 unknown.'
        sentineledr_operational_redis_memory_usage_percent = 'Redis memory usage as a percentage of its configured maximum.'
        sentineledr_operational_redis_aof_rewrite_ok = 'Whether Redis reports a successful AOF rewrite status.'
        sentineledr_operational_probe_timestamp_seconds = 'Unix time when this operational probe attempt completed.'
    }
    $names = [Collections.Generic.List[string]]::new()
    $values = @{}
    for ($index = 1; $index -lt $lines.Count; $index += 3) {
        if ($lines[$index] -notmatch '^# HELP (sentineledr_[a-z0-9_]+) ([\x20-\x7e]+)$') { Unknown }
        $name = $Matches[1]
        if (-not $help.Contains($name) -or $lines[$index] -cne "# HELP $name $($help[$name])" -or
            $lines[$index + 1] -cne "# TYPE $name gauge" -or
            $lines[$index + 2] -notmatch "^$name ((?:0|[1-9][0-9]*)(?:\.[0-9]+)?)$") { Unknown }
        if ($values.ContainsKey($name)) { Unknown }
        $names.Add($name)
        $values[$name] = $Matches[1]
    }

    $unknownNames = @(
        'sentineledr_operational_probe_success',
        'sentineledr_operational_status_code',
        'sentineledr_operational_probe_timestamp_seconds'
    )
    $knownNames = @(
        'sentineledr_operational_probe_success',
        'sentineledr_operational_status_code',
        'sentineledr_operational_services_running',
        'sentineledr_operational_services_expected',
        'sentineledr_operational_backup_status_code',
        'sentineledr_operational_backup_age_seconds',
        'sentineledr_operational_backup_storage_status_code',
        'sentineledr_operational_backup_storage_free_percent',
        'sentineledr_operational_postgres_status_code',
        'sentineledr_operational_postgres_migration_count',
        'sentineledr_operational_postgres_migration_max',
        'sentineledr_operational_redis_status_code',
        'sentineledr_operational_redis_memory_usage_percent',
        'sentineledr_operational_redis_aof_rewrite_ok',
        'sentineledr_operational_probe_timestamp_seconds'
    )
    $knownWithoutAge = @($knownNames | Where-Object {
        $_ -ne 'sentineledr_operational_backup_age_seconds'
    })
    $isUnknownShape = Test-ExactOrder $names.ToArray() $unknownNames
    $isKnownShape = (Test-ExactOrder $names.ToArray() $knownNames) -or
        (Test-ExactOrder $names.ToArray() $knownWithoutAge)
    if (-not $isUnknownShape -and -not $isKnownShape) { Unknown }

    $probeSuccess = Convert-InvariantInt64 $values.sentineledr_operational_probe_success 0 1
    $statusCode = Convert-InvariantInt64 $values.sentineledr_operational_status_code 0 3
    $timestamp = Convert-InvariantInt64 $values.sentineledr_operational_probe_timestamp_seconds 0 ([int64]::MaxValue)
    if ($null -eq $probeSuccess -or $null -eq $statusCode -or $null -eq $timestamp) { Unknown }

    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $mtime = [DateTimeOffset]::new($after.LastWriteTimeUtc).ToUnixTimeSeconds()
    if ($timestamp -gt $now -or $mtime -gt ($now + 1) -or $timestamp -gt ($mtime + 1) -or
        ($now - $timestamp) -gt $MaxAgeSeconds) { Unknown }
    if ($isUnknownShape) {
        if ($probeSuccess -ne 0 -or $statusCode -ne 3) { Unknown }
        Unknown
    }
    if ($probeSuccess -ne 1 -or $statusCode -notin @(0, 1, 2)) { Unknown }

    $servicesRunning = Convert-InvariantInt64 $values.sentineledr_operational_services_running 0 8
    $servicesExpected = Convert-InvariantInt64 $values.sentineledr_operational_services_expected 8 8
    $backupCode = Convert-InvariantInt64 $values.sentineledr_operational_backup_status_code 0 2
    $storageCode = Convert-InvariantInt64 $values.sentineledr_operational_backup_storage_status_code 0 2
    $storageFree = Convert-InvariantDouble $values.sentineledr_operational_backup_storage_free_percent 0 10000
    $postgresCode = Convert-InvariantInt64 $values.sentineledr_operational_postgres_status_code 0 2
    $migrationCount = Convert-InvariantInt64 $values.sentineledr_operational_postgres_migration_count 0 ([int64]::MaxValue)
    $migrationMax = Convert-InvariantInt64 $values.sentineledr_operational_postgres_migration_max 0 ([int64]::MaxValue)
    $redisCode = Convert-InvariantInt64 $values.sentineledr_operational_redis_status_code 0 2
    $redisUsage = Convert-InvariantDouble $values.sentineledr_operational_redis_memory_usage_percent 0 10000
    $redisAOF = Convert-InvariantInt64 $values.sentineledr_operational_redis_aof_rewrite_ok 0 1
    if ($null -eq $servicesRunning -or $null -eq $servicesExpected -or $null -eq $backupCode -or
        $null -eq $storageCode -or $null -eq $storageFree -or $null -eq $postgresCode -or
        $null -eq $migrationCount -or $null -eq $migrationMax -or $null -eq $redisCode -or
        $null -eq $redisUsage -or $null -eq $redisAOF) { Unknown }
    if ($values.ContainsKey('sentineledr_operational_backup_age_seconds')) {
        $backupAge = Convert-InvariantDouble $values.sentineledr_operational_backup_age_seconds 0 36000000000
        if ($null -eq $backupAge) { Unknown }
    }
    if (($postgresCode -eq 0 -and ($migrationCount -lt 1 -or $migrationCount -ne $migrationMax)) -or
        ($redisCode -eq 0 -and $redisAOF -ne 1)) { Unknown }
    $serviceCode = if ($servicesRunning -eq 8) { 0 } else { 2 }
    $computedCode = @($serviceCode, $backupCode, $storageCode, $postgresCode, $redisCode) |
        Measure-Object -Maximum | Select-Object -ExpandProperty Maximum
    if ([int]$statusCode -ne [int]$computedCode) { Unknown }

    $age = $now - $timestamp
    $freeText = $storageFree.ToString('0.################',
        [Globalization.CultureInfo]::InvariantCulture)
    $message = "status=$(@('healthy','warning','critical')[[int]$statusCode]); age=${age}s; " +
        "services=$servicesRunning/8; storage_free=$freeText%; " +
        "postgres=$migrationCount/$migrationMax; redis_aof=$(if ($redisAOF -eq 1) { 'ok' } else { 'not_ok' })"
    Exit-Check @('OK','WARNING','CRITICAL')[[int]$statusCode] $message ([int]$statusCode)
} catch {
    Unknown
}
