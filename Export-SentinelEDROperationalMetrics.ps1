[CmdletBinding()]
param(
    [string]$OutputFile = '',
    [ValidateRange(1, 30)] [int]$LockTimeoutSeconds = 5,
    [string]$ProjectName = '',
    [ValidateRange(1, 720)] [int]$WarnBackupAgeHours = 24,
    [ValidateRange(2, 2160)] [int]$CriticalBackupAgeHours = 72,
    [ValidateRange(1048576, 8589934592)] [int64]$MaxHashBytes = 1073741824,
    [string]$BackupDirectory = '',
    [string]$StatusFile = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$sentinel = '# SentinelEDR operational metrics v1 - managed file'
$maxMetricsBytes = 16384
$onWindows = [IO.Path]::DirectorySeparatorChar -eq '\'

function Fail {
    throw 'SentinelEDR operational metrics export failed'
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

function Convert-InvariantInt64([string]$Text, [int64]$Minimum, [int64]$Maximum) {
    if ($Text -notmatch '^(0|[1-9][0-9]{0,18})$') { return $null }
    $value = [int64]0
    if (-not [int64]::TryParse($Text, [Globalization.NumberStyles]::None,
            [Globalization.CultureInfo]::InvariantCulture, [ref]$value) -or
        $value -lt $Minimum -or $value -gt $Maximum) { return $null }
    return $value
}

function Add-Gauge([Collections.Generic.List[string]]$Lines, [string]$Name,
    [string]$Help, [string]$Value) {
    $Lines.Add("# HELP $Name $Help")
    $Lines.Add("# TYPE $Name gauge")
    $Lines.Add("$Name $Value")
}

function Get-StateCode([string]$State) {
    switch ($State) {
        'healthy' { return 0 }
        'warning' { return 1 }
        'unverified_large' { return 1 }
        'critical' { return 2 }
        'invalid' { return 2 }
        'missing' { return 2 }
        'unavailable' { return 2 }
        default { return 3 }
    }
}

function Get-Metrics([int]$ProbeCode, [string]$Summary) {
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add($sentinel)
    $timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds().ToString(
        [Globalization.CultureInfo]::InvariantCulture)

    $knownPattern = '^SENTINELEDR (OK|WARNING|CRITICAL) - services=([0-8])/8; ' +
        'backup=(healthy|warning|critical|invalid|missing|unverified_large),age=(n/a|[0-9]+(?:\.[0-9]+)?h); ' +
        'storage=(healthy|warning|critical|unavailable),free=([0-9]+(?:\.[0-9]+)?)%; ' +
        'postgres=(healthy|warning|critical|unavailable),schema=([0-9]+)/([0-9]+); ' +
        'redis=(healthy|warning|critical|unavailable),memory=([0-9]+(?:\.[0-9]+)?)%,aof=(ok|err|unknown)$'
    $isKnown = $ProbeCode -in @(0, 1, 2) -and $Summary -cmatch $knownPattern
    if ($isKnown) {
        $expectedLabel = @('OK', 'WARNING', 'CRITICAL')[$ProbeCode]
        if ($Matches[1] -cne $expectedLabel) { $isKnown = $false }
    }

    if (-not $isKnown) {
        Add-Gauge $lines 'sentineledr_operational_probe_success' `
            'Whether the operational probe returned a valid known status.' '0'
        Add-Gauge $lines 'sentineledr_operational_status_code' `
            'Operational status code: 0 healthy, 1 warning, 2 critical, 3 unknown.' '3'
        Add-Gauge $lines 'sentineledr_operational_probe_timestamp_seconds' `
            'Unix time when this operational probe attempt completed.' $timestamp
        return $lines
    }

    $servicesRunning = Convert-InvariantInt64 $Matches[2] 0 8
    $backupState = $Matches[3]
    $ageText = $Matches[4]
    $storageState = $Matches[5]
    $storageFree = Convert-InvariantDouble $Matches[6] 0 10000
    $postgresState = $Matches[7]
    $migrationCount = Convert-InvariantInt64 $Matches[8] 0 ([int64]::MaxValue)
    $migrationMax = Convert-InvariantInt64 $Matches[9] 0 ([int64]::MaxValue)
    $redisState = $Matches[10]
    $redisUsage = Convert-InvariantDouble $Matches[11] 0 10000
    $aof = $Matches[12]
    if ($null -eq $servicesRunning -or $null -eq $storageFree -or
        $null -eq $migrationCount -or $null -eq $migrationMax -or $null -eq $redisUsage) {
        return Get-Metrics 3 'SENTINELEDR UNKNOWN - operational status unavailable or invalid'
    }

    Add-Gauge $lines 'sentineledr_operational_probe_success' `
        'Whether the operational probe returned a valid known status.' '1'
    Add-Gauge $lines 'sentineledr_operational_status_code' `
        'Operational status code: 0 healthy, 1 warning, 2 critical, 3 unknown.' `
        $ProbeCode.ToString([Globalization.CultureInfo]::InvariantCulture)
    Add-Gauge $lines 'sentineledr_operational_services_running' `
        'Number of expected SentinelEDR services currently running.' `
        $servicesRunning.ToString([Globalization.CultureInfo]::InvariantCulture)
    Add-Gauge $lines 'sentineledr_operational_services_expected' `
        'Number of SentinelEDR services expected by the operational contract.' '8'
    Add-Gauge $lines 'sentineledr_operational_backup_status_code' `
        'Backup status code: 0 healthy, 1 warning, 2 critical, 3 unknown.' `
        (Get-StateCode $backupState).ToString([Globalization.CultureInfo]::InvariantCulture)
    if ($ageText -ne 'n/a') {
        $ageHours = Convert-InvariantDouble $ageText.Substring(0, $ageText.Length - 1) 0 10000000
        if ($null -eq $ageHours) {
            return Get-Metrics 3 'SENTINELEDR UNKNOWN - operational status unavailable or invalid'
        }
        $ageSeconds = $ageHours * 3600
        Add-Gauge $lines 'sentineledr_operational_backup_age_seconds' `
            'Age of the newest verified backup in seconds.' `
            $ageSeconds.ToString('0.################', [Globalization.CultureInfo]::InvariantCulture)
    }
    Add-Gauge $lines 'sentineledr_operational_backup_storage_status_code' `
        'Backup storage status code: 0 healthy, 1 warning, 2 critical, 3 unknown.' `
        (Get-StateCode $storageState).ToString([Globalization.CultureInfo]::InvariantCulture)
    Add-Gauge $lines 'sentineledr_operational_backup_storage_free_percent' `
        'Free space percentage in the backup storage filesystem.' `
        $storageFree.ToString('0.################', [Globalization.CultureInfo]::InvariantCulture)
    Add-Gauge $lines 'sentineledr_operational_postgres_status_code' `
        'PostgreSQL status code: 0 healthy, 1 warning, 2 critical, 3 unknown.' `
        (Get-StateCode $postgresState).ToString([Globalization.CultureInfo]::InvariantCulture)
    Add-Gauge $lines 'sentineledr_operational_postgres_migration_count' `
        'Number of applied PostgreSQL migrations.' `
        $migrationCount.ToString([Globalization.CultureInfo]::InvariantCulture)
    Add-Gauge $lines 'sentineledr_operational_postgres_migration_max' `
        'Highest applied PostgreSQL migration version.' `
        $migrationMax.ToString([Globalization.CultureInfo]::InvariantCulture)
    Add-Gauge $lines 'sentineledr_operational_redis_status_code' `
        'Redis status code: 0 healthy, 1 warning, 2 critical, 3 unknown.' `
        (Get-StateCode $redisState).ToString([Globalization.CultureInfo]::InvariantCulture)
    Add-Gauge $lines 'sentineledr_operational_redis_memory_usage_percent' `
        'Redis memory usage as a percentage of its configured maximum.' `
        $redisUsage.ToString('0.################', [Globalization.CultureInfo]::InvariantCulture)
    Add-Gauge $lines 'sentineledr_operational_redis_aof_rewrite_ok' `
        'Whether Redis reports a successful AOF rewrite status.' $(if ($aof -eq 'ok') { '1' } else { '0' })
    Add-Gauge $lines 'sentineledr_operational_probe_timestamp_seconds' `
        'Unix time when this operational probe attempt completed.' $timestamp
    return $lines
}

function Assert-OutputTarget([string]$Path, [bool]$AllowMissing) {
    if (-not [IO.Path]::IsPathRooted($Path) -or
        -not [IO.Path]::GetExtension($Path).Equals('.prom', [StringComparison]::OrdinalIgnoreCase)) {
        Fail
    }
    $parent = [IO.Path]::GetDirectoryName($Path)
    $root = [IO.Path]::GetPathRoot($Path)
    if ([string]::IsNullOrEmpty($parent) -or
        $parent.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -eq
            $root.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -or
        -not (Test-Path -LiteralPath $parent -PathType Container)) { Fail }
    $parentInfo = Get-Item -LiteralPath $parent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Fail }
    if (Test-Path -LiteralPath $Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Fail }
        $info = Get-Item -LiteralPath $Path -Force
        if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $info.Length -lt ($sentinel.Length + 1) -or $info.Length -gt $maxMetricsBytes) { Fail }
        $existing = [IO.File]::ReadAllText($Path, [Text.Encoding]::ASCII)
        if (-not $existing.StartsWith($sentinel + "`n", [StringComparison]::Ordinal)) { Fail }
    } elseif (-not $AllowMissing) { Fail }
}

function Write-MetricsFile([string]$Path, [string]$Text) {
    if (-not [IO.Path]::IsPathRooted($Path)) { Fail }
    $fullPath = [IO.Path]::GetFullPath($Path)
    Assert-OutputTarget $fullPath $true
    $parent = [IO.Path]::GetDirectoryName($fullPath)
    $leaf = [IO.Path]::GetFileName($fullPath)
    $lockPath = Join-Path $parent ".$leaf.lock"
    $tempPath = Join-Path $parent ".$leaf.$([Guid]::NewGuid().ToString('N')).tmp"
    $backupPath = Join-Path $parent ".$leaf.$([Guid]::NewGuid().ToString('N')).bak"
    $lockStream = $null
    try {
        if (Test-Path -LiteralPath $lockPath) {
            if (-not (Test-Path -LiteralPath $lockPath -PathType Leaf)) { Fail }
            $lockInfo = Get-Item -LiteralPath $lockPath -Force
            if (($lockInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                $lockInfo.Length -ne 0) { Fail }
        }
        $deadline = [DateTime]::UtcNow.AddSeconds($LockTimeoutSeconds)
        do {
            try {
                $lockStream = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate,
                    [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
                break
            } catch [IO.IOException] {
                if ([DateTime]::UtcNow -ge $deadline) { Fail }
                Start-Sleep -Milliseconds 100
            }
        } while ($true)
        Assert-OutputTarget $fullPath $true
        $bytes = [Text.Encoding]::ASCII.GetBytes($Text)
        if ($bytes.Length -lt ($sentinel.Length + 1) -or $bytes.Length -gt $maxMetricsBytes) { Fail }
        $stream = [IO.File]::Open($tempPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write,
            [IO.FileShare]::None)
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        if (Test-Path -LiteralPath $fullPath) {
            Assert-OutputTarget $fullPath $false
            [IO.File]::Replace($tempPath, $fullPath, $backupPath)
        } else {
            [IO.File]::Move($tempPath, $fullPath)
        }
        Assert-OutputTarget $fullPath $false
    } finally {
        if ($null -ne $lockStream) { $lockStream.Dispose() }
        foreach ($artifact in @($tempPath, $backupPath)) {
            if (Test-Path -LiteralPath $artifact -PathType Leaf) {
                Remove-Item -LiteralPath $artifact -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

try {
    $probe = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalReadiness.ps1'
    $probeCode = 3
    $summary = 'SENTINELEDR UNKNOWN - operational status unavailable or invalid'
    if (Test-Path -LiteralPath $probe -PathType Leaf) {
        $engineName = if ($PSVersionTable.PSEdition -eq 'Core') {
            if ($onWindows) { 'pwsh.exe' } else { 'pwsh' }
        } else { 'powershell.exe' }
        $engine = Join-Path $PSHOME $engineName
        if (Test-Path -LiteralPath $engine -PathType Leaf) {
            $probeArgs = @('-NoProfile', '-File', $probe,
                '-WarnBackupAgeHours', $WarnBackupAgeHours,
                '-CriticalBackupAgeHours', $CriticalBackupAgeHours,
                '-MaxHashBytes', $MaxHashBytes)
            if (-not [string]::IsNullOrWhiteSpace($ProjectName)) {
                $probeArgs += @('-ProjectName', $ProjectName)
            }
            if (-not [string]::IsNullOrWhiteSpace($BackupDirectory)) {
                $probeArgs += @('-BackupDirectory', $BackupDirectory)
            }
            if (-not [string]::IsNullOrWhiteSpace($StatusFile)) {
                $probeArgs += @('-StatusFile', $StatusFile)
            }
            $probeOutput = @(& $engine @probeArgs 2>$null)
            $candidateCode = $LASTEXITCODE
            $candidateSummary = $probeOutput -join "`n"
            if ($candidateCode -in @(0, 1, 2, 3) -and
                $candidateSummary -cmatch '^SENTINELEDR (OK|WARNING|CRITICAL|UNKNOWN) - [\x20-\x7e]{1,1000}$') {
                $probeCode = $candidateCode
                $summary = $candidateSummary
            }
        }
    }
    $lines = Get-Metrics $probeCode $summary
    $metricsText = (($lines -join "`n") + "`n")
    if ($metricsText -notmatch '^[\x09\x0a\x20-\x7e]+$' -or
        [Text.Encoding]::ASCII.GetByteCount($metricsText) -gt $maxMetricsBytes) { Fail }
    if ([string]::IsNullOrWhiteSpace($OutputFile)) {
        Write-Output $metricsText.TrimEnd("`n")
    } else {
        Write-MetricsFile $OutputFile $metricsText
        Write-Output 'SENTINELEDR_OPERATIONAL_METRICS_WRITTEN'
    }
    exit $(if ($probeCode -in @(0, 1, 2)) { $probeCode } else { 3 })
} catch {
    [Console]::Error.WriteLine('SentinelEDR operational metrics export failed')
    exit 4
}
