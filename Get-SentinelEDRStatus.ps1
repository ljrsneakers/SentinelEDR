[CmdletBinding()]
param(
    [string]$ProjectName = '',
    [ValidateRange(1, 720)] [int]$WarnBackupAgeHours = 24,
    [ValidateRange(2, 2160)] [int]$CriticalBackupAgeHours = 72,
    [ValidateRange(1048576, 8589934592)] [int64]$MaxHashBytes = 1073741824,
    [string]$BackupDirectory = '',
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$deployDir = Join-Path $repoRoot 'deploy'
$composeFile = [IO.Path]::GetFullPath((Join-Path $deployDir 'docker-compose.yml'))
$backupDir = if ([string]::IsNullOrWhiteSpace($BackupDirectory)) {
    [IO.Path]::GetFullPath((Join-Path $deployDir 'backups'))
} else {
    [IO.Path]::GetFullPath($BackupDirectory)
}
$database = 'sentineledr'
$databaseUser = 'sentinel'

function Fail([string]$Category) {
    throw "SentinelEDR operational status failed: $Category"
}

function Resolve-ComposeProject([string]$Requested) {
    if (-not [string]::IsNullOrWhiteSpace($Requested)) {
        if ($Requested -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$') { Fail 'project-name' }
        return $Requested
    }
    $raw = (& docker compose ls --format json 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0 -or [Text.Encoding]::UTF8.GetByteCount($raw) -gt 262144) { Fail 'project-resolution' }
    try { $projects = $raw | ConvertFrom-Json } catch { Fail 'project-resolution' }
    $projectMatches = [Collections.Generic.List[string]]::new()
    foreach ($project in $projects) {
        $name = [string]$project.Name
        if ($name -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$') { continue }
        foreach ($path in ([string]$project.ConfigFiles -split ',')) {
            if ([string]::IsNullOrWhiteSpace($path)) { continue }
            try { $candidate = [IO.Path]::GetFullPath($path.Trim()) } catch { continue }
            $comparison = if ([IO.Path]::DirectorySeparatorChar -eq '\') {
                [StringComparison]::OrdinalIgnoreCase
            } else {
                [StringComparison]::Ordinal
            }
            if ([string]::Equals($candidate, $composeFile, $comparison)) {
                $projectMatches.Add($name)
                break
            }
        }
    }
    $unique = @($projectMatches | Sort-Object -Unique)
    if ($unique.Count -ne 1) { Fail 'project-resolution' }
    return $unique[0]
}

function Get-ServiceContainer([string]$Project, [string]$Service) {
    $ids = @(& docker compose -p $Project -f $composeFile ps -q $Service 2>$null)
    if ($LASTEXITCODE -ne 0 -or $ids.Count -ne 1) { return '' }
    $id = ([string]$ids[0]).Trim()
    if ($id -notmatch '^[0-9a-f]{64}$') { return '' }
    $inspectLines = @(& docker inspect --format '{{.State.Running}}' $id 2>$null)
    $inspectExit = $LASTEXITCODE
    $running = $inspectLines | Select-Object -First 1
    if ($inspectExit -ne 0 -or $running -ne 'true') { return '' }
    return $id
}

function Test-ExactKeys($Object, [string[]]$Expected) {
    $actual = @($Object.PSObject.Properties.Name | Sort-Object)
    return -not [bool](Compare-Object ($Expected | Sort-Object) $actual)
}

function Convert-UTCField($Value) {
    if ($Value -is [DateTime]) {
        return [DateTimeOffset]::new(([DateTime]$Value).ToUniversalTime())
    }
    $text = [string]$Value
    if ($text -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { return $null }
    return [DateTimeOffset]::Parse($text,
        [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()
}

function Get-BackupStatus {
    $result = [ordered]@{
        state = 'missing'; created_at = $null; age_hours = $null; size_bytes = [int64]0
        hash_verified = $false; restore_verified_at = $null; migration_version = [int64]0
        manifest_candidates = 0; valid_manifests = 0; manifest_rejection = 'none'
        directory_total_bytes = [int64]0
        directory_free_bytes = [int64]0; directory_free_percent = 0.0
    }
    if (-not (Test-Path -LiteralPath $backupDir -PathType Container)) { return [pscustomobject]$result }
    $dirInfo = Get-Item -LiteralPath $backupDir -Force
    if ($dirInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        $result.state = 'invalid'
        return [pscustomobject]$result
    }

    try {
        $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($backupDir))
        if ($drive.IsReady -and $drive.TotalSize -gt 0) {
            $result.directory_total_bytes = [int64]$drive.TotalSize
            $result.directory_free_bytes = [int64]$drive.AvailableFreeSpace
            $result.directory_free_percent = [Math]::Round(100.0 * $drive.AvailableFreeSpace / $drive.TotalSize, 1)
        }
    } catch { }

    $manifestKeys = @('created_at','database','dump_file','migration_count','migration_max',
        'postgres_major','schema','sha256','size')
    $latest = $null
    $seen = 0
    foreach ($path in [IO.Directory]::EnumerateFiles($backupDir, 'sentineledr-pg-*.json',
        [IO.SearchOption]::TopDirectoryOnly)) {
        if ([IO.Path]::GetFileName($path) -match '\.dump\.restore-[^.]+\.json$') { continue }
        $seen++
        $result.manifest_candidates = $seen
        if ($seen -gt 256) { $result.state = 'invalid'; return [pscustomobject]$result }
        try {
            $info = Get-Item -LiteralPath $path -Force
            if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                $info.Length -lt 2 -or $info.Length -gt 16384) { $result.manifest_rejection = 'file'; continue }
            $manifest = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json
            if (-not (Test-ExactKeys $manifest $manifestKeys)) { $result.manifest_rejection = 'shape'; continue }
            if ($manifest.schema -ne 'sentineledr-postgres-backup-v1') { $result.manifest_rejection = 'schema'; continue }
            $created = Convert-UTCField $manifest.created_at
            if ($null -eq $created) { $result.manifest_rejection = 'time'; continue }
            $result.valid_manifests++
            if ($null -eq $latest -or $created -gt $latest.created) {
                $latest = [pscustomobject]@{ path = $path; manifest = $manifest; created = $created }
            }
        } catch { $result.manifest_rejection = 'parse'; continue }
    }
    if ($null -eq $latest) { return [pscustomobject]$result }

    $manifest = $latest.manifest
    if ($manifest.database -notmatch '^[a-z_][a-z0-9_]{0,62}$' -or
        [int]$manifest.postgres_major -ne 16 -or
        [int64]$manifest.migration_count -lt 1 -or
        [int64]$manifest.migration_count -ne [int64]$manifest.migration_max -or
        [int64]$manifest.size -lt 1 -or [string]$manifest.sha256 -notmatch '^[0-9a-f]{64}$' -or
        [string]$manifest.dump_file -notmatch '^sentineledr-pg-[A-Za-z0-9._-]+\.dump$') {
        $result.state = 'invalid'
        return [pscustomobject]$result
    }
    $dumpPath = Join-Path $backupDir ([string]$manifest.dump_file)
    if (-not (Test-Path -LiteralPath $dumpPath -PathType Leaf)) {
        $result.state = 'invalid'
        return [pscustomobject]$result
    }
    $dumpInfo = Get-Item -LiteralPath $dumpPath -Force
    if (($dumpInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $dumpInfo.Length -ne [int64]$manifest.size) {
        $result.state = 'invalid'
        return [pscustomobject]$result
    }

    $result.created_at = $latest.created.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $result.age_hours = [Math]::Round(([DateTimeOffset]::UtcNow - $latest.created).TotalHours, 1)
    $result.size_bytes = [int64]$dumpInfo.Length
    $result.migration_version = [int64]$manifest.migration_max
    if ($dumpInfo.Length -le $MaxHashBytes) {
        $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $dumpPath).Hash.ToLowerInvariant()
        $result.hash_verified = $actualHash -ceq [string]$manifest.sha256
    }
    if (-not $result.hash_verified) {
        $result.state = if ($dumpInfo.Length -gt $MaxHashBytes) { 'unverified_large' } else { 'invalid' }
        return [pscustomobject]$result
    }

    $legacyProofKeys = @('audit_projection','catalog','dump_file','migration_count','migration_max',
        'postgres_major','restore','role_matrix','schema','sha256','verified_at')
    $forwardProofKeys = @($legacyProofKeys +
        @('forward_migrated','validation_migration_count','validation_migration_max'))
    $latestProof = $null
    $proofSeen = 0
    foreach ($proofPath in [IO.Directory]::EnumerateFiles($backupDir,
        "$([IO.Path]::GetFileName($dumpPath)).restore-*.json", [IO.SearchOption]::TopDirectoryOnly)) {
        $proofSeen++
        if ($proofSeen -gt 64) { break }
        try {
            $proofInfo = Get-Item -LiteralPath $proofPath -Force
            if (($proofInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                $proofInfo.Length -lt 2 -or $proofInfo.Length -gt 16384) { continue }
            $proof = Get-Content -Raw -LiteralPath $proofPath | ConvertFrom-Json
            $verified = Convert-UTCField $proof.verified_at
            if ($null -eq $verified) { continue }
            $legacyProof = Test-ExactKeys $proof $legacyProofKeys
            $forwardProof = Test-ExactKeys $proof $forwardProofKeys
            if ((-not $legacyProof -and -not $forwardProof) -or
                $proof.schema -ne 'sentineledr-postgres-restore-attestation-v1' -or
                $proof.dump_file -ne [IO.Path]::GetFileName($dumpPath) -or
                $proof.sha256 -cne [string]$manifest.sha256 -or
                [int]$proof.postgres_major -ne 16 -or
                [int64]$proof.migration_count -ne [int64]$manifest.migration_count -or
                [int64]$proof.migration_max -ne [int64]$manifest.migration_max -or
                $proof.catalog -ne $true -or $proof.restore -ne $true -or
                $proof.audit_projection -ne $true -or $proof.role_matrix -ne $true) { continue }
            if ($forwardProof) {
                if (-not ($proof.forward_migrated -is [bool])) { continue }
                try {
                    $validationCount = [int64]$proof.validation_migration_count
                    $validationMax = [int64]$proof.validation_migration_max
                } catch { continue }
                if ($validationCount -lt 1 -or $validationCount -ne $validationMax -or
                    $validationMax -lt [int64]$manifest.migration_max -or
                    (-not [bool]$proof.forward_migrated -and
                        $validationMax -ne [int64]$manifest.migration_max)) { continue }
            }
            if ($null -eq $latestProof -or $verified -gt $latestProof) { $latestProof = $verified }
        } catch { continue }
    }
    if ($null -ne $latestProof) { $result.restore_verified_at = $latestProof.ToString('yyyy-MM-ddTHH:mm:ssZ') }

    if ($result.age_hours -gt $CriticalBackupAgeHours) { $result.state = 'critical' }
    elseif ($result.age_hours -gt $WarnBackupAgeHours -or $null -eq $latestProof) { $result.state = 'warning' }
    else { $result.state = 'healthy' }
    return [pscustomobject]$result
}

function Get-PostgresStatus([string]$Container) {
    $result = [ordered]@{ state = 'unavailable'; size_bytes = [int64]0; migration_count = [int64]0; migration_max = [int64]0; postgres_major = 0 }
    if ([string]::IsNullOrEmpty($Container)) { return [pscustomobject]$result }
    $sql = "SELECT pg_database_size(current_database())::text||'|'||(SELECT count(*) FROM schema_migrations)::text||'|'||(SELECT COALESCE(max(version),0) FROM schema_migrations)::text||'|'||current_setting('server_version_num');"
    $queryLines = @(& docker exec $Container psql --no-psqlrc --no-password --tuples-only --no-align --quiet `
        --username=$databaseUser --dbname=$database --command=$sql 2>$null)
    $queryExit = $LASTEXITCODE
    $line = $queryLines | Select-Object -First 1
    if ($queryExit -ne 0 -or $line -notmatch '^(\d+)\|(\d+)\|(\d+)\|(\d{6})$') { return [pscustomobject]$result }
    $result.size_bytes = [int64]$Matches[1]
    $result.migration_count = [int64]$Matches[2]
    $result.migration_max = [int64]$Matches[3]
    $result.postgres_major = [int]([int64]$Matches[4] / 10000)
    $result.state = if ($result.postgres_major -eq 16 -and $result.migration_count -ge 1 -and
        $result.migration_count -eq $result.migration_max) { 'healthy' } else { 'critical' }
    return [pscustomobject]$result
}

function Get-InfoValue([string[]]$Lines, [string]$Name) {
    $prefix = "$Name`:"
    $line = $Lines | Where-Object { $_.StartsWith($prefix, [StringComparison]::Ordinal) } | Select-Object -First 1
    if ($null -eq $line) { return '' }
    return $line.Substring($prefix.Length).Trim()
}

function Get-RedisStatus([string]$Container) {
    $result = [ordered]@{ state = 'unavailable'; used_memory_bytes = [int64]0; maxmemory_bytes = [int64]0; usage_percent = 0.0; aof_enabled = $false; aof_rewrite_status = 'unknown' }
    if ([string]::IsNullOrEmpty($Container)) { return [pscustomobject]$result }
    $memory = @(& docker exec $Container redis-cli --user sentineledr-admin --raw INFO memory 2>$null)
    if ($LASTEXITCODE -ne 0 -or $memory.Count -gt 256) { return [pscustomobject]$result }
    $persistence = @(& docker exec $Container redis-cli --user sentineledr-admin --raw INFO persistence 2>$null)
    if ($LASTEXITCODE -ne 0 -or $persistence.Count -gt 256) { return [pscustomobject]$result }
    $usedText = Get-InfoValue $memory 'used_memory'
    $maxText = Get-InfoValue $memory 'maxmemory'
    if ($usedText -notmatch '^\d{1,20}$' -or $maxText -notmatch '^\d{1,20}$') { return [pscustomobject]$result }
    try {
        $result.used_memory_bytes = [int64]$usedText
        $result.maxmemory_bytes = [int64]$maxText
    } catch { return [pscustomobject]$result }
    if ($result.maxmemory_bytes -le 0 -or $result.used_memory_bytes -lt 0) { return [pscustomobject]$result }
    $result.usage_percent = [Math]::Round(100.0 * $result.used_memory_bytes / $result.maxmemory_bytes, 1)
    $result.aof_enabled = (Get-InfoValue $persistence 'aof_enabled') -eq '1'
    $result.aof_rewrite_status = Get-InfoValue $persistence 'aof_last_bgrewrite_status'
    $aofWrite = Get-InfoValue $persistence 'aof_last_write_status'
    $result.state = if (-not $result.aof_enabled -or $result.aof_rewrite_status -ne 'ok' -or $aofWrite -ne 'ok' -or $result.usage_percent -ge 85) {
        'critical'
    } elseif ($result.usage_percent -ge 70) { 'warning' } else { 'healthy' }
    return [pscustomobject]$result
}

if (-not (Test-Path -LiteralPath $composeFile -PathType Leaf)) { Fail 'configuration' }
if ($CriticalBackupAgeHours -le $WarnBackupAgeHours) { Fail 'age-thresholds' }
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail 'docker' }
$ProjectName = Resolve-ComposeProject $ProjectName

$expectedServices = @('api','ingest','installer-renderer','pdf-renderer','postgres','redis','web','worker')
$runningServices = @(& docker compose -p $ProjectName -f $composeFile ps --services --status running 2>$null | Sort-Object -Unique)
if ($LASTEXITCODE -ne 0) { $runningServices = @() }
$missingServices = @($expectedServices | Where-Object { $_ -notin $runningServices })
$postgresContainer = Get-ServiceContainer $ProjectName 'postgres'
$redisContainer = Get-ServiceContainer $ProjectName 'redis'
$monitoringScript = Join-Path $repoRoot 'Get-SentinelEDRMonitoringProfileState.ps1'
$monitoring = if (Test-Path -LiteralPath $monitoringScript -PathType Leaf) {
    try {
        $value = & $monitoringScript -ProjectName $ProjectName -ComposeFile $composeFile
        if ($null -eq $value -or
            -not (Test-ExactKeys $value @('expected','running','state')) -or
            @('disabled','running','abnormal','unavailable') -notcontains [string]$value.state -or
            [int]$value.expected -ne 2 -or [int]$value.running -lt 0 -or [int]$value.running -gt 2) {
            [pscustomobject][ordered]@{ state = 'unavailable'; running = 0; expected = 2 }
        } else { $value }
    } catch {
        [pscustomobject][ordered]@{ state = 'unavailable'; running = 0; expected = 2 }
    }
} else {
    [pscustomobject][ordered]@{ state = 'unavailable'; running = 0; expected = 2 }
}

$backup = Get-BackupStatus
$postgres = Get-PostgresStatus $postgresContainer
$redis = Get-RedisStatus $redisContainer
$serviceState = if ($missingServices.Count -eq 0) { 'healthy' } else { 'critical' }
$storageState = if ($backup.directory_total_bytes -le 0) { 'unavailable' }
    elseif ($backup.directory_free_percent -lt 10) { 'critical' }
    elseif ($backup.directory_free_percent -lt 20) { 'warning' }
    else { 'healthy' }

$states = @($serviceState, $backup.state, $storageState, $postgres.state, $redis.state)
$overall = if ($states -contains 'critical' -or $states -contains 'invalid' -or $states -contains 'missing' -or $states -contains 'unavailable') { 'critical' }
    elseif ($states -contains 'warning' -or $states -contains 'unverified_large') { 'warning' }
    else { 'healthy' }

$status = [ordered]@{
    schema = 'sentineledr-operational-status-v1'
    checked_at = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    overall = $overall
    project = $ProjectName
    services = [ordered]@{ state = $serviceState; running = $runningServices.Count; expected = $expectedServices.Count; missing = @($missingServices) }
    backup = $backup
    backup_storage = [ordered]@{ state = $storageState; total_bytes = $backup.directory_total_bytes; free_bytes = $backup.directory_free_bytes; free_percent = $backup.directory_free_percent }
    postgres = $postgres
    redis = $redis
    boundaries = @('read_only','no_delete','no_restore','no_upload','no_consistency_claim')
}

if ($Json) {
    $status | ConvertTo-Json -Depth 6
    return
}

function Format-Bytes([int64]$Value) {
    if ($Value -ge 1TB) { return ('{0:N1} TiB' -f ($Value / 1TB)) }
    if ($Value -ge 1GB) { return ('{0:N1} GiB' -f ($Value / 1GB)) }
    if ($Value -ge 1MB) { return ('{0:N1} MiB' -f ($Value / 1MB)) }
    if ($Value -ge 1KB) { return ('{0:N1} KiB' -f ($Value / 1KB)) }
    return "$Value B"
}

Write-Output 'SentinelEDR / OPERATIONS READINESS'
Write-Output "OVERALL         $($status.overall.ToUpperInvariant())"
Write-Output "SERVICES        $($status.services.running) / $($status.services.expected)"
Write-Output "MONITORING      $($monitoring.state) | containers $($monitoring.running)/$($monitoring.expected) | optional profile; runtime health not claimed"
Write-Output "LATEST BACKUP   $($backup.state) | $($backup.age_hours) h | $(Format-Bytes $backup.size_bytes)"
$restoreLabel = if ($null -eq $backup.restore_verified_at) { 'no restore attestation' } else { "verified $($backup.restore_verified_at)" }
Write-Output "RESTORE TEST    $restoreLabel"
Write-Output "BACKUP STORAGE  $storageState | free $(Format-Bytes $backup.directory_free_bytes) / $($backup.directory_free_percent)%"
Write-Output "POSTGRESQL      $($postgres.state) | $(Format-Bytes $postgres.size_bytes) | schema $($postgres.migration_count)/$($postgres.migration_max)"
Write-Output "REDIS           $($redis.state) | $(Format-Bytes $redis.used_memory_bytes) / $(Format-Bytes $redis.maxmemory_bytes) | AOF $($redis.aof_rewrite_status)"
Write-Output 'BOUNDARY        read-only; no delete, restore, upload, or cross-system consistency claim'
