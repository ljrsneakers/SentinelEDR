[CmdletBinding()]
param(
    [string]$ProjectName = '',
    [ValidatePattern('^[a-z_][a-z0-9_]{0,62}$')]
    [string]$Database = 'sentineledr',
    [ValidatePattern('^[a-z_][a-z0-9_-]{0,62}$')]
    [string]$DatabaseUser = 'sentinel',
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'backups')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR PostgreSQL backup failed: $Category"
}

function Invoke-DockerQuiet([string[]]$Arguments, [string]$Category) {
    & docker @Arguments 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail $Category }
}

function Resolve-ComposeProject([string]$Requested, [string]$ComposeFile) {
    if (-not [string]::IsNullOrWhiteSpace($Requested)) {
        if ($Requested -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$') { Fail 'project-name' }
        return $Requested
    }
    $raw = (& docker compose ls --format json 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0 -or [Text.Encoding]::UTF8.GetByteCount($raw) -gt 262144) { Fail 'project-resolution' }
    try { $projects = $raw | ConvertFrom-Json } catch { Fail 'project-resolution' }
    $pathComparison = if ([IO.Path]::DirectorySeparatorChar -eq '\') {
        [StringComparison]::OrdinalIgnoreCase
    } else {
        [StringComparison]::Ordinal
    }
    $projectMatches = @()
    foreach ($project in $projects) {
        if ([string]$project.Name -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$') { continue }
        foreach ($path in ([string]$project.ConfigFiles -split ',')) {
            if ([string]::IsNullOrWhiteSpace($path)) { continue }
            try { $candidate = [IO.Path]::GetFullPath($path.Trim()) } catch { continue }
            if ([string]::Equals($candidate, $ComposeFile, $pathComparison)) {
                $projectMatches += [string]$project.Name
                break
            }
        }
    }
    $projectMatches = @($projectMatches | Sort-Object -Unique)
    if ($projectMatches.Count -ne 1) { Fail 'project-resolution' }
    return $projectMatches[0]
}

$compose = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'docker-compose.yml'))
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (-not (Test-Path -LiteralPath $compose -PathType Leaf)) { Fail 'configuration' }
$ProjectName = Resolve-ComposeProject $ProjectName $compose
if (-not (Test-Path -LiteralPath $output)) {
    New-Item -ItemType Directory -Path $output | Out-Null
}
$outputInfo = Get-Item -LiteralPath $output -Force
if (-not $outputInfo.PSIsContainer -or ($outputInfo.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    Fail 'backup-directory'
}

$containerLines = @(& docker compose -p $ProjectName -f $compose ps -q postgres 2>$null)
if ($LASTEXITCODE -ne 0 -or $containerLines.Count -ne 1) { Fail 'postgres-container' }
$container = ([string]$containerLines[0]).Trim()
if ($container -notmatch '^[0-9a-f]{64}$') { Fail 'postgres-container' }
$running = (& docker inspect --format '{{.State.Running}}' $container 2>$null | Select-Object -First 1)
if ($LASTEXITCODE -ne 0 -or $running -ne 'true') { Fail 'postgres-not-running' }

$stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$suffix = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$baseName = "sentineledr-pg-$stamp-$suffix"
$finalDump = Join-Path $output "$baseName.dump"
$finalManifest = Join-Path $output "$baseName.json"
$tempDump = Join-Path $output ".$baseName.dump.tmp"
$tempManifest = Join-Path $output ".$baseName.json.tmp"
$remoteDump = "/tmp/$baseName.dump.tmp"

try {
    Invoke-DockerQuiet @('exec', $container, 'sh', '-c',
        'umask 077; exec pg_dump --format=custom --compress=6 --no-password --file="$1" --username="$2" --dbname="$3"',
        'backup', $remoteDump, $DatabaseUser, $Database) 'pg-dump'
    Invoke-DockerQuiet @('exec', $container, 'pg_restore', '--list', $remoteDump) 'dump-catalog'

    $migration = (& docker exec $container psql --no-psqlrc --no-password --tuples-only --no-align --quiet `
        --username=$DatabaseUser --dbname=$Database `
        --command="SELECT count(*)::text||'|'||COALESCE(max(version),0)::text FROM schema_migrations;" 2>$null | Select-Object -First 1)
    if ($LASTEXITCODE -ne 0 -or $migration -notmatch '^(\d+)\|(\d+)$') { Fail 'migration-ledger' }
    $migrationCount = [int64]$Matches[1]
    $migrationMax = [int64]$Matches[2]
    if ($migrationCount -lt 1 -or $migrationCount -ne $migrationMax) { Fail 'migration-ledger' }

    $versionNumber = (& docker exec $container psql --no-psqlrc --no-password --tuples-only --no-align --quiet `
        --username=$DatabaseUser --dbname=$Database --command='SHOW server_version_num;' 2>$null | Select-Object -First 1)
    if ($LASTEXITCODE -ne 0 -or $versionNumber -notmatch '^\d{6}$') { Fail 'postgres-version' }
    $postgresMajor = [int]([int64]$versionNumber / 10000)
    if ($postgresMajor -ne 16) { Fail 'postgres-major' }

    Invoke-DockerQuiet @('cp', "${container}:$remoteDump", $tempDump) 'copy-out'
    $dumpInfo = Get-Item -LiteralPath $tempDump -Force
    if ($dumpInfo.Length -lt 1) { Fail 'empty-dump' }
    $sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $tempDump).Hash.ToLowerInvariant()
    if ($sha256 -notmatch '^[0-9a-f]{64}$') { Fail 'digest' }

    $manifest = [ordered]@{
        schema = 'sentineledr-postgres-backup-v1'
        created_at = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        database = $Database
        postgres_major = $postgresMajor
        migration_count = $migrationCount
        migration_max = $migrationMax
        dump_file = [IO.Path]::GetFileName($finalDump)
        size = [int64]$dumpInfo.Length
        sha256 = $sha256
    }
    $json = ($manifest | ConvertTo-Json -Compress) + "`n"
    [IO.File]::WriteAllText($tempManifest, $json, [Text.UTF8Encoding]::new($false))

    foreach ($path in @($tempDump, $tempManifest)) {
        $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try { $stream.Flush($true) } finally { $stream.Dispose() }
    }
    if ((Test-Path -LiteralPath $finalDump) -or (Test-Path -LiteralPath $finalManifest)) { Fail 'collision' }
    [IO.File]::Move($tempDump, $finalDump)
    [IO.File]::Move($tempManifest, $finalManifest)

    Write-Output "POSTGRES_BACKUP_OK"
    Write-Output "DUMP=$finalDump"
    Write-Output "MANIFEST=$finalManifest"
    Write-Output "SHA256=$sha256"
}
finally {
    & docker exec $container rm -f -- $remoteDump 2>$null | Out-Null
    foreach ($path in @($tempDump, $tempManifest)) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force }
    }
}
