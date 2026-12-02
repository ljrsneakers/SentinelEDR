[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$DumpPath,
    [string]$ManifestPath,
    [string]$MigrationImage,
    [switch]$KeepOnFailure
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR PostgreSQL restore rehearsal failed: $Category"
}

function New-Secret {
    $bytes = [byte[]]::new(36)
    [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Invoke-DockerQuiet([string[]]$Arguments, [string]$Category) {
    & docker @Arguments 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail $Category }
}

$dump = [IO.Path]::GetFullPath($DumpPath)
if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
    $manifestFile = [IO.Path]::ChangeExtension($dump, '.json')
} else {
    $manifestFile = [IO.Path]::GetFullPath($ManifestPath)
}
foreach ($path in @($dump, $manifestFile)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Fail 'artifact-missing' }
    $info = Get-Item -LiteralPath $path -Force
    if ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) { Fail 'artifact-reparse-point' }
}
$manifestInfo = Get-Item -LiteralPath $manifestFile -Force
if ($manifestInfo.Length -lt 2 -or $manifestInfo.Length -gt 16384) { Fail 'manifest-size' }
try { $manifest = Get-Content -Raw -LiteralPath $manifestFile | ConvertFrom-Json } catch { Fail 'manifest-json' }
$actualKeys = @($manifest.PSObject.Properties.Name | Sort-Object)
$expectedKeys = @('created_at','database','dump_file','migration_count','migration_max','postgres_major','schema','sha256','size') | Sort-Object
if (Compare-Object $expectedKeys $actualKeys) { Fail 'manifest-shape' }
if ($manifest.schema -ne 'sentineledr-postgres-backup-v1' -or
    $manifest.database -notmatch '^[a-z_][a-z0-9_]{0,62}$' -or
    $manifest.dump_file -ne [IO.Path]::GetFileName($dump) -or
    $manifest.sha256 -notmatch '^[0-9a-f]{64}$' -or
    [int64]$manifest.size -lt 1 -or [int]$manifest.postgres_major -ne 16 -or
    [int64]$manifest.migration_count -lt 1 -or
    [int64]$manifest.migration_count -ne [int64]$manifest.migration_max) { Fail 'manifest-values' }
$dumpInfo = Get-Item -LiteralPath $dump -Force
$actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $dump).Hash.ToLowerInvariant()
if ($dumpInfo.Length -ne [int64]$manifest.size -or $actualHash -cne [string]$manifest.sha256) { Fail 'artifact-integrity' }
Write-Output 'STAGE=artifact-verified'

$backupDir = [IO.Path]::GetDirectoryName($dump)
$mountDir = $backupDir -replace '\\', '/'
$dumpName = [IO.Path]::GetFileName($dump)
Invoke-DockerQuiet @('run','--rm','-v',"${mountDir}:/backup:ro",'postgres:16.14-alpine',
    'pg_restore','--list',"/backup/$dumpName") 'dump-catalog'

$id = [Guid]::NewGuid().ToString('N').Substring(0, 12)
$network = "sedr-restore-$id"
$target = "sedr-restore-pg-$id"
$ownerPassword = New-Secret
$rolePasswords = @{}
foreach ($name in @('MIGRATOR','INGEST','API','WORKER','ADMIN','REPLAY','RETIRE')) { $rolePasswords[$name] = New-Secret }
$envFile = Join-Path ([IO.Path]::GetTempPath()) "sedr-restore-$id.env"
$migrationEnvFile = Join-Path ([IO.Path]::GetTempPath()) "sedr-restore-migrate-$id.env"
$targetEnvFile = Join-Path ([IO.Path]::GetTempPath()) "sedr-restore-target-$id.env"
$rolesDir = ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'postgres'))) -replace '\\', '/'
$attestationStamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$attestationFile = "$dump.restore-$attestationStamp-$id.json"
$attestationTemp = "$attestationFile.tmp"
$succeeded = $false

try {
    $envLines = @(
        "PGHOST=$target", 'PGPORT=5432', "PGDATABASE=$($manifest.database)", 'PGUSER=sentinel', "PGPASSWORD=$ownerPassword",
        "POSTGRES_MIGRATOR_PASSWORD=$($rolePasswords.MIGRATOR)", "POSTGRES_INGEST_PASSWORD=$($rolePasswords.INGEST)",
        "POSTGRES_API_PASSWORD=$($rolePasswords.API)", "POSTGRES_WORKER_PASSWORD=$($rolePasswords.WORKER)",
        "POSTGRES_ADMIN_PASSWORD=$($rolePasswords.ADMIN)", "POSTGRES_REPLAY_PASSWORD=$($rolePasswords.REPLAY)",
        "POSTGRES_RETIRE_PASSWORD=$($rolePasswords.RETIRE)",
        'POSTGRES_MIGRATOR_ACTIVE_SLOT=a', 'POSTGRES_INGEST_ACTIVE_SLOT=a', 'POSTGRES_API_ACTIVE_SLOT=a',
        'POSTGRES_WORKER_ACTIVE_SLOT=a', 'POSTGRES_ADMIN_ACTIVE_SLOT=a', 'POSTGRES_REPLAY_ACTIVE_SLOT=a',
        'POSTGRES_RETIRE_ACTIVE_SLOT=a', 'POSTGRES_ADOPT_EXISTING_OWNER=0', 'POSTGRES_FINALIZE_LEGACY_LOGINS=0'
    )
    [IO.File]::WriteAllLines($envFile, $envLines, [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllLines($migrationEnvFile, @(
        "DATABASE_URL=postgres://sentineledr-migrate-a:$($rolePasswords.MIGRATOR)@${target}:5432/$($manifest.database)?sslmode=disable",
        'POSTGRES_ALLOW_PLAINTEXT=1'
    ), [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllLines($targetEnvFile, @(
        "POSTGRES_DB=$($manifest.database)",
        'POSTGRES_USER=sentinel',
        "POSTGRES_PASSWORD=$ownerPassword"
    ), [Text.UTF8Encoding]::new($false))

    Invoke-DockerQuiet @('network','create','--internal',$network) 'network-create'
    $containerID = (& docker run -d --name $target --network $network --env-file $targetEnvFile `
        'postgres:16.14-alpine' 2>$null | Select-Object -First 1)
    if ($LASTEXITCODE -ne 0 -or $containerID -notmatch '^[0-9a-f]{64}$') { Fail 'target-start' }

    $ready = $false
    # Docker Desktop 在慢盘或并行 I/O 下，initdb + 最终服务切换可能明显超过一分钟。
    # 仍以五分钟硬上限失败关闭，不无限等待。
    $deadline = [DateTime]::UtcNow.AddSeconds(300)
    do {
        # docker-entrypoint.sh 会先启动临时 PostgreSQL 完成初始化；仅检查
        # pg_isready 会与随后的停机/最终 exec postgres 竞态。
        & docker exec $target sh -c '[ "$(cat /proc/1/comm)" = postgres ]' 2>$null | Out-Null
        $finalServer = $LASTEXITCODE -eq 0
        & docker exec $target pg_isready --username=sentinel --dbname=$($manifest.database) 2>$null | Out-Null
        if ($finalServer -and $LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    if (-not $ready) { Fail 'target-not-ready' }

    Write-Output 'STAGE=role-bootstrap'
    Invoke-DockerQuiet @('run','--rm','--network',$network,'--env-file',$envFile,
        '-v',"${rolesDir}:/roles:ro",'postgres:16.14-alpine','timeout','-s','KILL','120',
        'sh','/roles/roles.sh') 'role-bootstrap'
    Write-Output 'STAGE=restore'
    Invoke-DockerQuiet @('run','--rm','--network',$network,'--env-file',$envFile,
        '-v',"${mountDir}:/backup:ro",'postgres:16.14-alpine','timeout','-s','KILL','900',
        'pg_restore','--exit-on-error','--single-transaction','--no-password',
        '--host',$target,'--username','sentinel','--dbname',[string]$manifest.database,"/backup/$dumpName") 'pg-restore'

    Write-Output 'STAGE=validate'
    $ledger = (& docker exec $target psql --no-psqlrc --no-password `
        --username=sentinel --dbname=$($manifest.database) --tuples-only --no-align --quiet `
        --command="SELECT count(*)::text||'|'||COALESCE(max(version),0)::text FROM schema_migrations;" 2>$null | Select-Object -First 1)
    if ($LASTEXITCODE -ne 0 -or $ledger -ne "$($manifest.migration_count)|$($manifest.migration_max)") { Fail 'migration-ledger' }
    $auditShape = (& docker exec $target psql --no-psqlrc --no-password `
        --username=sentinel --dbname=$($manifest.database) --tuples-only --no-align --quiet `
        --command="SELECT count(*) FROM information_schema.columns WHERE table_schema='public' AND table_name='api_audit_activity';" 2>$null | Select-Object -First 1)
    if ($LASTEXITCODE -ne 0 -or [int]$auditShape -lt 50) { Fail 'audit-projection' }

    $validatedLedger = $ledger
    if (-not [string]::IsNullOrWhiteSpace($MigrationImage)) {
        Write-Output 'STAGE=forward-migrate'
        $migrationOutput = @(& docker run --rm --network $network --env-file $migrationEnvFile `
            $MigrationImage 2>&1)
        $migrationExit = $LASTEXITCODE
        if ($migrationExit -ne 0) {
            $migrationText = [string]::Join("`n", @($migrationOutput | ForEach-Object { [string]$_ }))
            if ($migrationText -match 'must be owner|42501|permission denied') { Fail 'forward-migrate-privilege' }
            if ($migrationText -match 'password authentication failed|28P01') { Fail 'forward-migrate-auth' }
            if ($migrationText -match 'already exists|42P07|42710') { Fail 'forward-migrate-conflict' }
            if ($migrationText -match 'connect|connection|no such host|timeout') { Fail 'forward-migrate-connect' }
            Fail 'forward-migrate'
        }
        $migrationOutput = $null
        $validatedLedger = (& docker exec $target psql --no-psqlrc --no-password `
            --username=sentinel --dbname=$($manifest.database) --tuples-only --no-align --quiet `
            --command="SELECT count(*)::text||'|'||COALESCE(max(version),0)::text FROM schema_migrations;" 2>$null | Select-Object -First 1)
        if ($LASTEXITCODE -ne 0 -or $validatedLedger -notmatch '^(\d+)\|\1$') { Fail 'forward-migration-ledger' }
    }

    Write-Output 'STAGE=role-matrix'
    Invoke-DockerQuiet @('run','--rm','--network',$network,'--env-file',$envFile,
        '-v',"${rolesDir}:/roles:ro",'postgres:16.14-alpine','timeout','-s','KILL','240',
        'sh','/roles/roles_test.sh') 'role-matrix'

    $attestation = [ordered]@{
        schema = 'sentineledr-postgres-restore-attestation-v1'
        verified_at = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        dump_file = $dumpName
        sha256 = $actualHash
        postgres_major = 16
        migration_count = [int64]$manifest.migration_count
        migration_max = [int64]$manifest.migration_max
        validation_migration_count = [int64]($validatedLedger -split '\|')[0]
        validation_migration_max = [int64]($validatedLedger -split '\|')[1]
        forward_migrated = -not [string]::IsNullOrWhiteSpace($MigrationImage)
        catalog = $true
        restore = $true
        audit_projection = $true
        role_matrix = $true
    }
    $attestationJSON = ($attestation | ConvertTo-Json -Compress) + "`n"
    [IO.File]::WriteAllText($attestationTemp, $attestationJSON, [Text.UTF8Encoding]::new($false))
    $attestationStream = [IO.File]::Open($attestationTemp, [IO.FileMode]::Open,
        [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try { $attestationStream.Flush($true) } finally { $attestationStream.Dispose() }
    if (Test-Path -LiteralPath $attestationFile) { Fail 'attestation-collision' }
    [IO.File]::Move($attestationTemp, $attestationFile)

    $succeeded = $true
    Write-Output 'POSTGRES_RESTORE_REHEARSAL_OK'
    Write-Output "RESTORED_SCHEMA=$ledger"
    Write-Output "VALIDATED_SCHEMA=$validatedLedger"
    Write-Output "SHA256=$actualHash"
    Write-Output "ATTESTATION=$attestationFile"
}
finally {
    if ((Test-Path -LiteralPath $envFile -PathType Leaf)) { Remove-Item -LiteralPath $envFile -Force }
    if ((Test-Path -LiteralPath $migrationEnvFile -PathType Leaf)) { Remove-Item -LiteralPath $migrationEnvFile -Force }
    if ((Test-Path -LiteralPath $targetEnvFile -PathType Leaf)) { Remove-Item -LiteralPath $targetEnvFile -Force }
    if ((Test-Path -LiteralPath $attestationTemp -PathType Leaf)) { Remove-Item -LiteralPath $attestationTemp -Force }
    if ($succeeded -or -not $KeepOnFailure) {
        & docker rm -f $target 2>$null | Out-Null
        & docker network rm $network 2>$null | Out-Null
    } else {
        Write-Warning "Restore rehearsal retained for inspection: $target on $network"
    }
    $ownerPassword = $null
    $rolePasswords.Clear()
}
