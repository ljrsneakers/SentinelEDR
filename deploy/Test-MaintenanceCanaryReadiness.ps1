[CmdletBinding()]
param(
    [string]$ProjectName = '',
    [ValidatePattern('^[A-Za-z0-9._-]{1,64}$')]
    [string]$DistroName = 'Ubuntu',
    [ValidatePattern('^[a-z_][a-z0-9_]{0,62}$')]
    [string]$Database = 'sentineledr',
    [ValidatePattern('^[a-z_][a-z0-9_-]{0,62}$')]
    [string]$DatabaseUser = 'sentinel'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR maintenance canary readiness failed: $Category"
}

function Resolve-ComposeProject([string]$Requested, [string]$ComposeFile) {
    if (-not [string]::IsNullOrWhiteSpace($Requested)) {
        if ($Requested -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$') { Fail 'project-name' }
        return $Requested
    }

    $raw = (& docker compose ls --format json 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0 -or [Text.Encoding]::UTF8.GetByteCount($raw) -gt 262144) {
        Fail 'project-resolution'
    }
    try { $projects = @($raw | ConvertFrom-Json) } catch { Fail 'project-resolution' }
    $comparison = if ([IO.Path]::DirectorySeparatorChar -eq '\') {
        [StringComparison]::OrdinalIgnoreCase
    } else {
        [StringComparison]::Ordinal
    }
    $matches = @()
    foreach ($project in $projects) {
        if ([string]$project.Name -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$') { continue }
        foreach ($path in ([string]$project.ConfigFiles -split ',')) {
            if ([string]::IsNullOrWhiteSpace($path)) { continue }
            try { $candidate = [IO.Path]::GetFullPath($path.Trim()) } catch { continue }
            if ([string]::Equals($candidate, $ComposeFile, $comparison)) {
                $matches += [string]$project.Name
                break
            }
        }
    }
    $matches = @($matches | Sort-Object -Unique)
    if ($matches.Count -ne 1) { Fail 'project-resolution' }
    return $matches[0]
}

function Resolve-DockerHostPath([string]$Source) {
    if ($Source -match '^/run/desktop/mnt/host/([A-Za-z])/(.*)$') {
        $drive = $Matches[1].ToUpperInvariant()
        $tail = $Matches[2] -replace '/', '\'
        return [IO.Path]::GetFullPath("${drive}:\$tail")
    }
    try { return [IO.Path]::GetFullPath($Source) } catch { Fail 'mount-source' }
}

function Get-ServiceContainer([string]$Service, [string]$Project, [string]$ComposeFile) {
    $lines = @(& docker compose -p $Project -f $ComposeFile ps -q $Service 2>$null)
    if ($LASTEXITCODE -ne 0 -or $lines.Count -ne 1) { Fail "service-$Service" }
    $id = ([string]$lines[0]).Trim()
    if ($id -notmatch '^[0-9a-f]{64}$') { Fail "service-$Service" }
    return $id
}

function Get-ContainerInspect([string]$ContainerID, [string]$Category) {
    $raw = (& docker inspect $ContainerID 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0 -or [Text.Encoding]::UTF8.GetByteCount($raw) -gt 1048576) { Fail $Category }
    try { $items = @($raw | ConvertFrom-Json -Depth 16) } catch { Fail $Category }
    if ($items.Count -ne 1) { Fail $Category }
    return $items[0]
}

function Require-BindMount(
    [object]$Inspect,
    [string]$Destination,
    [string]$ExpectedSource,
    [string]$Category
) {
    $mounts = @($Inspect.Mounts | Where-Object { [string]$_.Destination -eq $Destination })
    if ($mounts.Count -ne 1 -or [string]$mounts[0].Type -ne 'bind') { Fail $Category }
    $actual = Resolve-DockerHostPath ([string]$mounts[0].Source)
    $comparison = if ([IO.Path]::DirectorySeparatorChar -eq '\') {
        [StringComparison]::OrdinalIgnoreCase
    } else {
        [StringComparison]::Ordinal
    }
    if (-not [string]::Equals($actual, $ExpectedSource, $comparison)) { Fail $Category }
}

function Get-HTTPStatus([string]$URL, [switch]$InsecureTLS) {
    $arguments = @('-sS', '--max-time', '5', '-o', 'NUL', '-w', '%{http_code}')
    if ($InsecureTLS) { $arguments += '-k' }
    $arguments += $URL
    $status = (& curl.exe @arguments 2>$null | Select-Object -First 1)
    if ($LASTEXITCODE -ne 0 -or [string]$status -notmatch '^\d{3}$') { return '000' }
    return [string]$status
}

$compose = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'docker-compose.yml'))
$catalog = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'agent-releases'))
$publicKey = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'release-keys\release-signing.pub'))
if (-not (Test-Path -LiteralPath $compose -PathType Leaf)) { Fail 'configuration' }
$ProjectName = Resolve-ComposeProject $ProjectName $compose

$catalogInfo = Get-Item -LiteralPath $catalog -Force -ErrorAction SilentlyContinue
if ($null -eq $catalogInfo -or -not $catalogInfo.PSIsContainer -or
    ($catalogInfo.Attributes -band [IO.FileAttributes]::ReparsePoint)) { Fail 'release-catalog' }
$keyInfo = Get-Item -LiteralPath $publicKey -Force -ErrorAction SilentlyContinue
if ($null -eq $keyInfo -or $keyInfo.PSIsContainer -or
    ($keyInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $keyInfo.Length -lt 1 -or $keyInfo.Length -gt 4096) { Fail 'release-public-key' }

$requiredServices = @(
    'postgres', 'redis', 'api', 'ingest', 'worker', 'web', 'pdf-renderer', 'installer-renderer'
)
$serviceIDs = @{}
$serviceInspects = @{}
foreach ($service in $requiredServices) {
    $id = Get-ServiceContainer $service $ProjectName $compose
    if ($serviceIDs.Values -contains $id) { Fail 'service-identity-collision' }
    $inspect = Get-ContainerInspect $id "inspect-$service"
    if (-not [bool]$inspect.State.Running -or [int64]$inspect.RestartCount -ne 0) {
        Fail "service-state-$service"
    }
    $healthProperty = $inspect.State.PSObject.Properties['Health']
    if ($null -ne $healthProperty -and $null -ne $healthProperty.Value -and
        [string]$healthProperty.Value.Status -ne 'healthy') { Fail "service-health-$service" }
    $serviceIDs[$service] = $id
    $serviceInspects[$service] = $inspect
}

Require-BindMount $serviceInspects['api'] '/releases' $catalog 'api-release-catalog-mount'
Require-BindMount $serviceInspects['ingest'] '/releases' $catalog 'ingest-release-catalog-mount'
Require-BindMount $serviceInspects['api'] '/release-key/release-signing.pub' $publicKey 'api-release-key-mount'

$wslRaw = ((& wsl.exe --list --verbose 2>$null) -join "`n") -replace "`0", ''
if ($LASTEXITCODE -ne 0 -or [Text.Encoding]::UTF8.GetByteCount($wslRaw) -gt 65536) { Fail 'wsl-state' }
$escapedDistro = [Regex]::Escape($DistroName)
$distroLines = @($wslRaw -split "`r?`n" | Where-Object { $_ -match "^\s*\*?\s*$escapedDistro\s+" })
if ($distroLines.Count -ne 1 -or $distroLines[0] -notmatch "^\s*\*?\s*$escapedDistro\s+Stopped\s+\d+\s*$") {
    Fail 'canary-distro-not-stopped'
}

$postgres = $serviceIDs['postgres']
$sql = @"
BEGIN READ ONLY;
SELECT
  (SELECT count(*) FROM schema_migrations)::text || '|' ||
  (SELECT COALESCE(max(version),0) FROM schema_migrations)::text || '|' ||
  (SELECT count(*) FROM agent_maintenance_releases)::text || '|' ||
  (SELECT count(*) FROM agent_maintenance_upgrade_jobs)::text || '|' ||
  (SELECT count(*) FROM agent_upgrade_jobs WHERE status IN ('pending','delivered','staged'))::text || '|' ||
  (SELECT count(*) FROM agent_config_jobs WHERE status IN ('pending','delivered','staged'))::text || '|' ||
  (SELECT count(*) FROM agent_maintenance_upgrade_jobs
     WHERE status IN ('pending','delivered','staged','activated','execution_unknown'))::text || '|' ||
  (SELECT count(*) FROM agent_maintenance_upgrade_jobs WHERE status='execution_unknown')::text || '|' ||
  (SELECT count(*) FROM agents a JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id
     WHERE a.revoked_at IS NULL AND s.deleted_at IS NULL
       AND a.status IN ('online','offline','degraded'))::text;
COMMIT;
"@
$ledger = (& docker exec $postgres psql --no-psqlrc --no-password --quiet --tuples-only --no-align `
    --username=$DatabaseUser --dbname=$Database --command=$sql 2>$null |
    Where-Object { [string]$_ -match '^\d+(\|\d+){8}$' } | Select-Object -First 1)
if ($LASTEXITCODE -ne 0 -or [string]$ledger -notmatch '^\d+(\|\d+){8}$') { Fail 'database-readiness' }
$values = @(([string]$ledger).Split('|') | ForEach-Object { [int64]$_ })
if ($values[0] -ne 101 -or $values[1] -ne 101) { Fail 'schema-not-101' }
if ($values[2] -ne 0 -or $values[3] -ne 0) { Fail 'maintenance-ledger-not-empty' }
if ($values[4] -ne 0 -or $values[5] -ne 0 -or $values[6] -ne 0) { Fail 'control-track-busy' }
if ($values[7] -ne 0) { Fail 'execution-unknown-blocker' }
if ($values[8] -lt 1) { Fail 'no-eligible-agent' }

$maintenanceManifests = 0
foreach ($manifestFile in @(Get-ChildItem -LiteralPath $catalog -File -Filter '*.json')) {
    if ($manifestFile.Length -lt 1 -or $manifestFile.Length -gt 16384 -or
        ($manifestFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
    $raw = Get-Content -Raw -LiteralPath $manifestFile.FullName
    if ([Text.Encoding]::UTF8.GetByteCount($raw) -gt 16384) { continue }
    try { $manifest = $raw | ConvertFrom-Json } catch { continue }
    $schemaProperty = $manifest.PSObject.Properties['schema']
    $toolProperty = $manifest.PSObject.Properties['tool']
    if ($null -ne $schemaProperty -and $null -ne $toolProperty -and
        [string]$schemaProperty.Value -eq 'sentineledr-agent-maintenance-release-v1' -and
        [string]$toolProperty.Value -eq 'quarantinekeyctl') {
        $maintenanceManifests++
    }
}

$apiHealth = Get-HTTPStatus 'http://127.0.0.1:8081/healthz'
$ingestHealth = Get-HTTPStatus 'https://127.0.0.1:8443/healthz' -InsecureTLS
$anonymousReleases = Get-HTTPStatus 'http://127.0.0.1:8081/api/v1/agent-maintenance-releases'
$anonymousJobs = Get-HTTPStatus 'http://127.0.0.1:8081/api/v1/agent-maintenance-upgrades'
if ($apiHealth -ne '200' -or $ingestHealth -ne '200') { Fail 'health-endpoint' }
if ($anonymousReleases -ne '401' -or $anonymousJobs -ne '401') { Fail 'anonymous-auth-boundary' }

Write-Output 'MAINTENANCE_CANARY_READINESS_OK'
Write-Output 'RUNTIME_READINESS=ready'
Write-Output 'CANARY_AUTHORIZATION=required'
Write-Output 'CANARY_ACTIONS_EXECUTED=0'
Write-Output "SCHEMA=$($values[0])|$($values[1])"
Write-Output "CONTROL_TRACKS_ACTIVE=$($values[4])|$($values[5])|$($values[6])"
Write-Output "EXECUTION_UNKNOWN=$($values[7])"
Write-Output "ELIGIBLE_AGENTS=$($values[8])"
Write-Output "MAINTENANCE_CATALOG_MANIFESTS=$maintenanceManifests"
Write-Output "DISTRO_STATE=$DistroName|Stopped"
Write-Output 'NEXT_GATE=explicit-single-agent-canary-approval'
