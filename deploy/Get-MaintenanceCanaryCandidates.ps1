[CmdletBinding()]
param(
    [string]$ProjectName = 'sentineledr-m4306',
    [ValidatePattern('^[a-z_][a-z0-9_]{0,62}$')]
    [string]$Database = 'sentineledr',
    [ValidatePattern('^[a-z_][a-z0-9_-]{0,62}$')]
    [string]$DatabaseUser = 'sentinel'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR maintenance canary candidate inventory failed: $Category"
}

function Require-SafeText([string]$Value, [int]$MaxBytes, [string]$Category) {
    if ([string]::IsNullOrWhiteSpace($Value) -or [Text.Encoding]::UTF8.GetByteCount($Value) -gt $MaxBytes -or
        $Value -match '[\x00-\x1f\x7f]') { Fail $Category }
}

if ($ProjectName -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$') { Fail 'project-name' }
$readiness = Join-Path $PSScriptRoot 'Test-MaintenanceCanaryReadiness.ps1'
if (-not (Test-Path -LiteralPath $readiness -PathType Leaf)) { Fail 'readiness-script' }
& $readiness -ProjectName $ProjectName | Out-Null

$compose = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'docker-compose.yml'))
$containerLines = @(& docker compose -p $ProjectName -f $compose ps -q postgres 2>$null)
if ($LASTEXITCODE -ne 0 -or $containerLines.Count -ne 1) { Fail 'postgres-container' }
$postgres = ([string]$containerLines[0]).Trim()
if ($postgres -notmatch '^[0-9a-f]{64}$') { Fail 'postgres-container' }

$sql = @"
BEGIN READ ONLY;
SELECT a.id::text,s.id::text,a.org_id::text,s.hostname,a.status::text,
       COALESCE(a.version,'unknown'),
       COALESCE((SELECT r.architecture FROM agent_upgrade_jobs j
                 JOIN agent_releases r ON r.id=j.release_id
                 WHERE j.agent_id=a.id AND j.status='succeeded' AND j.target_version=a.version
                 ORDER BY j.completed_at DESC,j.id DESC LIMIT 1),'unknown'),
       s.status::text,
       CASE WHEN s.deleted_at IS NULL THEN 'active' ELSE 'deleted' END,
       COALESCE(to_char(a.last_heartbeat AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),'never'),
       CASE WHEN a.version='wsl-success-20260827a' THEN '1' ELSE '0' END
FROM agents a JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id
WHERE a.revoked_at IS NULL AND s.deleted_at IS NULL
  AND a.status IN ('online','offline','degraded')
ORDER BY CASE WHEN a.version='wsl-success-20260827a' THEN 0 ELSE 1 END,s.hostname,a.id;
COMMIT;
"@
$lines = @(& docker exec $postgres psql --no-psqlrc --no-password --quiet --tuples-only --no-align `
    --field-separator='|' --username=$DatabaseUser --dbname=$Database --command=$sql 2>$null |
    Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
if ($LASTEXITCODE -ne 0 -or $lines.Count -lt 1 -or $lines.Count -gt 16) { Fail 'candidate-query' }

$uuidPattern = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
$candidates = @()
foreach ($line in $lines) {
    $fields = @(([string]$line).Split('|'))
    if ($fields.Count -ne 11) { Fail 'candidate-shape' }
    foreach ($index in @(0,1,2)) {
        if ($fields[$index] -notmatch $uuidPattern) { Fail 'candidate-identity' }
    }
    Require-SafeText $fields[3] 253 'candidate-hostname'
    if ($fields[4] -notin @('online','offline','degraded')) { Fail 'candidate-agent-status' }
    Require-SafeText $fields[5] 128 'candidate-version'
    if ($fields[6] -notin @('amd64','arm64','unknown')) { Fail 'candidate-architecture' }
    if ($fields[7] -notin @('online','offline','degraded','enrolling')) { Fail 'candidate-server-status' }
    if ($fields[8] -ne 'active') { Fail 'candidate-server-lifecycle' }
    if ($fields[9] -ne 'never' -and $fields[9] -notmatch '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$') {
        Fail 'candidate-heartbeat'
    }
    if ($fields[10] -notin @('0','1')) { Fail 'candidate-history-marker' }
    $candidates += [pscustomobject]@{
        AgentID = $fields[0]
        ServerID = $fields[1]
        OrgID = $fields[2]
        Hostname = $fields[3]
        AgentStatus = $fields[4]
        Version = $fields[5]
        Architecture = $fields[6]
        ServerStatus = $fields[7]
        LastHeartbeatUTC = $fields[9]
        HistoricalWSLMatch = $fields[10]
    }
}

$matches = @($candidates | Where-Object {
    $_.HistoricalWSLMatch -eq '1' -and $_.Hostname -eq 'localhost' -and $_.Architecture -eq 'amd64'
})
if ($matches.Count -gt 1) { Fail 'ambiguous-wsl-history' }

Write-Output 'MAINTENANCE_CANARY_CANDIDATES_OK'
Write-Output "CANDIDATE_COUNT=$($candidates.Count)"
for ($index = 0; $index -lt $candidates.Count; $index++) {
    $candidate = $candidates[$index]
    Write-Output ("CANDIDATE={0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|history_wsl_match={9}" -f `
        ($index + 1),$candidate.AgentID,$candidate.ServerID,$candidate.OrgID,$candidate.Hostname,
        $candidate.AgentStatus,$candidate.Version,$candidate.Architecture,$candidate.LastHeartbeatUTC,
        $candidate.HistoricalWSLMatch)
}
Write-Output "HISTORICAL_WSL_MATCHES=$($matches.Count)"
if ($matches.Count -eq 1) { Write-Output "PROPOSED_AGENT_ID=$($matches[0].AgentID)" }
Write-Output 'TARGET_SELECTION=required'
Write-Output 'CANARY_ACTIONS_EXECUTED=0'
