[CmdletBinding()]
param([string]$ProjectName = 'sentineledr-m4306')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR maintenance canary candidate contract failed: $Category"
}

$scriptPath = Join-Path $PSScriptRoot 'Get-MaintenanceCanaryCandidates.ps1'
if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) { Fail 'script-missing' }
$source = Get-Content -Raw -LiteralPath $scriptPath
$required = @(
    'BEGIN READ ONLY;',
    "a.revoked_at IS NULL AND s.deleted_at IS NULL",
    "a.status IN ('online','offline','degraded')",
    'HistoricalWSLMatch',
    'TARGET_SELECTION=required',
    'CANARY_ACTIONS_EXECUTED=0'
)
foreach ($needle in $required) {
    if (-not $source.Contains($needle, [StringComparison]::Ordinal)) { Fail 'required-boundary' }
}
$forbidden = @(
    '(?im)docker\s+compose[^\r\n]*\s(up|run|start|restart|stop|down|rm)\b',
    '(?im)docker\s+(start|restart|stop|rm|kill|update|cp)\b',
    '(?im)wsl(?:\.exe)?[^\r\n]*(--distribution|-d\s|--exec|-e\s)',
    '(?im)curl(?:\.exe)?[^\r\n]*(--request|-X)\s*(POST|PUT|PATCH|DELETE)',
    '(?im)^\s*(INSERT|UPDATE|DELETE|TRUNCATE|ALTER|CREATE|DROP|GRANT|REVOKE)\b',
    '(?i)cert_fpr|api_tokens|signature|private_key|(?<!no-)password'
)
foreach ($pattern in $forbidden) {
    if ($source -match $pattern) { Fail 'unsafe-surface' }
}

Write-Output 'MAINTENANCE_CANARY_CANDIDATES_CONTRACT_OK'
& $scriptPath -ProjectName $ProjectName
if ($LASTEXITCODE -ne 0) { Fail 'live-candidate-inventory' }
