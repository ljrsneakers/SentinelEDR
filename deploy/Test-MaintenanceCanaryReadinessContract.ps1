[CmdletBinding()]
param(
    [switch]$Live,
    [string]$ProjectName = 'sentineledr-m4306'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR maintenance canary readiness contract failed: $Category"
}

$scriptPath = Join-Path $PSScriptRoot 'Test-MaintenanceCanaryReadiness.ps1'
if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) { Fail 'script-missing' }
$source = Get-Content -Raw -LiteralPath $scriptPath

$required = @(
    'BEGIN READ ONLY;',
    "status IN ('pending','delivered','staged','activated','execution_unknown')",
    "status='execution_unknown'",
    "'http://127.0.0.1:8081/api/v1/agent-maintenance-releases'",
    "'http://127.0.0.1:8081/api/v1/agent-maintenance-upgrades'",
    'CANARY_ACTIONS_EXECUTED=0',
    'CANARY_AUTHORIZATION=required',
    'NEXT_GATE=explicit-single-agent-canary-approval'
)
foreach ($needle in $required) {
    if (-not $source.Contains($needle, [StringComparison]::Ordinal)) { Fail 'required-boundary' }
}

$forbidden = @(
    '(?im)docker\s+compose[^\r\n]*\s(up|run|start|restart|stop|down|rm)\b',
    '(?im)docker\s+(start|restart|stop|rm|kill|update|cp)\b',
    '(?im)wsl(?:\.exe)?[^\r\n]*(--distribution|-d\s|--exec|-e\s)',
    '(?im)curl(?:\.exe)?[^\r\n]*(--request|-X)\s*(POST|PUT|PATCH|DELETE)',
    '(?im)^\s*(INSERT|UPDATE|DELETE|TRUNCATE|ALTER|CREATE|DROP|GRANT|REVOKE)\b'
)
foreach ($pattern in $forbidden) {
    if ($source -match $pattern) { Fail 'mutation-surface' }
}

Write-Output 'MAINTENANCE_CANARY_READINESS_CONTRACT_OK'
if ($Live) {
    & $scriptPath -ProjectName $ProjectName
    if ($LASTEXITCODE -ne 0) { Fail 'live-readiness' }
}
