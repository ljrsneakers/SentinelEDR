[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR maintenance bootstrap host preflight contract failed: $Category"
}

$scriptPath = Join-Path $PSScriptRoot 'maintenance-bootstrap-host-preflight.sh'
if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) { Fail 'script-missing' }
$source = Get-Content -Raw -LiteralPath $scriptPath

$required = @(
    "expected_agent='55a0f403-6b03-481d-a7d1-67d0c3f828be'",
    "expected_version='wsl-success-20260827a'",
    '[ ! -e "$tool" ]',
    'openssl verify -CAfile "$ca_certificate" -purpose sslclient',
    '[ "$certificate_public_hash" = "$private_public_hash" ]',
    '[ "$cert_cn" = "$expected_agent" ]',
    '[ "$public_hash" = "$expected_public_hash" ]',
    '[ "$agent_machine" = 3e00 ]',
    "'0|0|700'",
    'fail transaction-not-empty',
    'fail staging-already-exists',
    '"$agent" -maintenance-cli-capability',
    "'maintenance-cli-upgrade-v1'",
    'MAINTENANCE_BOOTSTRAP_HOST_PREFLIGHT_OK'
)
foreach ($needle in $required) {
    if (-not $source.Contains($needle, [StringComparison]::Ordinal)) { Fail 'required-boundary' }
}

$forbidden = @(
    '(?im)systemctl\s+(start|stop|restart|enable|disable|mask|unmask)\b',
    '(?im)(^|[;&|]\s*)(rm|mv|cp|install|chmod|chown|mkdir|touch)\b',
    '(?im)curl|wget|Invoke-WebRequest',
    '(?im)docker\s+(run|exec|start|stop|restart|rm)\b',
    '(?im)release-signing-private|ADMIN_PASSWORD|JWT_SECRET',
    '(?im)^\s*(INSERT|UPDATE|DELETE|TRUNCATE|ALTER|CREATE|DROP|GRANT|REVOKE)\b'
)
foreach ($pattern in $forbidden) {
    if ($source -match $pattern) { Fail 'write-or-secret-surface' }
}

Write-Output 'MAINTENANCE_BOOTSTRAP_HOST_PREFLIGHT_CONTRACT_OK'
