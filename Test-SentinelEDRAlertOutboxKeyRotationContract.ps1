$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$rotationPath = Join-Path $root 'Rotate-SentinelEDRAlertOutboxKey.ps1'
$installerPath = Join-Path $root 'Install-SentinelEDR.ps1'
$composePath = Join-Path $root 'deploy\docker-compose.yml'

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

$parseErrors = $null
[void][Management.Automation.Language.Parser]::ParseFile($rotationPath, [ref]$null, [ref]$parseErrors)
Assert-True ($parseErrors.Count -eq 0) 'rotation script parse failed'

$rotation = [IO.File]::ReadAllText($rotationPath)
$installer = [IO.File]::ReadAllText($installerPath)
$compose = [IO.File]::ReadAllText($composePath)

foreach ($required in @(
    "[ValidateSet('Status', 'Prepare', 'Activate', 'Finalize')]",
    "[string]`$ProjectName = 'deploy'",
    '-ApproveAlertOutboxKeyRotation',
    'ALERT_OUTBOX_PREVIOUS_MASTER_KEY',
    '$status = $null',
    'docker compose -p $ProjectName up -d --no-deps worker',
    'docker compose -p $ProjectName run --rm --no-deps worker -alert-outbox-key-status',
    "phase -ne 'prepared'",
    "phase -ne 'activated'",
    'retirement_ready',
    'unexpired_previous_payloads',
    '[IO.File]::Replace',
    '$backup = Join-Path $DeployDir',
    'Test-Path -LiteralPath $backup',
    'A process stop after the atomic env replacement',
    'The env may already have been swapped',
    'Recover an interrupted finalize',
    '[IO.FileShare]::None'
)) {
    Assert-True ($rotation.Contains($required)) "rotation contract missing $required"
}
foreach ($forbidden in @(
    'docker compose down',
    'docker compose restart',
    'docker compose up -d --build',
    'Write-Output $active',
    'Write-Output $previous'
)) {
    Assert-True (-not $rotation.Contains($forbidden)) "rotation contract contains forbidden $forbidden"
}

Assert-True ($installer.Contains("ALERT_OUTBOX_PREVIOUS_MASTER_KEY = ''")) 'installer previous key default missing'
Assert-True (($compose -split "`n" | Where-Object { $_ -match 'ALERT_OUTBOX_(PREVIOUS_)?MASTER_KEY:' }).Count -eq 2) 'compose key injection count invalid'
$apiBlock = [regex]::Match($compose, '(?ms)^  api:.*?^  worker:').Value
Assert-True (-not $apiBlock.Contains('ALERT_OUTBOX_MASTER_KEY')) 'API received alert outbox key'
$workerBlock = [regex]::Match($compose, '(?ms)^  worker:.*?^  web:').Value
Assert-True ($workerBlock.Contains('ALERT_OUTBOX_MASTER_KEY') -and
    $workerBlock.Contains('ALERT_OUTBOX_PREVIOUS_MASTER_KEY')) 'Worker dual key injection missing'

Write-Output 'SENTINELEDR ALERT OUTBOX KEY ROTATION CONTRACT OK'
