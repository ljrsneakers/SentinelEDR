[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Read-PolicyInteger([string]$Prompt, [int]$Minimum, [int]$Maximum) {
    $text = Read-Host $Prompt
    $value = 0
    if (-not [int]::TryParse($text, [ref]$value) -or $value -lt $Minimum -or $value -gt $Maximum) {
        throw 'SentinelEDR PostgreSQL retention planning failed: policy-input'
    }
    return $value
}

$keepLatest = Read-PolicyInteger 'Keep how many latest verified backups (1-256)' 1 256
$olderThanDays = Read-PolicyInteger 'Only plan backups older than how many days (1-3650)' 1 3650

& (Join-Path $PSScriptRoot 'Get-PostgresBackupRetentionPlan.ps1') `
    -KeepLatest $keepLatest -OlderThanDays $olderThanDays
