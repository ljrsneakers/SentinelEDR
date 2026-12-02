[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$scripts = @{
    '1' = Join-Path $repoRoot 'Get-SentinelEDRStatus.ps1'
    '2' = Join-Path $repoRoot 'Test-SentinelEDRMonitoringActivationReadiness.ps1'
    '3' = Join-Path $repoRoot 'Enable-SentinelEDRMonitoring.ps1'
    '4' = Join-Path $repoRoot 'Disable-SentinelEDRMonitoring.ps1'
}

Write-Output 'SENTINELEDR MONITORING MANAGER'
Write-Output '1 - Overall status'
Write-Output '2 - Monitoring activation preflight'
Write-Output '3 - Enable monitoring (separate approval required)'
Write-Output '4 - Disable monitoring and preserve data (separate approval required)'
Write-Output '0 - Exit'

Write-Output 'Select one action [0-4]:'
try { $selection = [Console]::ReadLine() }
catch {
    Write-Output 'SENTINELEDR MONITORING MANAGER CANCELLED - no action'
    exit 2
}
if ($null -eq $selection) {
    Write-Output 'SENTINELEDR MONITORING MANAGER CANCELLED - no action'
    exit 2
}
if ([string]$selection -ceq '0') {
    Write-Output 'SENTINELEDR MONITORING MANAGER EXIT - no action'
    exit 0
}
if (-not $scripts.ContainsKey([string]$selection)) {
    Write-Output 'SENTINELEDR MONITORING MANAGER CANCELLED - invalid selection'
    exit 2
}

$selectedScript = [string]$scripts[[string]$selection]
try {
    $info = Get-Item -LiteralPath $selectedScript -Force
    if (-not $info.PSIsContainer -and
        -not ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
        [string]::Equals([IO.Path]::GetFullPath($info.FullName), [IO.Path]::GetFullPath($selectedScript),
            $(if ([IO.Path]::DirectorySeparatorChar -eq '\') {
                [StringComparison]::OrdinalIgnoreCase
            } else { [StringComparison]::Ordinal }))) {
        $engine = (Get-Process -Id $PID).Path
    } else {
        throw 'invalid-child'
    }
} catch {
    Write-Output 'SENTINELEDR MONITORING MANAGER BLOCKED - action unavailable'
    exit 2
}

try {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & $engine -NoProfile -ExecutionPolicy Bypass -File $selectedScript 2>$null
    $code = [int]$LASTEXITCODE
    $ErrorActionPreference = $previousPreference
} catch {
    $ErrorActionPreference = 'Stop'
    Write-Output 'SENTINELEDR MONITORING MANAGER FAILED - action unavailable'
    exit 2
}

if ($code -eq 0) {
    Write-Output 'SENTINELEDR MONITORING MANAGER COMPLETE'
} else {
    Write-Output 'SENTINELEDR MONITORING MANAGER ACTION NOT COMPLETED'
}
exit $code
