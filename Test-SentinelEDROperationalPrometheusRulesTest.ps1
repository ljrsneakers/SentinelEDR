[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$RulesFile,
    [Parameter(Mandatory)] [string]$TestFile,
    [Parameter(Mandatory)] [ValidateRange(1, 2592000)] [int]$StaleAfterSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$WarningForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$CriticalForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$UnknownForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$StaleForSeconds,
    [Parameter(Mandatory)] [ValidateSet('warning', 'critical')] [string]$UnknownSeverity,
    [Parameter(Mandatory)] [ValidateSet('warning', 'critical')] [string]$StaleSeverity,
    [Parameter(Mandatory)] [ValidateRange(1, 3600)] [int]$EvaluationIntervalSeconds
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$maxFixtureBytes = 65536

function Exit-Check([string]$Label, [string]$Message, [int]$Code) {
    Write-Output "SENTINELEDR PROMETHEUS RULE TEST $Label - $Message"
    exit $Code
}

function Unknown {
    Exit-Check 'UNKNOWN' 'managed rule test unavailable or invalid' 3
}

function Get-Engine {
    $engineName = if ($PSVersionTable.PSEdition -eq 'Core') {
        if ([IO.Path]::DirectorySeparatorChar -eq '\') { 'pwsh.exe' } else { 'pwsh' }
    } else { 'powershell.exe' }
    $engine = Join-Path $PSHOME $engineName
    if (-not (Test-Path -LiteralPath $engine -PathType Leaf)) { Unknown }
    return $engine
}

try {
    if (-not [IO.Path]::IsPathRooted($RulesFile) -or
        -not [IO.Path]::IsPathRooted($TestFile)) { Unknown }
    try {
        $rulesPath = [IO.Path]::GetFullPath($RulesFile)
        $testPath = [IO.Path]::GetFullPath($TestFile)
    } catch { Unknown }

    $testLeaf = [IO.Path]::GetFileName($testPath)
    if (-not ($testLeaf.EndsWith('.test.yml', [StringComparison]::OrdinalIgnoreCase) -or
            $testLeaf.EndsWith('.test.yaml', [StringComparison]::OrdinalIgnoreCase)) -or
        -not (Test-Path -LiteralPath $testPath -PathType Leaf)) { Unknown }
    $rulesParent = [IO.Path]::GetDirectoryName($rulesPath)
    $testParent = [IO.Path]::GetDirectoryName($testPath)
    if ([string]::IsNullOrEmpty($rulesParent) -or [string]::IsNullOrEmpty($testParent) -or
        -not $rulesParent.Equals($testParent, [StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $testParent -PathType Container)) { Unknown }
    $parentInfo = Get-Item -LiteralPath $testParent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Unknown }

    $before = Get-Item -LiteralPath $testPath -Force
    if (($before.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $before.Length -lt 64 -or $before.Length -gt $maxFixtureBytes) { Unknown }
    $stream = [IO.File]::Open($testPath, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        [IO.FileShare]::Read)
    try {
        if ($stream.Length -ne $before.Length -or $stream.Length -gt $maxFixtureBytes) { Unknown }
        $bytes = [byte[]]::new([int]$stream.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $read = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            if ($read -le 0) { Unknown }
            $offset += $read
        }
        if ($stream.ReadByte() -ne -1) { Unknown }
    } finally { $stream.Dispose() }

    $after = Get-Item -LiteralPath $testPath -Force
    if (($after.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $after.Length -ne $before.Length -or
        $after.LastWriteTimeUtc.Ticks -ne $before.LastWriteTimeUtc.Ticks -or
        $bytes[$bytes.Length - 1] -ne 10 -or
        ($bytes.Length -gt 1 -and $bytes[$bytes.Length - 2] -eq 10)) { Unknown }
    foreach ($byte in $bytes) {
        if ($byte -eq 13 -or $byte -gt 127 -or ($byte -lt 32 -and $byte -ne 10)) { Unknown }
    }
    $actual = [Text.Encoding]::ASCII.GetString($bytes)

    $engine = Get-Engine
    $rulesValidator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusRules.ps1'
    if (-not (Test-Path -LiteralPath $rulesValidator -PathType Leaf)) { Unknown }
    $policyArguments = @('-NoProfile', '-File', $rulesValidator,
        '-RulesFile', $rulesPath,
        '-StaleAfterSeconds', $StaleAfterSeconds,
        '-WarningForSeconds', $WarningForSeconds,
        '-CriticalForSeconds', $CriticalForSeconds,
        '-UnknownForSeconds', $UnknownForSeconds,
        '-StaleForSeconds', $StaleForSeconds,
        '-UnknownSeverity', $UnknownSeverity,
        '-StaleSeverity', $StaleSeverity)
    $validated = @(& $engine @policyArguments 2>$null)
    $expectedPolicy = "SENTINELEDR PROMETHEUS RULES OK - stale_after=${StaleAfterSeconds}s; " +
        "warning_for=${WarningForSeconds}s; critical_for=${CriticalForSeconds}s; " +
        "unknown_for=${UnknownForSeconds}s,$UnknownSeverity; " +
        "stale_for=${StaleForSeconds}s,$StaleSeverity"
    if ($LASTEXITCODE -ne 0 -or ($validated -join "`n") -cne $expectedPolicy) { Unknown }

    $generator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusRulesTest.ps1'
    if (-not (Test-Path -LiteralPath $generator -PathType Leaf)) { Unknown }
    $generatorArguments = @('-NoProfile', '-File', $generator,
        '-RulesFile', $rulesPath,
        '-StaleAfterSeconds', $StaleAfterSeconds,
        '-WarningForSeconds', $WarningForSeconds,
        '-CriticalForSeconds', $CriticalForSeconds,
        '-UnknownForSeconds', $UnknownForSeconds,
        '-StaleForSeconds', $StaleForSeconds,
        '-UnknownSeverity', $UnknownSeverity,
        '-StaleSeverity', $StaleSeverity,
        '-EvaluationIntervalSeconds', $EvaluationIntervalSeconds)
    $generated = @(& $engine @generatorArguments 2>$null)
    if ($LASTEXITCODE -ne 0) { Unknown }
    $expected = (($generated -join "`n") + "`n")
    if ([Text.Encoding]::ASCII.GetByteCount($expected) -gt $maxFixtureBytes -or
        $expected -notmatch '^[\x09\x0a\x20-\x7e]+$' -or $actual -cne $expected) { Unknown }

    $message = "stale_after=${StaleAfterSeconds}s; warning_for=${WarningForSeconds}s; " +
        "critical_for=${CriticalForSeconds}s; unknown_for=${UnknownForSeconds}s,$UnknownSeverity; " +
        "stale_for=${StaleForSeconds}s,$StaleSeverity; evaluation_interval=${EvaluationIntervalSeconds}s"
    Exit-Check 'OK' $message 0
} catch {
    Unknown
}
