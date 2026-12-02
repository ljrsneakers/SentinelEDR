[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$RulesFile,
    [Parameter(Mandatory)] [ValidateRange(1, 2592000)] [int]$StaleAfterSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$WarningForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$CriticalForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$UnknownForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$StaleForSeconds,
    [Parameter(Mandatory)] [ValidateSet('warning', 'critical')] [string]$UnknownSeverity,
    [Parameter(Mandatory)] [ValidateSet('warning', 'critical')] [string]$StaleSeverity,
    [Parameter(Mandatory)] [ValidateRange(1, 3600)] [int]$EvaluationIntervalSeconds,
    [string]$OutputFile = '',
    [ValidateRange(1, 30)] [int]$LockTimeoutSeconds = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$sentinel = '# SentinelEDR operational Prometheus rule tests v1 - managed file'
$maxFixtureBytes = 65536
$maxSamplesPerSeries = 4096

function Fail {
    throw 'SentinelEDR operational Prometheus rule test generation failed'
}

function Get-FullManagedRulesPath([string]$Path) {
    if (-not [IO.Path]::IsPathRooted($Path)) { Fail }
    try { $fullPath = [IO.Path]::GetFullPath($Path) } catch { Fail }
    $leaf = [IO.Path]::GetFileName($fullPath)
    if (-not [Text.RegularExpressions.Regex]::IsMatch($leaf,
            '^[A-Za-z0-9][A-Za-z0-9._-]{0,191}\.rules\.ya?ml$',
            ([Text.RegularExpressions.RegexOptions]::CultureInvariant -bor
                [Text.RegularExpressions.RegexOptions]::IgnoreCase))) { Fail }
    $parent = [IO.Path]::GetDirectoryName($fullPath)
    $root = [IO.Path]::GetPathRoot($fullPath)
    if ([string]::IsNullOrEmpty($parent) -or
        $parent.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -eq
            $root.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -or
        -not (Test-Path -LiteralPath $parent -PathType Container) -or
        -not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { Fail }
    $parentInfo = Get-Item -LiteralPath $parent -Force
    $fileInfo = Get-Item -LiteralPath $fullPath -Force
    if (($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        ($fileInfo.Attributes -band [IO.FileAttributes]::ReparsePoint)) { Fail }
    return $fullPath
}

function Test-RulesPolicy([string]$Path) {
    $validator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusRules.ps1'
    if (-not (Test-Path -LiteralPath $validator -PathType Leaf)) { Fail }
    $engineName = if ($PSVersionTable.PSEdition -eq 'Core') {
        if ([IO.Path]::DirectorySeparatorChar -eq '\') { 'pwsh.exe' } else { 'pwsh' }
    } else { 'powershell.exe' }
    $engine = Join-Path $PSHOME $engineName
    if (-not (Test-Path -LiteralPath $engine -PathType Leaf)) { Fail }
    $arguments = @('-NoProfile', '-File', $validator,
        '-RulesFile', $Path,
        '-StaleAfterSeconds', $StaleAfterSeconds,
        '-WarningForSeconds', $WarningForSeconds,
        '-CriticalForSeconds', $CriticalForSeconds,
        '-UnknownForSeconds', $UnknownForSeconds,
        '-StaleForSeconds', $StaleForSeconds,
        '-UnknownSeverity', $UnknownSeverity,
        '-StaleSeverity', $StaleSeverity)
    $validated = @(& $engine @arguments 2>$null)
    $expected = "SENTINELEDR PROMETHEUS RULES OK - stale_after=${StaleAfterSeconds}s; " +
        "warning_for=${WarningForSeconds}s; critical_for=${CriticalForSeconds}s; " +
        "unknown_for=${UnknownForSeconds}s,$UnknownSeverity; " +
        "stale_for=${StaleForSeconds}s,$StaleSeverity"
    if ($LASTEXITCODE -ne 0 -or ($validated -join "`n") -cne $expected) { Fail }
}

function Get-CeilingSteps([int]$Seconds) {
    return [int][Math]::Ceiling([double]$Seconds / [double]$EvaluationIntervalSeconds)
}

function Assert-SampleBudget([int]$RecoveryIndex) {
    if ($RecoveryIndex -lt 2 -or ($RecoveryIndex + 1) -gt $maxSamplesPerSeries) { Fail }
}

function New-StateValues([int]$RecoveryIndex, [int]$ActiveValue, [int]$RecoveryValue) {
    Assert-SampleBudget $RecoveryIndex
    $values = [Collections.Generic.List[string]]::new($RecoveryIndex + 1)
    for ($index = 0; $index -lt $RecoveryIndex; $index++) {
        $values.Add([string]$ActiveValue)
    }
    $values.Add([string]$RecoveryValue)
    return ($values -join ' ')
}

function Add-ExpectedAlert(
    [Collections.Generic.List[string]]$Lines,
    [int]$EvalIndex,
    [string]$AlertName,
    [string]$Severity,
    [string]$Summary,
    [string]$Description,
    [bool]$Expected
) {
    $Lines.Add("      - eval_time: $($EvalIndex * $EvaluationIntervalSeconds)s")
    $Lines.Add("        alertname: $AlertName")
    if (-not $Expected) {
        $Lines.Add('        exp_alerts: []')
        return
    }
    $Lines.Add('        exp_alerts:')
    $Lines.Add('          - exp_labels:')
    $Lines.Add("              severity: $Severity")
    $Lines.Add('            exp_annotations:')
    $Lines.Add("              summary: $Summary")
    $Lines.Add("              description: $Description")
}

function Add-StateTest(
    [Collections.Generic.List[string]]$Lines,
    [string]$Name,
    [string]$Series,
    [int]$ActiveValue,
    [int]$RecoveryValue,
    [int]$ForSeconds,
    [string]$AlertName,
    [string]$Severity,
    [string]$Summary,
    [string]$Description
) {
    $fireIndex = Get-CeilingSteps $ForSeconds
    $preFireIndex = $fireIndex - 1
    $recoveryIndex = $fireIndex + 1
    $values = New-StateValues $recoveryIndex $ActiveValue $RecoveryValue
    $Lines.Add("  - name: $Name")
    $Lines.Add("    interval: ${EvaluationIntervalSeconds}s")
    $Lines.Add('    input_series:')
    $Lines.Add("      - series: '$Series'")
    $Lines.Add("        values: '$values'")
    $Lines.Add('    alert_rule_test:')
    Add-ExpectedAlert $Lines $preFireIndex $AlertName $Severity $Summary $Description $false
    Add-ExpectedAlert $Lines $fireIndex $AlertName $Severity $Summary $Description $true
    Add-ExpectedAlert $Lines $recoveryIndex $AlertName $Severity $Summary $Description $false
}

function Add-StaleTest([Collections.Generic.List[string]]$Lines) {
    $conditionStartIndex = [int]([Math]::Floor(
            [double]$StaleAfterSeconds / [double]$EvaluationIntervalSeconds) + 1)
    $fireIndex = $conditionStartIndex + (Get-CeilingSteps $StaleForSeconds)
    $preFireIndex = $fireIndex - 1
    $recoveryIndex = $fireIndex + 1
    Assert-SampleBudget $recoveryIndex
    $values = [Collections.Generic.List[string]]::new($recoveryIndex + 1)
    for ($index = 0; $index -lt $recoveryIndex; $index++) { $values.Add('0') }
    $values.Add([string]($recoveryIndex * $EvaluationIntervalSeconds))
    $valueText = $values -join ' '

    $Lines.Add('  - name: stale pending firing recovery')
    $Lines.Add("    interval: ${EvaluationIntervalSeconds}s")
    $Lines.Add('    input_series:')
    $Lines.Add("      - series: 'sentineledr_operational_probe_timestamp_seconds'")
    $Lines.Add("        values: '$valueText'")
    $Lines.Add('    alert_rule_test:')
    Add-ExpectedAlert $Lines $preFireIndex 'SentinelEDROperationalMetricsStale' $StaleSeverity `
        'SentinelEDR operational metrics are stale.' `
        "SentinelEDR operational metrics are older than $StaleAfterSeconds seconds." $false
    Add-ExpectedAlert $Lines $fireIndex 'SentinelEDROperationalMetricsStale' $StaleSeverity `
        'SentinelEDR operational metrics are stale.' `
        "SentinelEDR operational metrics are older than $StaleAfterSeconds seconds." $true
    Add-ExpectedAlert $Lines $recoveryIndex 'SentinelEDROperationalMetricsStale' $StaleSeverity `
        'SentinelEDR operational metrics are stale.' `
        "SentinelEDR operational metrics are older than $StaleAfterSeconds seconds." $false
}

function Get-FixtureText([string]$RulesLeaf) {
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add($sentinel)
    $lines.Add('# Generated only; save beside the managed rules file before running promtool manually.')
    $lines.Add('# This generator does not execute promtool, deploy rules, reload services, or send notifications.')
    $lines.Add('rule_files:')
    $lines.Add("  - '$RulesLeaf'")
    $lines.Add("evaluation_interval: ${EvaluationIntervalSeconds}s")
    $lines.Add('tests:')
    Add-StateTest $lines 'warning pending firing recovery' `
        'sentineledr_operational_status_code' 1 0 $WarningForSeconds `
        'SentinelEDROperationalWarning' 'warning' `
        'SentinelEDR operational status is warning.' `
        'SentinelEDR operational metrics report a warning state.'
    Add-StateTest $lines 'critical pending firing recovery' `
        'sentineledr_operational_status_code' 2 0 $CriticalForSeconds `
        'SentinelEDROperationalCritical' 'critical' `
        'SentinelEDR operational status is critical.' `
        'SentinelEDR operational metrics report a critical state.'
    Add-StateTest $lines 'unknown pending firing recovery' `
        'sentineledr_operational_probe_success' 0 1 $UnknownForSeconds `
        'SentinelEDROperationalUnknown' $UnknownSeverity `
        'SentinelEDR operational metrics are unknown or invalid.' `
        'SentinelEDR operational metrics report an unknown state or a future probe time.'
    Add-StaleTest $lines
    $lines.Add('')
    return ($lines -join "`n")
}

function Assert-OutputTarget([string]$Path, [string]$RulesParent, [bool]$AllowMissing) {
    if (-not [IO.Path]::IsPathRooted($Path)) { Fail }
    try { $fullPath = [IO.Path]::GetFullPath($Path) } catch { Fail }
    $leaf = [IO.Path]::GetFileName($fullPath)
    if (-not ($leaf.EndsWith('.test.yml', [StringComparison]::OrdinalIgnoreCase) -or
            $leaf.EndsWith('.test.yaml', [StringComparison]::OrdinalIgnoreCase))) { Fail }
    $parent = [IO.Path]::GetDirectoryName($fullPath)
    if (-not $parent.Equals($RulesParent, [StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $parent -PathType Container)) { Fail }
    $parentInfo = Get-Item -LiteralPath $parent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Fail }
    if (Test-Path -LiteralPath $fullPath) {
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { Fail }
        $info = Get-Item -LiteralPath $fullPath -Force
        if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $info.Length -lt ($sentinel.Length + 1) -or $info.Length -gt $maxFixtureBytes) { Fail }
        $stream = [IO.File]::Open($fullPath, [IO.FileMode]::Open, [IO.FileAccess]::Read,
            [IO.FileShare]::Read)
        try {
            if ($stream.Length -lt ($sentinel.Length + 1) -or
                $stream.Length -gt $maxFixtureBytes) { Fail }
            $bytes = [byte[]]::new([int]$stream.Length)
            $offset = 0
            while ($offset -lt $bytes.Length) {
                $read = $stream.Read($bytes, $offset, $bytes.Length - $offset)
                if ($read -le 0) { Fail }
                $offset += $read
            }
            if ($stream.ReadByte() -ne -1) { Fail }
        } finally { $stream.Dispose() }
        if ($bytes[$bytes.Length - 1] -ne 10 -or
            ($bytes.Length -gt 1 -and $bytes[$bytes.Length - 2] -eq 10)) { Fail }
        foreach ($byte in $bytes) {
            if ($byte -eq 13 -or $byte -gt 127 -or ($byte -lt 32 -and $byte -ne 10)) { Fail }
        }
        $existing = [Text.Encoding]::ASCII.GetString($bytes)
        if (-not $existing.StartsWith($sentinel + "`n", [StringComparison]::Ordinal)) { Fail }
    } elseif (-not $AllowMissing) { Fail }
}

function Write-FixtureFile([string]$Path, [string]$RulesParent, [string]$Text) {
    $fullPath = [IO.Path]::GetFullPath($Path)
    Assert-OutputTarget $fullPath $RulesParent $true
    $parent = [IO.Path]::GetDirectoryName($fullPath)
    $leaf = [IO.Path]::GetFileName($fullPath)
    $lockPath = Join-Path $parent ".$leaf.lock"
    $tempPath = Join-Path $parent ".$leaf.$([Guid]::NewGuid().ToString('N')).tmp"
    $backupPath = Join-Path $parent ".$leaf.$([Guid]::NewGuid().ToString('N')).bak"
    $lockStream = $null
    try {
        if (Test-Path -LiteralPath $lockPath) {
            if (-not (Test-Path -LiteralPath $lockPath -PathType Leaf)) { Fail }
            $lockInfo = Get-Item -LiteralPath $lockPath -Force
            if (($lockInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                $lockInfo.Length -ne 0) { Fail }
        }
        $deadline = [DateTime]::UtcNow.AddSeconds($LockTimeoutSeconds)
        do {
            try {
                $lockStream = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate,
                    [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
                break
            } catch [IO.IOException] {
                if ([DateTime]::UtcNow -ge $deadline) { Fail }
                Start-Sleep -Milliseconds 100
            }
        } while ($true)
        Assert-OutputTarget $fullPath $RulesParent $true
        $bytes = [Text.Encoding]::ASCII.GetBytes($Text)
        if ($bytes.Length -lt ($sentinel.Length + 1) -or $bytes.Length -gt $maxFixtureBytes) { Fail }
        $stream = [IO.File]::Open($tempPath, [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        if (Test-Path -LiteralPath $fullPath) {
            Assert-OutputTarget $fullPath $RulesParent $false
            [IO.File]::Replace($tempPath, $fullPath, $backupPath)
        } else {
            [IO.File]::Move($tempPath, $fullPath)
        }
        Assert-OutputTarget $fullPath $RulesParent $false
    } finally {
        if ($null -ne $lockStream) { $lockStream.Dispose() }
        foreach ($artifact in @($tempPath, $backupPath)) {
            if (Test-Path -LiteralPath $artifact -PathType Leaf) {
                Remove-Item -LiteralPath $artifact -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

try {
    $rulesPath = Get-FullManagedRulesPath $RulesFile
    Test-RulesPolicy $rulesPath
    $rulesParent = [IO.Path]::GetDirectoryName($rulesPath)
    $fixtureText = Get-FixtureText ([IO.Path]::GetFileName($rulesPath))
    if ($fixtureText -notmatch '^[\x09\x0a\x20-\x7e]+$' -or
        [Text.Encoding]::ASCII.GetByteCount($fixtureText) -gt $maxFixtureBytes) { Fail }
    Test-RulesPolicy $rulesPath
    if ([string]::IsNullOrWhiteSpace($OutputFile)) {
        Write-Output $fixtureText.TrimEnd("`n")
    } else {
        Write-FixtureFile $OutputFile $rulesParent $fixtureText
        Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULE_TEST_WRITTEN'
    }
    exit 0
} catch {
    [Console]::Error.WriteLine('SentinelEDR operational Prometheus rule test generation failed')
    exit 4
}
