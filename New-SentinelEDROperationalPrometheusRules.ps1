[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateRange(1, 2592000)] [int]$StaleAfterSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$WarningForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$CriticalForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$UnknownForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$StaleForSeconds,
    [Parameter(Mandatory)] [ValidateSet('warning', 'critical')] [string]$UnknownSeverity,
    [Parameter(Mandatory)] [ValidateSet('warning', 'critical')] [string]$StaleSeverity,
    [string]$OutputFile = '',
    [ValidateRange(1, 30)] [int]$LockTimeoutSeconds = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$sentinel = '# SentinelEDR operational alert rules v1 - managed file'
$maxRuleBytes = 65536

function Fail {
    throw 'SentinelEDR operational Prometheus rules generation failed'
}

function Get-RuleText {
    $lines = @(
        $sentinel,
        '# Generated only; this file does not configure Prometheus or send notifications.',
        '# Missing scrape targets require an explicit inventory and are not covered here.',
        'groups:',
        '  - name: sentineledr-operational',
        '    rules:',
        '      - alert: SentinelEDROperationalWarning',
        '        expr: sentineledr_operational_status_code == 1',
        "        for: ${WarningForSeconds}s",
        '        labels:',
        '          severity: warning',
        '        annotations:',
        '          summary: SentinelEDR operational status is warning.',
        '          description: SentinelEDR operational metrics report a warning state.',
        '      - alert: SentinelEDROperationalCritical',
        '        expr: sentineledr_operational_status_code == 2',
        "        for: ${CriticalForSeconds}s",
        '        labels:',
        '          severity: critical',
        '        annotations:',
        '          summary: SentinelEDR operational status is critical.',
        '          description: SentinelEDR operational metrics report a critical state.',
        '      - alert: SentinelEDROperationalUnknown',
        '        expr: (sentineledr_operational_probe_success == 0) or (sentineledr_operational_status_code == 3) or (sentineledr_operational_probe_timestamp_seconds > time())',
        "        for: ${UnknownForSeconds}s",
        '        labels:',
        "          severity: $UnknownSeverity",
        '        annotations:',
        '          summary: SentinelEDR operational metrics are unknown or invalid.',
        '          description: SentinelEDR operational metrics report an unknown state or a future probe time.',
        '      - alert: SentinelEDROperationalMetricsStale',
        "        expr: (time() - sentineledr_operational_probe_timestamp_seconds) > $StaleAfterSeconds",
        "        for: ${StaleForSeconds}s",
        '        labels:',
        "          severity: $StaleSeverity",
        '        annotations:',
        '          summary: SentinelEDR operational metrics are stale.',
        "          description: SentinelEDR operational metrics are older than $StaleAfterSeconds seconds.",
        ''
    )
    return ($lines -join "`n")
}

function Assert-OutputTarget([string]$Path, [bool]$AllowMissing) {
    if (-not [IO.Path]::IsPathRooted($Path)) { Fail }
    $leaf = [IO.Path]::GetFileName($Path)
    if (-not ($leaf.EndsWith('.rules.yml', [StringComparison]::OrdinalIgnoreCase) -or
            $leaf.EndsWith('.rules.yaml', [StringComparison]::OrdinalIgnoreCase))) { Fail }
    $parent = [IO.Path]::GetDirectoryName($Path)
    $root = [IO.Path]::GetPathRoot($Path)
    if ([string]::IsNullOrEmpty($parent) -or
        $parent.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -eq
            $root.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -or
        -not (Test-Path -LiteralPath $parent -PathType Container)) { Fail }
    $parentInfo = Get-Item -LiteralPath $parent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Fail }
    if (Test-Path -LiteralPath $Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Fail }
        $info = Get-Item -LiteralPath $Path -Force
        if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $info.Length -lt ($sentinel.Length + 1) -or $info.Length -gt $maxRuleBytes) { Fail }
        $existing = [IO.File]::ReadAllText($Path, [Text.Encoding]::ASCII)
        if (-not $existing.StartsWith($sentinel + "`n", [StringComparison]::Ordinal)) { Fail }
    } elseif (-not $AllowMissing) { Fail }
}

function Write-RuleFile([string]$Path, [string]$Text) {
    if (-not [IO.Path]::IsPathRooted($Path)) { Fail }
    $fullPath = [IO.Path]::GetFullPath($Path)
    Assert-OutputTarget $fullPath $true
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
        Assert-OutputTarget $fullPath $true
        $bytes = [Text.Encoding]::ASCII.GetBytes($Text)
        if ($bytes.Length -lt ($sentinel.Length + 1) -or $bytes.Length -gt $maxRuleBytes) { Fail }
        $stream = [IO.File]::Open($tempPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write,
            [IO.FileShare]::None)
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        if (Test-Path -LiteralPath $fullPath) {
            Assert-OutputTarget $fullPath $false
            [IO.File]::Replace($tempPath, $fullPath, $backupPath)
        } else {
            [IO.File]::Move($tempPath, $fullPath)
        }
        Assert-OutputTarget $fullPath $false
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
    $ruleText = Get-RuleText
    if ($ruleText -notmatch '^[\x09\x0a\x20-\x7e]+$' -or
        [Text.Encoding]::ASCII.GetByteCount($ruleText) -gt $maxRuleBytes) { Fail }
    if ([string]::IsNullOrWhiteSpace($OutputFile)) {
        Write-Output $ruleText.TrimEnd("`n")
    } else {
        Write-RuleFile $OutputFile $ruleText
        Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULES_WRITTEN'
    }
    exit 0
} catch {
    [Console]::Error.WriteLine('SentinelEDR operational Prometheus rules generation failed')
    exit 4
}
