[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$RulesFile,
    [Parameter(Mandatory)] [ValidateRange(1, 2592000)] [int]$StaleAfterSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$WarningForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$CriticalForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$UnknownForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$StaleForSeconds,
    [Parameter(Mandatory)] [ValidateSet('warning', 'critical')] [string]$UnknownSeverity,
    [Parameter(Mandatory)] [ValidateSet('warning', 'critical')] [string]$StaleSeverity
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$maxRuleBytes = 65536

function Exit-Check([string]$Label, [string]$Message, [int]$Code) {
    Write-Output "SENTINELEDR PROMETHEUS RULES $Label - $Message"
    exit $Code
}

function Unknown {
    Exit-Check 'UNKNOWN' 'managed rules unavailable or invalid' 3
}

try {
    if (-not [IO.Path]::IsPathRooted($RulesFile)) { Unknown }
    try { $path = [IO.Path]::GetFullPath($RulesFile) } catch { Unknown }
    $leaf = [IO.Path]::GetFileName($path)
    if (-not ($leaf.EndsWith('.rules.yml', [StringComparison]::OrdinalIgnoreCase) -or
            $leaf.EndsWith('.rules.yaml', [StringComparison]::OrdinalIgnoreCase)) -or
        -not (Test-Path -LiteralPath $path -PathType Leaf)) { Unknown }
    $before = Get-Item -LiteralPath $path -Force
    if (($before.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $before.Length -lt 64 -or $before.Length -gt $maxRuleBytes) { Unknown }

    $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ($stream.Length -ne $before.Length -or $stream.Length -gt $maxRuleBytes) { Unknown }
        $bytes = [byte[]]::new([int]$stream.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $read = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            if ($read -le 0) { Unknown }
            $offset += $read
        }
        if ($stream.ReadByte() -ne -1) { Unknown }
    } finally { $stream.Dispose() }

    $after = Get-Item -LiteralPath $path -Force
    if (($after.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $after.Length -ne $before.Length -or
        $after.LastWriteTimeUtc.Ticks -ne $before.LastWriteTimeUtc.Ticks -or
        $bytes[$bytes.Length - 1] -ne 10 -or
        ($bytes.Length -gt 1 -and $bytes[$bytes.Length - 2] -eq 10)) { Unknown }
    foreach ($byte in $bytes) {
        if ($byte -eq 13 -or $byte -gt 127 -or ($byte -lt 32 -and $byte -ne 10)) { Unknown }
    }
    $actual = [Text.Encoding]::ASCII.GetString($bytes)

    $generator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusRules.ps1'
    if (-not (Test-Path -LiteralPath $generator -PathType Leaf)) { Unknown }
    $engineName = if ($PSVersionTable.PSEdition -eq 'Core') {
        if ([IO.Path]::DirectorySeparatorChar -eq '\') { 'pwsh.exe' } else { 'pwsh' }
    } else { 'powershell.exe' }
    $engine = Join-Path $PSHOME $engineName
    if (-not (Test-Path -LiteralPath $engine -PathType Leaf)) { Unknown }
    $arguments = @('-NoProfile','-File',$generator,
        '-StaleAfterSeconds',$StaleAfterSeconds,
        '-WarningForSeconds',$WarningForSeconds,
        '-CriticalForSeconds',$CriticalForSeconds,
        '-UnknownForSeconds',$UnknownForSeconds,
        '-StaleForSeconds',$StaleForSeconds,
        '-UnknownSeverity',$UnknownSeverity,
        '-StaleSeverity',$StaleSeverity)
    $generated = @(& $engine @arguments 2>$null)
    if ($LASTEXITCODE -ne 0) { Unknown }
    $expected = (($generated -join "`n") + "`n")
    if ([Text.Encoding]::ASCII.GetByteCount($expected) -gt $maxRuleBytes -or
        $expected -notmatch '^[\x09\x0a\x20-\x7e]+$' -or $actual -cne $expected) { Unknown }

    $message = "stale_after=${StaleAfterSeconds}s; warning_for=${WarningForSeconds}s; " +
        "critical_for=${CriticalForSeconds}s; unknown_for=${UnknownForSeconds}s,$UnknownSeverity; " +
        "stale_for=${StaleForSeconds}s,$StaleSeverity"
    Exit-Check 'OK' $message 0
} catch {
    Unknown
}
