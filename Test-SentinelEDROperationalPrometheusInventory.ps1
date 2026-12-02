[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$InventoryFile,
    [Parameter(Mandatory)] [string]$JobName,
    [Parameter(Mandatory)] [string[]]$ExpectedInstance,
    [Parameter(Mandatory)] [string]$Scheme,
    [Parameter(Mandatory)] [ValidateRange(5, 3600)] [int]$ScrapeIntervalSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 300)] [int]$ScrapeTimeoutSeconds
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$maxInventoryBytes = 65536

function Exit-Check([string]$Label, [string]$Message, [int]$Code) {
    Write-Output "SENTINELEDR PROMETHEUS INVENTORY $Label - $Message"
    exit $Code
}

function Unknown {
    Exit-Check 'UNKNOWN' 'managed inventory unavailable or invalid' 3
}

function Get-ExpectedText([string]$GeneratorPath) {
    $parameters = @{
        JobName = $JobName
        ExpectedInstance = $ExpectedInstance
        Scheme = $Scheme
        ScrapeIntervalSeconds = $ScrapeIntervalSeconds
        ScrapeTimeoutSeconds = $ScrapeTimeoutSeconds
    }
    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            param($ScriptPath, $BoundParameters)
            & $ScriptPath @BoundParameters
        } -ArgumentList $GeneratorPath, $parameters
        $completed = Wait-Job -Job $job -Timeout 30
        if ($null -eq $completed -or $job.State -ne 'Completed') { Unknown }
        $generated = @(Receive-Job -Job $job -ErrorAction SilentlyContinue 2>$null)
        if ($generated.Count -lt 1) { Unknown }
        return (($generated -join "`n") + "`n")
    } finally {
        if ($null -ne $job) {
            if ($job.State -eq 'Running' -or $job.State -eq 'NotStarted') {
                Stop-Job -Job $job -ErrorAction SilentlyContinue
            }
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
}

try {
    if (-not [IO.Path]::IsPathRooted($InventoryFile)) { Unknown }
    try { $path = [IO.Path]::GetFullPath($InventoryFile) } catch { Unknown }
    $leaf = [IO.Path]::GetFileName($path)
    if (-not ($leaf.EndsWith('.inventory.yml', [StringComparison]::OrdinalIgnoreCase) -or
            $leaf.EndsWith('.inventory.yaml', [StringComparison]::OrdinalIgnoreCase)) -or
        -not (Test-Path -LiteralPath $path -PathType Leaf)) { Unknown }
    $parent = [IO.Path]::GetDirectoryName($path)
    $root = [IO.Path]::GetPathRoot($path)
    if ([string]::IsNullOrEmpty($parent) -or
        $parent.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -eq
            $root.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -or
        -not (Test-Path -LiteralPath $parent -PathType Container)) { Unknown }
    $parentInfo = Get-Item -LiteralPath $parent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Unknown }

    $before = Get-Item -LiteralPath $path -Force
    if (($before.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $before.Length -lt 64 -or $before.Length -gt $maxInventoryBytes) { Unknown }
    $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        [IO.FileShare]::Read)
    try {
        if ($stream.Length -ne $before.Length -or $stream.Length -gt $maxInventoryBytes) { Unknown }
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

    $generator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusInventory.ps1'
    if (-not (Test-Path -LiteralPath $generator -PathType Leaf)) { Unknown }
    $expected = Get-ExpectedText $generator
    if ([Text.Encoding]::ASCII.GetByteCount($expected) -gt $maxInventoryBytes -or
        $expected -notmatch '^[\x09\x0a\x20-\x7e]+$' -or $actual -cne $expected) { Unknown }

    $canonicalScheme = $Scheme.ToLowerInvariant()
    $message = "job=$JobName; scheme=$canonicalScheme; interval=${ScrapeIntervalSeconds}s; " +
        "timeout=${ScrapeTimeoutSeconds}s; instances=$($ExpectedInstance.Count)"
    Exit-Check 'OK' $message 0
} catch {
    Unknown
}
