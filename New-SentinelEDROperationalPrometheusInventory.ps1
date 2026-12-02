[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$JobName,
    [Parameter(Mandatory)] [string[]]$ExpectedInstance,
    [Parameter(Mandatory)] [string]$Scheme,
    [Parameter(Mandatory)] [ValidateRange(5, 3600)] [int]$ScrapeIntervalSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 300)] [int]$ScrapeTimeoutSeconds,
    [string]$OutputFile = '',
    [ValidateRange(1, 30)] [int]$LockTimeoutSeconds = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$sentinel = '# SentinelEDR operational Prometheus target inventory v1 - managed file'
$maxInventoryBytes = 65536

function Fail {
    throw 'SentinelEDR operational Prometheus inventory generation failed'
}

function Get-CanonicalInstance([string]$Value) {
    if ([string]::IsNullOrEmpty($Value) -or $Value -cne $Value.Trim() -or
        $Value.Length -gt 320) { Fail }
    $bracketed = $false
    $hostText = ''
    $portText = ''
    if ($Value -cmatch '^\[([^\[\]]+)\]:([0-9]+)$') {
        $bracketed = $true
        $hostText = $Matches[1]
        $portText = $Matches[2]
    } elseif ($Value -cmatch '^([^:\[\]]+):([0-9]+)$') {
        $hostText = $Matches[1]
        $portText = $Matches[2]
    } else { Fail }

    $port = 0
    if (-not [int]::TryParse($portText, [Globalization.NumberStyles]::None,
            [Globalization.CultureInfo]::InvariantCulture, [ref]$port) -or
        $port -lt 1 -or $port -gt 65535) { Fail }

    $ip = $null
    if ([Net.IPAddress]::TryParse($hostText, [ref]$ip)) {
        if ($hostText.Contains('%')) { Fail }
        if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
        if ($ip.Equals([Net.IPAddress]::Any) -or $ip.Equals([Net.IPAddress]::IPv6Any) -or
            $ip.Equals([Net.IPAddress]::Broadcast) -or $ip.IsIPv6Multicast -or
            ($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork -and
                $ip.GetAddressBytes()[0] -ge 224)) { Fail }
        if ($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) {
            if (-not $bracketed) { Fail }
            return "[$($ip.ToString().ToLowerInvariant())]:$port"
        }
        if ($bracketed -or $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
            Fail
        }
        return "$($ip.ToString()):$port"
    }

    if ($bracketed) { Fail }
    $canonicalHost = $hostText.ToLowerInvariant()
    if ($canonicalHost.EndsWith('.', [StringComparison]::Ordinal)) {
        $canonicalHost = $canonicalHost.Substring(0, $canonicalHost.Length - 1)
    }
    if ($canonicalHost.Length -lt 1 -or $canonicalHost.Length -gt 253 -or
        $canonicalHost -cmatch '^[0-9.]+$') { Fail }
    $labels = $canonicalHost.Split([char]'.')
    foreach ($label in $labels) {
        if ($label.Length -lt 1 -or $label.Length -gt 63 -or
            $label -cnotmatch '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$') { Fail }
    }
    return "${canonicalHost}:$port"
}

function Get-InventoryText {
    if ($JobName -cnotmatch '^[a-z][a-z0-9_-]{0,63}$' -or
        $ExpectedInstance.Count -lt 1 -or $ExpectedInstance.Count -gt 256 -or
        (-not $Scheme.Equals('http', [StringComparison]::OrdinalIgnoreCase) -and
            -not $Scheme.Equals('https', [StringComparison]::OrdinalIgnoreCase)) -or
        $ScrapeTimeoutSeconds -ge $ScrapeIntervalSeconds) { Fail }
    $canonical = [Collections.Generic.List[string]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($instance in $ExpectedInstance) {
        $value = Get-CanonicalInstance $instance
        if (-not $seen.Add($value)) { Fail }
        $canonical.Add($value)
    }
    $canonical.Sort([StringComparer]::Ordinal)
    $canonicalScheme = $Scheme.ToLowerInvariant()
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add($sentinel)
    $lines.Add('# Declaration only; this file does not configure or probe Prometheus targets.')
    $lines.Add('# Authentication, TLS material, labels, relabeling, and URL parameters are not accepted.')
    $lines.Add('schema: sentineledr-operational-target-inventory/v1')
    $lines.Add("job_name: $JobName")
    $lines.Add("scheme: $canonicalScheme")
    $lines.Add('metrics_path: /metrics')
    $lines.Add("scrape_interval: ${ScrapeIntervalSeconds}s")
    $lines.Add("scrape_timeout: ${ScrapeTimeoutSeconds}s")
    $lines.Add('expected_instances:')
    foreach ($instance in $canonical) { $lines.Add("  - '$instance'") }
    $lines.Add('')
    return ($lines -join "`n")
}

function Read-ManagedFile([string]$Path) {
    $info = Get-Item -LiteralPath $Path -Force
    if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $info.Length -lt ($sentinel.Length + 1) -or $info.Length -gt $maxInventoryBytes) { Fail }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        [IO.FileShare]::Read)
    try {
        if ($stream.Length -ne $info.Length -or $stream.Length -gt $maxInventoryBytes) { Fail }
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
    $text = [Text.Encoding]::ASCII.GetString($bytes)
    if (-not $text.StartsWith($sentinel + "`n", [StringComparison]::Ordinal)) { Fail }
}

function Assert-OutputTarget([string]$Path, [bool]$AllowMissing) {
    if (-not [IO.Path]::IsPathRooted($Path)) { Fail }
    try { $fullPath = [IO.Path]::GetFullPath($Path) } catch { Fail }
    $leaf = [IO.Path]::GetFileName($fullPath)
    if (-not ($leaf.EndsWith('.inventory.yml', [StringComparison]::OrdinalIgnoreCase) -or
            $leaf.EndsWith('.inventory.yaml', [StringComparison]::OrdinalIgnoreCase))) { Fail }
    $parent = [IO.Path]::GetDirectoryName($fullPath)
    $root = [IO.Path]::GetPathRoot($fullPath)
    if ([string]::IsNullOrEmpty($parent) -or
        $parent.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -eq
            $root.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -or
        -not (Test-Path -LiteralPath $parent -PathType Container)) { Fail }
    $parentInfo = Get-Item -LiteralPath $parent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Fail }
    if (Test-Path -LiteralPath $fullPath) {
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { Fail }
        Read-ManagedFile $fullPath
    } elseif (-not $AllowMissing) { Fail }
}

function Write-InventoryFile([string]$Path, [string]$Text) {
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
        if ($bytes.Length -lt ($sentinel.Length + 1) -or $bytes.Length -gt $maxInventoryBytes) { Fail }
        $stream = [IO.File]::Open($tempPath, [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write, [IO.FileShare]::None)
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
    $inventoryText = Get-InventoryText
    if ($inventoryText -notmatch '^[\x09\x0a\x20-\x7e]+$' -or
        [Text.Encoding]::ASCII.GetByteCount($inventoryText) -gt $maxInventoryBytes) { Fail }
    if ([string]::IsNullOrWhiteSpace($OutputFile)) {
        Write-Output $inventoryText.TrimEnd("`n")
    } else {
        Write-InventoryFile $OutputFile $inventoryText
        Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_INVENTORY_WRITTEN'
    }
    exit 0
} catch {
    [Console]::Error.WriteLine('SentinelEDR operational Prometheus inventory generation failed')
    exit 4
}
