[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$InventoryFile,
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
$sentinel = '# SentinelEDR operational Prometheus scrape config v1 - managed file'
$maxConfigBytes = 65536

function Fail {
    throw 'SentinelEDR operational Prometheus scrape config generation failed'
}

function Invoke-RepositoryScript([string]$ScriptPath, [hashtable]$BoundParameters) {
    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            param($RepositoryScript, $Parameters)
            & $RepositoryScript @Parameters
        } -ArgumentList $ScriptPath, $BoundParameters
        $completed = Wait-Job -Job $job -Timeout 30
        if ($null -eq $completed -or $job.State -ne 'Completed') { Fail }
        $output = @(Receive-Job -Job $job -ErrorAction SilentlyContinue 2>$null)
        if ($output.Count -lt 1) { Fail }
        return ($output -join "`n")
    } finally {
        if ($null -ne $job) {
            if ($job.State -eq 'Running' -or $job.State -eq 'NotStarted') {
                Stop-Job -Job $job -ErrorAction SilentlyContinue
            }
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-InventoryParameters {
    return @{
        InventoryFile = $InventoryFile
        JobName = $JobName
        ExpectedInstance = $ExpectedInstance
        Scheme = $Scheme
        ScrapeIntervalSeconds = $ScrapeIntervalSeconds
        ScrapeTimeoutSeconds = $ScrapeTimeoutSeconds
    }
}

function Test-InventoryPolicy([string]$ValidatorPath) {
    $output = Invoke-RepositoryScript $ValidatorPath (Get-InventoryParameters)
    $canonicalScheme = $Scheme.ToLowerInvariant()
    $expected = "SENTINELEDR PROMETHEUS INVENTORY OK - job=$JobName; scheme=$canonicalScheme; " +
        "interval=${ScrapeIntervalSeconds}s; timeout=${ScrapeTimeoutSeconds}s; " +
        "instances=$($ExpectedInstance.Count)"
    if ($output -cne $expected) { Fail }
}

function Get-CanonicalInstances([string]$GeneratorPath) {
    $parameters = @{
        JobName = $JobName
        ExpectedInstance = $ExpectedInstance
        Scheme = $Scheme
        ScrapeIntervalSeconds = $ScrapeIntervalSeconds
        ScrapeTimeoutSeconds = $ScrapeTimeoutSeconds
    }
    $text = Invoke-RepositoryScript $GeneratorPath $parameters
    $lines = @($text -split "`n")
    $start = [Array]::IndexOf($lines, 'expected_instances:')
    if ($start -ne 9 -or $lines.Count -ne ($ExpectedInstance.Count + 10)) { Fail }
    $instances = [Collections.Generic.List[string]]::new()
    for ($index = $start + 1; $index -lt $lines.Count; $index++) {
        if ($lines[$index] -cnotmatch "^  - '([^']+)'$") { Fail }
        $instances.Add($Matches[1])
    }
    if ($instances.Count -ne $ExpectedInstance.Count) { Fail }
    return $instances.ToArray()
}

function Get-InventoryHash([string]$Path) {
    $before = Get-Item -LiteralPath $Path -Force
    if (($before.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $before.Length -lt 64 -or $before.Length -gt 65536) { Fail }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        [IO.FileShare]::Read)
    try {
        if ($stream.Length -ne $before.Length -or $stream.Length -gt 65536) { Fail }
        $bytes = [byte[]]::new([int]$stream.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $read = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            if ($read -le 0) { Fail }
            $offset += $read
        }
        if ($stream.ReadByte() -ne -1) { Fail }
    } finally { $stream.Dispose() }
    $after = Get-Item -LiteralPath $Path -Force
    if (($after.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $after.Length -ne $before.Length -or
        $after.LastWriteTimeUtc.Ticks -ne $before.LastWriteTimeUtc.Ticks) { Fail }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash($bytes) } finally { $sha.Dispose() }
    return (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Get-ConfigText([string[]]$CanonicalInstances, [string]$InventoryHash) {
    $canonicalScheme = $Scheme.ToLowerInvariant()
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add($sentinel)
    $lines.Add("# inventory_sha256: $InventoryHash")
    $lines.Add('# Candidate only; this file has not been merged into or loaded by Prometheus.')
    $lines.Add('# Authentication, TLS material, labels, relabeling, and URL parameters are intentionally absent.')
    $lines.Add('scrape_configs:')
    $lines.Add("  - job_name: '$JobName'")
    $lines.Add('    honor_labels: false')
    $lines.Add("    scheme: $canonicalScheme")
    $lines.Add('    metrics_path: /metrics')
    $lines.Add("    scrape_interval: ${ScrapeIntervalSeconds}s")
    $lines.Add("    scrape_timeout: ${ScrapeTimeoutSeconds}s")
    $lines.Add('    static_configs:')
    $lines.Add('      - targets:')
    foreach ($instance in $CanonicalInstances) { $lines.Add("          - '$instance'") }
    $lines.Add('')
    return ($lines -join "`n")
}

function Read-ManagedFile([string]$Path) {
    $info = Get-Item -LiteralPath $Path -Force
    if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $info.Length -lt ($sentinel.Length + 1) -or $info.Length -gt $maxConfigBytes) { Fail }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        [IO.FileShare]::Read)
    try {
        if ($stream.Length -ne $info.Length -or $stream.Length -gt $maxConfigBytes) { Fail }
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

function Assert-OutputTarget([string]$Path, [string]$InventoryParent, [bool]$AllowMissing) {
    if (-not [IO.Path]::IsPathRooted($Path)) { Fail }
    try { $fullPath = [IO.Path]::GetFullPath($Path) } catch { Fail }
    $leaf = [IO.Path]::GetFileName($fullPath)
    if (-not ($leaf.EndsWith('.scrape.yml', [StringComparison]::OrdinalIgnoreCase) -or
            $leaf.EndsWith('.scrape.yaml', [StringComparison]::OrdinalIgnoreCase))) { Fail }
    $parent = [IO.Path]::GetDirectoryName($fullPath)
    if ([string]::IsNullOrEmpty($parent) -or
        -not $parent.Equals($InventoryParent, [StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $parent -PathType Container)) { Fail }
    $parentInfo = Get-Item -LiteralPath $parent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Fail }
    if (Test-Path -LiteralPath $fullPath) {
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { Fail }
        Read-ManagedFile $fullPath
    } elseif (-not $AllowMissing) { Fail }
}

function Write-ConfigFile([string]$Path, [string]$InventoryParent, [string]$Text) {
    $fullPath = [IO.Path]::GetFullPath($Path)
    Assert-OutputTarget $fullPath $InventoryParent $true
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
        Assert-OutputTarget $fullPath $InventoryParent $true
        $bytes = [Text.Encoding]::ASCII.GetBytes($Text)
        if ($bytes.Length -lt ($sentinel.Length + 1) -or $bytes.Length -gt $maxConfigBytes) { Fail }
        $stream = [IO.File]::Open($tempPath, [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        if (Test-Path -LiteralPath $fullPath) {
            Assert-OutputTarget $fullPath $InventoryParent $false
            [IO.File]::Replace($tempPath, $fullPath, $backupPath)
        } else {
            [IO.File]::Move($tempPath, $fullPath)
        }
        Assert-OutputTarget $fullPath $InventoryParent $false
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
    if (-not [IO.Path]::IsPathRooted($InventoryFile)) { Fail }
    try { $inventoryPath = [IO.Path]::GetFullPath($InventoryFile) } catch { Fail }
    $inventoryParent = [IO.Path]::GetDirectoryName($inventoryPath)
    $root = [IO.Path]::GetPathRoot($inventoryPath)
    if ([string]::IsNullOrEmpty($inventoryParent) -or
        $inventoryParent.TrimEnd([IO.Path]::DirectorySeparatorChar,
            [IO.Path]::AltDirectorySeparatorChar) -eq
            $root.TrimEnd([IO.Path]::DirectorySeparatorChar,
                [IO.Path]::AltDirectorySeparatorChar) -or
        -not (Test-Path -LiteralPath $inventoryParent -PathType Container)) { Fail }
    $parentInfo = Get-Item -LiteralPath $inventoryParent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Fail }
    if (-not [string]::IsNullOrWhiteSpace($OutputFile)) {
        Assert-OutputTarget $OutputFile $inventoryParent $true
    }
    $validator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusInventory.ps1'
    $inventoryGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusInventory.ps1'
    if (-not (Test-Path -LiteralPath $validator -PathType Leaf) -or
        -not (Test-Path -LiteralPath $inventoryGenerator -PathType Leaf)) { Fail }
    Test-InventoryPolicy $validator
    $canonicalInstances = @(Get-CanonicalInstances $inventoryGenerator)
    $inventoryHash = Get-InventoryHash $inventoryPath
    $configText = Get-ConfigText $canonicalInstances $inventoryHash
    if ($configText -notmatch '^[\x09\x0a\x20-\x7e]+$' -or
        [Text.Encoding]::ASCII.GetByteCount($configText) -gt $maxConfigBytes) { Fail }
    Test-InventoryPolicy $validator
    if ([string]::IsNullOrWhiteSpace($OutputFile)) {
        Write-Output $configText.TrimEnd("`n")
    } else {
        Write-ConfigFile $OutputFile $inventoryParent $configText
        Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_SCRAPE_CONFIG_WRITTEN'
    }
    exit 0
} catch {
    [Console]::Error.WriteLine('SentinelEDR operational Prometheus scrape config generation failed')
    exit 4
}
