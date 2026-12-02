[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$MissingRulesFile,
    [Parameter(Mandatory)] [string]$InventoryFile,
    [Parameter(Mandatory)] [string]$JobName,
    [Parameter(Mandatory)] [string[]]$ExpectedInstance,
    [Parameter(Mandatory)] [string]$Scheme,
    [Parameter(Mandatory)] [ValidateRange(5, 3600)] [int]$ScrapeIntervalSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 300)] [int]$ScrapeTimeoutSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$MissingForSeconds,
    [Parameter(Mandatory)] [ValidateSet('warning', 'critical')] [string]$MissingSeverity
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$maxRuleBytes = 65536

function Exit-Check([string]$Label, [string]$Message, [int]$Code) {
    Write-Output "SENTINELEDR PROMETHEUS MISSING RULES $Label - $Message"
    exit $Code
}

function Unknown {
    Exit-Check 'UNKNOWN' 'managed missing rules unavailable or invalid' 3
}

function Fail {
    throw 'SentinelEDR operational Prometheus missing rules validation failed'
}

function Invoke-RepositoryScript([string]$ScriptPath, [hashtable]$BoundParameters,
    [int]$TimeoutSeconds) {
    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            param($RepositoryScript, $Parameters)
            & $RepositoryScript @Parameters
        } -ArgumentList $ScriptPath, $BoundParameters
        $completed = Wait-Job -Job $job -Timeout $TimeoutSeconds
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
    $output = Invoke-RepositoryScript $ValidatorPath (Get-InventoryParameters) 30
    $canonicalScheme = $Scheme.ToLowerInvariant()
    $expected = "SENTINELEDR PROMETHEUS INVENTORY OK - job=$JobName; scheme=$canonicalScheme; " +
        "interval=${ScrapeIntervalSeconds}s; timeout=${ScrapeTimeoutSeconds}s; " +
        "instances=$($ExpectedInstance.Count)"
    if ($output -cne $expected) { Fail }
}

function Read-StableRuleBytes([string]$Path) {
    $before = Get-Item -LiteralPath $Path -Force
    if (($before.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $before.Length -lt 64 -or $before.Length -gt $maxRuleBytes) { Fail }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        [IO.FileShare]::Read)
    try {
        if ($stream.Length -ne $before.Length -or $stream.Length -gt $maxRuleBytes) { Fail }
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
        $after.LastWriteTimeUtc.Ticks -ne $before.LastWriteTimeUtc.Ticks -or
        $bytes[$bytes.Length - 1] -ne 10 -or
        ($bytes.Length -gt 1 -and $bytes[$bytes.Length - 2] -eq 10)) { Fail }
    foreach ($byte in $bytes) {
        if ($byte -eq 13 -or $byte -gt 127 -or ($byte -lt 32 -and $byte -ne 10)) { Fail }
    }
    return $bytes
}

function Get-ExpectedRuleBytes([string]$GeneratorPath) {
    $parameters = Get-InventoryParameters
    $parameters.MissingForSeconds = $MissingForSeconds
    $parameters.MissingSeverity = $MissingSeverity
    $generated = Invoke-RepositoryScript $GeneratorPath $parameters 60
    $text = $generated + "`n"
    if ($text -notmatch '^[\x09\x0a\x20-\x7e]+$') { Fail }
    $bytes = [Text.Encoding]::ASCII.GetBytes($text)
    if ($bytes.Length -lt 64 -or $bytes.Length -gt $maxRuleBytes) { Fail }
    return $bytes
}

try {
    if (-not [IO.Path]::IsPathRooted($MissingRulesFile) -or
        -not [IO.Path]::IsPathRooted($InventoryFile)) { Unknown }
    try {
        $rulePath = [IO.Path]::GetFullPath($MissingRulesFile)
        $inventoryPath = [IO.Path]::GetFullPath($InventoryFile)
    } catch { Unknown }

    $leaf = [IO.Path]::GetFileName($rulePath)
    if (-not ($leaf.EndsWith('.missing.rules.yml', [StringComparison]::OrdinalIgnoreCase) -or
            $leaf.EndsWith('.missing.rules.yaml', [StringComparison]::OrdinalIgnoreCase)) -or
        -not (Test-Path -LiteralPath $rulePath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $inventoryPath -PathType Leaf)) { Unknown }

    $ruleParent = [IO.Path]::GetDirectoryName($rulePath)
    $inventoryParent = [IO.Path]::GetDirectoryName($inventoryPath)
    $root = [IO.Path]::GetPathRoot($rulePath)
    if ([string]::IsNullOrEmpty($ruleParent) -or [string]::IsNullOrEmpty($inventoryParent) -or
        -not $ruleParent.Equals($inventoryParent, [StringComparison]::OrdinalIgnoreCase) -or
        $ruleParent.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -eq
            $root.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -or
        -not (Test-Path -LiteralPath $ruleParent -PathType Container)) { Unknown }
    $parentInfo = Get-Item -LiteralPath $ruleParent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Unknown }

    $inventoryValidator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusInventory.ps1'
    $ruleGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusMissingRules.ps1'
    if (-not (Test-Path -LiteralPath $inventoryValidator -PathType Leaf) -or
        -not (Test-Path -LiteralPath $ruleGenerator -PathType Leaf)) { Unknown }

    Test-InventoryPolicy $inventoryValidator
    $actual = @(Read-StableRuleBytes $rulePath)
    $expected = @(Get-ExpectedRuleBytes $ruleGenerator)
    if ($actual.Count -ne $expected.Count) { Unknown }
    for ($index = 0; $index -lt $actual.Count; $index++) {
        if ($actual[$index] -ne $expected[$index]) { Unknown }
    }
    Test-InventoryPolicy $inventoryValidator

    $canonicalScheme = $Scheme.ToLowerInvariant()
    $message = "job=$JobName; scheme=$canonicalScheme; interval=${ScrapeIntervalSeconds}s; " +
        "timeout=${ScrapeTimeoutSeconds}s; instances=$($ExpectedInstance.Count); " +
        "missing_for=${MissingForSeconds}s; severity=$MissingSeverity"
    Exit-Check 'OK' $message 0
} catch {
    Unknown
}
