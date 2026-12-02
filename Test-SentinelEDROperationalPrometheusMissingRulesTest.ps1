[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$InventoryFile,
    [Parameter(Mandatory)] [string]$MissingRulesFile,
    [Parameter(Mandatory)] [string]$TestFile,
    [Parameter(Mandatory)] [string]$JobName,
    [Parameter(Mandatory)] [string[]]$ExpectedInstance,
    [Parameter(Mandatory)] [string]$Scheme,
    [Parameter(Mandatory)] [ValidateRange(5, 3600)] [int]$ScrapeIntervalSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 300)] [int]$ScrapeTimeoutSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$MissingForSeconds,
    [Parameter(Mandatory)] [ValidateSet('warning', 'critical')] [string]$MissingSeverity,
    [Parameter(Mandatory)] [ValidateRange(1, 3600)] [int]$EvaluationIntervalSeconds
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$maxFixtureBytes = 65536

function Exit-Check([string]$Label, [string]$Message, [int]$Code) {
    Write-Output "SENTINELEDR PROMETHEUS MISSING RULE TEST $Label - $Message"
    exit $Code
}

function Unknown {
    Exit-Check 'UNKNOWN' 'managed missing rule test unavailable or invalid' 3
}

function Fail {
    throw 'SentinelEDR operational Prometheus missing rule test validation failed'
}

function Invoke-RepositoryScript([string]$ScriptPath, [hashtable]$BoundParameters,
    [int]$TimeoutSeconds) {
    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            param($RepositoryScript, $Parameters)
            & $RepositoryScript @Parameters
        } -ArgumentList $ScriptPath, $BoundParameters
        $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
        $completed = $null
        do {
            $remaining = [int][Math]::Ceiling(($deadline - [DateTime]::UtcNow).TotalSeconds)
            if ($remaining -le 0) { break }
            $slice = [Math]::Min(30, $remaining)
            $completed = Wait-Job -Job $job -Timeout $slice
        } while ($null -eq $completed)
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

function Get-MissingRulesParameters {
    return @{
        MissingRulesFile = $MissingRulesFile
        InventoryFile = $InventoryFile
        JobName = $JobName
        ExpectedInstance = $ExpectedInstance
        Scheme = $Scheme
        ScrapeIntervalSeconds = $ScrapeIntervalSeconds
        ScrapeTimeoutSeconds = $ScrapeTimeoutSeconds
        MissingForSeconds = $MissingForSeconds
        MissingSeverity = $MissingSeverity
    }
}

function Test-MissingRulesPolicy([string]$ValidatorPath) {
    $output = Invoke-RepositoryScript $ValidatorPath (Get-MissingRulesParameters) 90
    $canonicalScheme = $Scheme.ToLowerInvariant()
    $expected = "SENTINELEDR PROMETHEUS MISSING RULES OK - job=$JobName; " +
        "scheme=$canonicalScheme; interval=${ScrapeIntervalSeconds}s; " +
        "timeout=${ScrapeTimeoutSeconds}s; instances=$($ExpectedInstance.Count); " +
        "missing_for=${MissingForSeconds}s; severity=$MissingSeverity"
    if ($output -cne $expected) { Fail }
}

function Read-StableFixtureBytes([string]$Path) {
    $before = Get-Item -LiteralPath $Path -Force
    if (($before.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $before.Length -lt 64 -or $before.Length -gt $maxFixtureBytes) { Fail }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        [IO.FileShare]::Read)
    try {
        if ($stream.Length -ne $before.Length -or $stream.Length -gt $maxFixtureBytes) { Fail }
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

function Get-ExpectedFixtureBytes([string]$GeneratorPath) {
    $parameters = Get-MissingRulesParameters
    $parameters.EvaluationIntervalSeconds = $EvaluationIntervalSeconds
    $generated = Invoke-RepositoryScript $GeneratorPath $parameters 180
    $text = $generated + "`n"
    if ($text -notmatch '^[\x09\x0a\x20-\x7e]+$') { Fail }
    $bytes = [Text.Encoding]::ASCII.GetBytes($text)
    if ($bytes.Length -lt 64 -or $bytes.Length -gt $maxFixtureBytes) { Fail }
    return $bytes
}

try {
    if (-not [IO.Path]::IsPathRooted($InventoryFile) -or
        -not [IO.Path]::IsPathRooted($MissingRulesFile) -or
        -not [IO.Path]::IsPathRooted($TestFile)) { Unknown }
    try {
        $inventoryPath = [IO.Path]::GetFullPath($InventoryFile)
        $rulesPath = [IO.Path]::GetFullPath($MissingRulesFile)
        $testPath = [IO.Path]::GetFullPath($TestFile)
    } catch { Unknown }

    $testLeaf = [IO.Path]::GetFileName($testPath)
    if (-not ($testLeaf.EndsWith('.missing.test.yml', [StringComparison]::OrdinalIgnoreCase) -or
            $testLeaf.EndsWith('.missing.test.yaml', [StringComparison]::OrdinalIgnoreCase)) -or
        -not (Test-Path -LiteralPath $inventoryPath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $rulesPath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $testPath -PathType Leaf)) { Unknown }

    $inventoryParent = [IO.Path]::GetDirectoryName($inventoryPath)
    $rulesParent = [IO.Path]::GetDirectoryName($rulesPath)
    $testParent = [IO.Path]::GetDirectoryName($testPath)
    $root = [IO.Path]::GetPathRoot($testPath)
    if ([string]::IsNullOrEmpty($inventoryParent) -or
        [string]::IsNullOrEmpty($rulesParent) -or [string]::IsNullOrEmpty($testParent) -or
        -not $inventoryParent.Equals($testParent, [StringComparison]::OrdinalIgnoreCase) -or
        -not $rulesParent.Equals($testParent, [StringComparison]::OrdinalIgnoreCase) -or
        $testParent.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -eq
            $root.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -or
        -not (Test-Path -LiteralPath $testParent -PathType Container)) { Unknown }
    $parentInfo = Get-Item -LiteralPath $testParent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Unknown }

    $rulesValidator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusMissingRules.ps1'
    $fixtureGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusMissingRulesTest.ps1'
    if (-not (Test-Path -LiteralPath $rulesValidator -PathType Leaf) -or
        -not (Test-Path -LiteralPath $fixtureGenerator -PathType Leaf)) { Unknown }

    Test-MissingRulesPolicy $rulesValidator
    $actual = @(Read-StableFixtureBytes $testPath)
    $expected = @(Get-ExpectedFixtureBytes $fixtureGenerator)
    if ($actual.Count -ne $expected.Count) { Unknown }
    for ($index = 0; $index -lt $actual.Count; $index++) {
        if ($actual[$index] -ne $expected[$index]) { Unknown }
    }
    Test-MissingRulesPolicy $rulesValidator

    $canonicalScheme = $Scheme.ToLowerInvariant()
    $message = "job=$JobName; scheme=$canonicalScheme; interval=${ScrapeIntervalSeconds}s; " +
        "timeout=${ScrapeTimeoutSeconds}s; instances=$($ExpectedInstance.Count); " +
        "missing_for=${MissingForSeconds}s; severity=$MissingSeverity; " +
        "evaluation_interval=${EvaluationIntervalSeconds}s"
    Exit-Check 'OK' $message 0
} catch {
    Unknown
}
