[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$InventoryFile,
    [Parameter(Mandatory)] [string]$MissingRulesFile,
    [Parameter(Mandatory)] [string]$JobName,
    [Parameter(Mandatory)] [string[]]$ExpectedInstance,
    [Parameter(Mandatory)] [string]$Scheme,
    [Parameter(Mandatory)] [ValidateRange(5, 3600)] [int]$ScrapeIntervalSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 300)] [int]$ScrapeTimeoutSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$MissingForSeconds,
    [Parameter(Mandatory)] [ValidateSet('warning', 'critical')] [string]$MissingSeverity,
    [Parameter(Mandatory)] [ValidateRange(1, 3600)] [int]$EvaluationIntervalSeconds,
    [string]$OutputFile = '',
    [ValidateRange(1, 30)] [int]$LockTimeoutSeconds = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$sentinel = '# SentinelEDR operational Prometheus per-instance missing rule tests v1 - managed file'
$maxFixtureBytes = 65536
$maxSamplesPerSeries = 4096
$maxTotalSamples = 32768

function Fail {
    throw 'SentinelEDR operational Prometheus missing rule test generation failed'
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
    $output = Invoke-RepositoryScript $ValidatorPath (Get-MissingRulesParameters) 60
    $canonicalScheme = $Scheme.ToLowerInvariant()
    $expected = "SENTINELEDR PROMETHEUS MISSING RULES OK - job=$JobName; " +
        "scheme=$canonicalScheme; interval=${ScrapeIntervalSeconds}s; " +
        "timeout=${ScrapeTimeoutSeconds}s; instances=$($ExpectedInstance.Count); " +
        "missing_for=${MissingForSeconds}s; severity=$MissingSeverity"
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
    $text = Invoke-RepositoryScript $GeneratorPath $parameters 30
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

function Get-ManagedPaths {
    if (-not [IO.Path]::IsPathRooted($InventoryFile) -or
        -not [IO.Path]::IsPathRooted($MissingRulesFile)) { Fail }
    try {
        $inventoryPath = [IO.Path]::GetFullPath($InventoryFile)
        $rulesPath = [IO.Path]::GetFullPath($MissingRulesFile)
    } catch { Fail }
    $rulesLeaf = [IO.Path]::GetFileName($rulesPath)
    if (-not [Text.RegularExpressions.Regex]::IsMatch($rulesLeaf,
            '^[A-Za-z0-9][A-Za-z0-9._-]{0,191}\.missing\.rules\.ya?ml$',
            ([Text.RegularExpressions.RegexOptions]::CultureInvariant -bor
                [Text.RegularExpressions.RegexOptions]::IgnoreCase)) -or
        -not (Test-Path -LiteralPath $inventoryPath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $rulesPath -PathType Leaf)) { Fail }
    $inventoryParent = [IO.Path]::GetDirectoryName($inventoryPath)
    $rulesParent = [IO.Path]::GetDirectoryName($rulesPath)
    $root = [IO.Path]::GetPathRoot($rulesPath)
    if ([string]::IsNullOrEmpty($inventoryParent) -or [string]::IsNullOrEmpty($rulesParent) -or
        -not $inventoryParent.Equals($rulesParent, [StringComparison]::OrdinalIgnoreCase) -or
        $rulesParent.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -eq
            $root.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) -or
        -not (Test-Path -LiteralPath $rulesParent -PathType Container)) { Fail }
    $parentInfo = Get-Item -LiteralPath $rulesParent -Force
    $rulesInfo = Get-Item -LiteralPath $rulesPath -Force
    if (($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        ($rulesInfo.Attributes -band [IO.FileAttributes]::ReparsePoint)) { Fail }
    return [pscustomobject]@{
        Inventory = $inventoryPath
        Rules = $rulesPath
        Parent = $rulesParent
        RulesLeaf = $rulesLeaf
    }
}

function Get-MissingValues([int]$RecoveryIndex) {
    $sampleCount = $RecoveryIndex + 1
    if ($RecoveryIndex -lt 2 -or $sampleCount -gt $maxSamplesPerSeries) { Fail }
    $values = [Collections.Generic.List[string]]::new($sampleCount)
    for ($index = 0; $index -lt $RecoveryIndex; $index++) { $values.Add('_') }
    $values.Add('1')
    return ($values -join ' ')
}

function Add-ExpectedAlerts([Collections.Generic.List[string]]$Lines, [int]$EvalIndex,
    [string[]]$CanonicalInstances, [bool]$Expected) {
    $Lines.Add("      - eval_time: $($EvalIndex * $EvaluationIntervalSeconds)s")
    $Lines.Add('        alertname: SentinelEDROperationalTargetMissing')
    if (-not $Expected) {
        $Lines.Add('        exp_alerts: []')
        return
    }
    $Lines.Add('        exp_alerts:')
    foreach ($instance in $CanonicalInstances) {
        $Lines.Add('          - exp_labels:')
        $Lines.Add("              job: '$JobName'")
        $Lines.Add("              instance: '$instance'")
        $Lines.Add("              severity: $MissingSeverity")
        $Lines.Add("              sentineledr_job: '$JobName'")
        $Lines.Add("              sentineledr_expected_instance: '$instance'")
        $Lines.Add('            exp_annotations:')
        $Lines.Add('              summary: SentinelEDR operational scrape target is missing.')
        $Lines.Add('              description: An exact expected SentinelEDR operational scrape target has no up series.')
    }
}

function Get-FixtureText([string]$RulesLeaf, [string[]]$CanonicalInstances) {
    $fireIndex = [int][Math]::Ceiling(
        [double]$MissingForSeconds / [double]$EvaluationIntervalSeconds)
    $preFireIndex = $fireIndex - 1
    $recoveryIndex = $fireIndex + 1
    $sampleCount = $recoveryIndex + 1
    if ([long]$sampleCount * [long]$CanonicalInstances.Count -gt $maxTotalSamples) { Fail }
    $values = Get-MissingValues $recoveryIndex

    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add($sentinel)
    $lines.Add('# Generated only; save beside the managed missing rules file before running promtool manually.')
    $lines.Add('# All exact expected targets are absent together, then recover together after the firing check.')
    $lines.Add('rule_files:')
    $lines.Add("  - '$RulesLeaf'")
    $lines.Add("evaluation_interval: ${EvaluationIntervalSeconds}s")
    $lines.Add('tests:')
    $lines.Add('  - name: all expected targets missing pending firing recovery')
    $lines.Add("    interval: ${EvaluationIntervalSeconds}s")
    $lines.Add('    input_series:')
    foreach ($instance in $CanonicalInstances) {
        $lines.Add("      - series: 'up{job=`"$JobName`",instance=`"$instance`"}'")
        $lines.Add("        values: '$values'")
    }
    $lines.Add('    alert_rule_test:')
    Add-ExpectedAlerts $lines $preFireIndex $CanonicalInstances $false
    Add-ExpectedAlerts $lines $fireIndex $CanonicalInstances $true
    Add-ExpectedAlerts $lines $recoveryIndex $CanonicalInstances $false
    $lines.Add('')
    return ($lines -join "`n")
}

function Read-ManagedFixture([string]$Path) {
    $info = Get-Item -LiteralPath $Path -Force
    if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $info.Length -lt ($sentinel.Length + 1) -or $info.Length -gt $maxFixtureBytes) { Fail }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        [IO.FileShare]::Read)
    try {
        if ($stream.Length -ne $info.Length -or $stream.Length -gt $maxFixtureBytes) { Fail }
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

function Assert-OutputTarget([string]$Path, [string]$ManagedParent, [bool]$AllowMissing) {
    if (-not [IO.Path]::IsPathRooted($Path)) { Fail }
    try { $fullPath = [IO.Path]::GetFullPath($Path) } catch { Fail }
    $leaf = [IO.Path]::GetFileName($fullPath)
    if (-not ($leaf.EndsWith('.missing.test.yml', [StringComparison]::OrdinalIgnoreCase) -or
            $leaf.EndsWith('.missing.test.yaml', [StringComparison]::OrdinalIgnoreCase))) { Fail }
    $parent = [IO.Path]::GetDirectoryName($fullPath)
    if (-not $parent.Equals($ManagedParent, [StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $parent -PathType Container)) { Fail }
    $parentInfo = Get-Item -LiteralPath $parent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Fail }
    if (Test-Path -LiteralPath $fullPath) {
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { Fail }
        Read-ManagedFixture $fullPath
    } elseif (-not $AllowMissing) { Fail }
}

function Write-FixtureFile([string]$Path, [string]$ManagedParent, [string]$Text) {
    $fullPath = [IO.Path]::GetFullPath($Path)
    Assert-OutputTarget $fullPath $ManagedParent $true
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
        Assert-OutputTarget $fullPath $ManagedParent $true
        $bytes = [Text.Encoding]::ASCII.GetBytes($Text)
        if ($bytes.Length -lt ($sentinel.Length + 1) -or $bytes.Length -gt $maxFixtureBytes) { Fail }
        $stream = [IO.File]::Open($tempPath, [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        if (Test-Path -LiteralPath $fullPath) {
            Assert-OutputTarget $fullPath $ManagedParent $false
            [IO.File]::Replace($tempPath, $fullPath, $backupPath)
        } else {
            [IO.File]::Move($tempPath, $fullPath)
        }
        Assert-OutputTarget $fullPath $ManagedParent $false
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
    $paths = Get-ManagedPaths
    if (-not [string]::IsNullOrWhiteSpace($OutputFile)) {
        Assert-OutputTarget $OutputFile $paths.Parent $true
    }
    $validator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusMissingRules.ps1'
    $inventoryGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusInventory.ps1'
    if (-not (Test-Path -LiteralPath $validator -PathType Leaf) -or
        -not (Test-Path -LiteralPath $inventoryGenerator -PathType Leaf)) { Fail }
    Test-MissingRulesPolicy $validator
    $canonicalInstances = @(Get-CanonicalInstances $inventoryGenerator)
    $fixtureText = Get-FixtureText $paths.RulesLeaf $canonicalInstances
    if ($fixtureText -notmatch '^[\x09\x0a\x20-\x7e]+$' -or
        [Text.Encoding]::ASCII.GetByteCount($fixtureText) -gt $maxFixtureBytes) { Fail }
    Test-MissingRulesPolicy $validator
    if ([string]::IsNullOrWhiteSpace($OutputFile)) {
        Write-Output $fixtureText.TrimEnd("`n")
    } else {
        Write-FixtureFile $OutputFile $paths.Parent $fixtureText
        Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULE_TEST_WRITTEN'
    }
    exit 0
} catch {
    [Console]::Error.WriteLine('SentinelEDR operational Prometheus missing rule test generation failed')
    exit 4
}
