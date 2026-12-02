[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$PlanFile,
    [Parameter(Mandatory)] [string]$ManifestFile,
    [Parameter(Mandatory)] [string]$InventoryFile,
    [Parameter(Mandatory)] [string]$ScrapeConfigFile,
    [Parameter(Mandatory)] [string]$RulesFile,
    [Parameter(Mandatory)] [string]$RulesTestFile,
    [Parameter(Mandatory)] [string]$MissingRulesFile,
    [Parameter(Mandatory)] [string]$MissingRulesTestFile,
    [Parameter(Mandatory)] [ValidateRange(1, 2592000)] [int]$StaleAfterSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$WarningForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$CriticalForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$UnknownForSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$StaleForSeconds,
    [Parameter(Mandatory)] [ValidateSet('warning', 'critical')] [string]$UnknownSeverity,
    [Parameter(Mandatory)] [ValidateSet('warning', 'critical')] [string]$StaleSeverity,
    [Parameter(Mandatory)] [ValidateRange(1, 3600)] [int]$RulesEvaluationIntervalSeconds,
    [Parameter(Mandatory)] [string]$JobName,
    [Parameter(Mandatory)] [string[]]$ExpectedInstance,
    [Parameter(Mandatory)] [string]$Scheme,
    [Parameter(Mandatory)] [ValidateRange(5, 3600)] [int]$ScrapeIntervalSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 300)] [int]$ScrapeTimeoutSeconds,
    [Parameter(Mandatory)] [ValidateRange(1, 604800)] [int]$MissingForSeconds,
    [Parameter(Mandatory)] [ValidateSet('warning', 'critical')] [string]$MissingSeverity,
    [Parameter(Mandatory)] [ValidateRange(1, 3600)] [int]$MissingEvaluationIntervalSeconds
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$maxFileBytes = 65536
$generatorTimeoutSeconds = 3300

function Exit-Check([string]$Label, [string]$Message, [int]$Code) {
    Write-Output "SENTINELEDR PROMETHEUS DEPLOYMENT PLAN $Label - $Message"
    exit $Code
}

function Unknown {
    Exit-Check 'UNKNOWN' 'managed deployment plan unavailable or invalid' 3
}

function Fail {
    throw 'SentinelEDR operational Prometheus deployment plan validation failed'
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
        while ($job.State -eq 'Running' -or $job.State -eq 'NotStarted') {
            $remaining = [int][Math]::Ceiling(($deadline - [DateTime]::UtcNow).TotalSeconds)
            if ($remaining -le 0) { Fail }
            [void](Wait-Job -Job $job -Timeout ([Math]::Min(30, $remaining)))
        }
        if ($job.State -ne 'Completed' -or [DateTime]::UtcNow -gt $deadline) { Fail }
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

function Get-GeneratorParameters {
    return @{
        ManifestFile = $ManifestFile
        InventoryFile = $InventoryFile
        ScrapeConfigFile = $ScrapeConfigFile
        RulesFile = $RulesFile
        RulesTestFile = $RulesTestFile
        MissingRulesFile = $MissingRulesFile
        MissingRulesTestFile = $MissingRulesTestFile
        StaleAfterSeconds = $StaleAfterSeconds
        WarningForSeconds = $WarningForSeconds
        CriticalForSeconds = $CriticalForSeconds
        UnknownForSeconds = $UnknownForSeconds
        StaleForSeconds = $StaleForSeconds
        UnknownSeverity = $UnknownSeverity
        StaleSeverity = $StaleSeverity
        RulesEvaluationIntervalSeconds = $RulesEvaluationIntervalSeconds
        JobName = $JobName
        ExpectedInstance = $ExpectedInstance
        Scheme = $Scheme
        ScrapeIntervalSeconds = $ScrapeIntervalSeconds
        ScrapeTimeoutSeconds = $ScrapeTimeoutSeconds
        MissingForSeconds = $MissingForSeconds
        MissingSeverity = $MissingSeverity
        MissingEvaluationIntervalSeconds = $MissingEvaluationIntervalSeconds
    }
}

function Test-ArtifactLeaf([string]$Leaf, [string]$Role) {
    if ($Leaf.Length -lt 5 -or $Leaf.Length -gt 224 -or
        $Leaf -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]+$') { Fail }
    switch ($Role) {
        'inventory' {
            if (-not ($Leaf.EndsWith('.inventory.yml', [StringComparison]::OrdinalIgnoreCase) -or
                    $Leaf.EndsWith('.inventory.yaml', [StringComparison]::OrdinalIgnoreCase))) { Fail }
        }
        'scrape_config' {
            if (-not ($Leaf.EndsWith('.scrape.yml', [StringComparison]::OrdinalIgnoreCase) -or
                    $Leaf.EndsWith('.scrape.yaml', [StringComparison]::OrdinalIgnoreCase))) { Fail }
        }
        'rules' {
            if (-not ($Leaf.EndsWith('.rules.yml', [StringComparison]::OrdinalIgnoreCase) -or
                    $Leaf.EndsWith('.rules.yaml', [StringComparison]::OrdinalIgnoreCase)) -or
                $Leaf.EndsWith('.missing.rules.yml', [StringComparison]::OrdinalIgnoreCase) -or
                $Leaf.EndsWith('.missing.rules.yaml', [StringComparison]::OrdinalIgnoreCase)) { Fail }
        }
        'rules_test' {
            if (-not ($Leaf.EndsWith('.test.yml', [StringComparison]::OrdinalIgnoreCase) -or
                    $Leaf.EndsWith('.test.yaml', [StringComparison]::OrdinalIgnoreCase)) -or
                $Leaf.EndsWith('.missing.test.yml', [StringComparison]::OrdinalIgnoreCase) -or
                $Leaf.EndsWith('.missing.test.yaml', [StringComparison]::OrdinalIgnoreCase)) { Fail }
        }
        'missing_rules' {
            if (-not ($Leaf.EndsWith('.missing.rules.yml', [StringComparison]::OrdinalIgnoreCase) -or
                    $Leaf.EndsWith('.missing.rules.yaml', [StringComparison]::OrdinalIgnoreCase))) { Fail }
        }
        'missing_rules_test' {
            if (-not ($Leaf.EndsWith('.missing.test.yml', [StringComparison]::OrdinalIgnoreCase) -or
                    $Leaf.EndsWith('.missing.test.yaml', [StringComparison]::OrdinalIgnoreCase))) { Fail }
        }
        'manifest' {
            if (-not ($Leaf.EndsWith('.deployment.manifest.yml', [StringComparison]::OrdinalIgnoreCase) -or
                    $Leaf.EndsWith('.deployment.manifest.yaml', [StringComparison]::OrdinalIgnoreCase))) { Fail }
        }
        'plan' {
            if (-not ($Leaf.EndsWith('.deployment.plan.yml', [StringComparison]::OrdinalIgnoreCase) -or
                    $Leaf.EndsWith('.deployment.plan.yaml', [StringComparison]::OrdinalIgnoreCase))) { Fail }
        }
        default { Fail }
    }
}

function Get-ManagedFiles {
    $definitions = @(
        [pscustomobject]@{ Role = 'inventory'; Path = $InventoryFile },
        [pscustomobject]@{ Role = 'scrape_config'; Path = $ScrapeConfigFile },
        [pscustomobject]@{ Role = 'rules'; Path = $RulesFile },
        [pscustomobject]@{ Role = 'rules_test'; Path = $RulesTestFile },
        [pscustomobject]@{ Role = 'missing_rules'; Path = $MissingRulesFile },
        [pscustomobject]@{ Role = 'missing_rules_test'; Path = $MissingRulesTestFile },
        [pscustomobject]@{ Role = 'manifest'; Path = $ManifestFile },
        [pscustomobject]@{ Role = 'plan'; Path = $PlanFile }
    )
    $managed = [Collections.Generic.List[object]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $parent = ''
    foreach ($definition in $definitions) {
        if (-not [IO.Path]::IsPathRooted($definition.Path)) { Fail }
        try { $fullPath = [IO.Path]::GetFullPath($definition.Path) } catch { Fail }
        if (-not $seen.Add($fullPath) -or -not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { Fail }
        $leaf = [IO.Path]::GetFileName($fullPath)
        Test-ArtifactLeaf $leaf $definition.Role
        $currentParent = [IO.Path]::GetDirectoryName($fullPath)
        if ([string]::IsNullOrEmpty($parent)) { $parent = $currentParent }
        if ([string]::IsNullOrEmpty($currentParent) -or
            -not $currentParent.Equals($parent, [StringComparison]::OrdinalIgnoreCase)) { Fail }
        $info = Get-Item -LiteralPath $fullPath -Force
        if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $info.Length -lt 64 -or $info.Length -gt $maxFileBytes) { Fail }
        $managed.Add([pscustomobject]@{
                Role = $definition.Role
                Path = $fullPath
                Leaf = $leaf
            })
    }
    $root = [IO.Path]::GetPathRoot($parent)
    if ([string]::IsNullOrEmpty($parent) -or
        $parent.TrimEnd([IO.Path]::DirectorySeparatorChar,
            [IO.Path]::AltDirectorySeparatorChar) -eq
            $root.TrimEnd([IO.Path]::DirectorySeparatorChar,
                [IO.Path]::AltDirectorySeparatorChar) -or
        -not (Test-Path -LiteralPath $parent -PathType Container)) { Fail }
    $parentInfo = Get-Item -LiteralPath $parent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Fail }
    return $managed.ToArray()
}

function Read-StableSnapshot($ManagedFile) {
    $before = Get-Item -LiteralPath $ManagedFile.Path -Force
    if (($before.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $before.Length -lt 64 -or $before.Length -gt $maxFileBytes) { Fail }
    $stream = [IO.File]::Open($ManagedFile.Path, [IO.FileMode]::Open,
        [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ($stream.Length -ne $before.Length -or $stream.Length -gt $maxFileBytes) { Fail }
        $bytes = [byte[]]::new([int]$stream.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $read = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            if ($read -le 0) { Fail }
            $offset += $read
        }
        if ($stream.ReadByte() -ne -1) { Fail }
    } finally { $stream.Dispose() }
    $after = Get-Item -LiteralPath $ManagedFile.Path -Force
    if (($after.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $after.Length -ne $before.Length -or
        $after.LastWriteTimeUtc.Ticks -ne $before.LastWriteTimeUtc.Ticks -or
        $bytes[$bytes.Length - 1] -ne 10 -or
        ($bytes.Length -gt 1 -and $bytes[$bytes.Length - 2] -eq 10)) { Fail }
    foreach ($byte in $bytes) {
        if ($byte -eq 13 -or $byte -gt 127 -or ($byte -lt 32 -and $byte -ne 10)) { Fail }
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash($bytes) } finally { $sha.Dispose() }
    return [pscustomobject]@{
        Role = $ManagedFile.Role
        File = $ManagedFile.Leaf
        Bytes = $bytes.Length
        SHA256 = (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
        LastWriteTicks = $after.LastWriteTimeUtc.Ticks
        Data = $bytes
    }
}

function Get-Snapshots([object[]]$ManagedFiles) {
    $snapshots = [Collections.Generic.List[object]]::new()
    foreach ($managedFile in $ManagedFiles) {
        $snapshots.Add((Read-StableSnapshot $managedFile))
    }
    return $snapshots.ToArray()
}

function Assert-BytesEqual([byte[]]$Left, [byte[]]$Right) {
    if ($Left.Length -ne $Right.Length) { Fail }
    for ($index = 0; $index -lt $Left.Length; $index++) {
        if ($Left[$index] -ne $Right[$index]) { Fail }
    }
}

function Assert-SameSnapshots([object[]]$Before, [object[]]$After) {
    if ($Before.Count -ne $After.Count) { Fail }
    for ($index = 0; $index -lt $Before.Count; $index++) {
        if ($Before[$index].Role -cne $After[$index].Role -or
            $Before[$index].File -cne $After[$index].File -or
            $Before[$index].Bytes -ne $After[$index].Bytes -or
            $Before[$index].SHA256 -cne $After[$index].SHA256 -or
            $Before[$index].LastWriteTicks -ne $After[$index].LastWriteTicks) { Fail }
        Assert-BytesEqual $Before[$index].Data $After[$index].Data
    }
}

function Get-ExpectedPlanBytes([string]$GeneratorPath) {
    $generated = Invoke-RepositoryScript $GeneratorPath (Get-GeneratorParameters) $generatorTimeoutSeconds
    $text = $generated + "`n"
    if ($text -notmatch '^[\x09\x0a\x20-\x7e]+$') { Fail }
    $bytes = [Text.Encoding]::ASCII.GetBytes($text)
    if ($bytes.Length -lt 64 -or $bytes.Length -gt $maxFileBytes) { Fail }
    return $bytes
}

try {
    $managedFiles = @(Get-ManagedFiles)
    $generator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusDeploymentPlan.ps1'
    if (-not (Test-Path -LiteralPath $generator -PathType Leaf)) { Unknown }

    $before = @(Get-Snapshots $managedFiles)
    $expected = @(Get-ExpectedPlanBytes $generator)
    $plan = $before[$before.Count - 1]
    if ($plan.Role -cne 'plan') { Unknown }
    Assert-BytesEqual $plan.Data $expected
    $after = @(Get-Snapshots $managedFiles)
    Assert-SameSnapshots $before $after

    $canonicalScheme = $Scheme.ToLowerInvariant()
    $message = "job=$JobName; scheme=$canonicalScheme; instances=$($ExpectedInstance.Count); " +
        'artifacts=6; gates=9; completed=0; ' +
        "stale_after=${StaleAfterSeconds}s; warning_for=${WarningForSeconds}s; " +
        "critical_for=${CriticalForSeconds}s; unknown_for=${UnknownForSeconds}s,$UnknownSeverity; " +
        "stale_for=${StaleForSeconds}s,$StaleSeverity; " +
        "rules_evaluation_interval=${RulesEvaluationIntervalSeconds}s; " +
        "scrape_interval=${ScrapeIntervalSeconds}s; scrape_timeout=${ScrapeTimeoutSeconds}s; " +
        "missing_for=${MissingForSeconds}s,$MissingSeverity; " +
        "missing_evaluation_interval=${MissingEvaluationIntervalSeconds}s"
    Exit-Check 'OK' $message 0
} catch {
    Unknown
}
