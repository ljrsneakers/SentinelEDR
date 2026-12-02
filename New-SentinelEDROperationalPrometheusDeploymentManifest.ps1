[CmdletBinding()]
param(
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
    [Parameter(Mandatory)] [ValidateRange(1, 3600)] [int]$MissingEvaluationIntervalSeconds,
    [string]$OutputFile = '',
    [ValidateRange(1, 30)] [int]$LockTimeoutSeconds = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$sentinel = '# SentinelEDR operational Prometheus offline deployment manifest v1 - managed file'
$maxArtifactBytes = 65536
$maxManifestBytes = 65536

function Fail {
    throw 'SentinelEDR operational Prometheus deployment manifest generation failed'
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

function Get-RulesTestParameters {
    return @{
        RulesFile = $RulesFile
        TestFile = $RulesTestFile
        StaleAfterSeconds = $StaleAfterSeconds
        WarningForSeconds = $WarningForSeconds
        CriticalForSeconds = $CriticalForSeconds
        UnknownForSeconds = $UnknownForSeconds
        StaleForSeconds = $StaleForSeconds
        UnknownSeverity = $UnknownSeverity
        StaleSeverity = $StaleSeverity
        EvaluationIntervalSeconds = $RulesEvaluationIntervalSeconds
    }
}

function Get-MissingTestParameters {
    return @{
        InventoryFile = $InventoryFile
        MissingRulesFile = $MissingRulesFile
        TestFile = $MissingRulesTestFile
        JobName = $JobName
        ExpectedInstance = $ExpectedInstance
        Scheme = $Scheme
        ScrapeIntervalSeconds = $ScrapeIntervalSeconds
        ScrapeTimeoutSeconds = $ScrapeTimeoutSeconds
        MissingForSeconds = $MissingForSeconds
        MissingSeverity = $MissingSeverity
        EvaluationIntervalSeconds = $MissingEvaluationIntervalSeconds
    }
}

function Get-ScrapeParameters {
    return @{
        ScrapeConfigFile = $ScrapeConfigFile
        InventoryFile = $InventoryFile
        JobName = $JobName
        ExpectedInstance = $ExpectedInstance
        Scheme = $Scheme
        ScrapeIntervalSeconds = $ScrapeIntervalSeconds
        ScrapeTimeoutSeconds = $ScrapeTimeoutSeconds
    }
}

function Test-UpstreamPolicies([string]$RulesTestValidator,
    [string]$MissingTestValidator, [string]$ScrapeValidator) {
    $rulesOutput = Invoke-RepositoryScript $RulesTestValidator (Get-RulesTestParameters) 120
    $expectedRules = "SENTINELEDR PROMETHEUS RULE TEST OK - stale_after=${StaleAfterSeconds}s; " +
        "warning_for=${WarningForSeconds}s; critical_for=${CriticalForSeconds}s; " +
        "unknown_for=${UnknownForSeconds}s,$UnknownSeverity; " +
        "stale_for=${StaleForSeconds}s,$StaleSeverity; " +
        "evaluation_interval=${RulesEvaluationIntervalSeconds}s"
    if ($rulesOutput -cne $expectedRules) { Fail }

    $missingOutput = Invoke-RepositoryScript $MissingTestValidator (Get-MissingTestParameters) 240
    $canonicalScheme = $Scheme.ToLowerInvariant()
    $expectedMissing = "SENTINELEDR PROMETHEUS MISSING RULE TEST OK - job=$JobName; " +
        "scheme=$canonicalScheme; interval=${ScrapeIntervalSeconds}s; " +
        "timeout=${ScrapeTimeoutSeconds}s; instances=$($ExpectedInstance.Count); " +
        "missing_for=${MissingForSeconds}s; severity=$MissingSeverity; " +
        "evaluation_interval=${MissingEvaluationIntervalSeconds}s"
    if ($missingOutput -cne $expectedMissing) { Fail }

    $scrapeOutput = Invoke-RepositoryScript $ScrapeValidator (Get-ScrapeParameters) 120
    $expectedScrape = "SENTINELEDR PROMETHEUS SCRAPE CONFIG OK - job=$JobName; " +
        "scheme=$canonicalScheme; interval=${ScrapeIntervalSeconds}s; " +
        "timeout=${ScrapeTimeoutSeconds}s; instances=$($ExpectedInstance.Count)"
    if ($scrapeOutput -cne $expectedScrape) { Fail }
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
        default { Fail }
    }
}

function Get-ManagedArtifacts {
    $definitions = @(
        [pscustomobject]@{ Role = 'inventory'; Path = $InventoryFile; Purpose = 'authority' },
        [pscustomobject]@{ Role = 'scrape_config'; Path = $ScrapeConfigFile; Purpose = 'deployable-candidate' },
        [pscustomobject]@{ Role = 'rules'; Path = $RulesFile; Purpose = 'deployable-candidate' },
        [pscustomobject]@{ Role = 'rules_test'; Path = $RulesTestFile; Purpose = 'validation-only' },
        [pscustomobject]@{ Role = 'missing_rules'; Path = $MissingRulesFile; Purpose = 'deployable-candidate' },
        [pscustomobject]@{ Role = 'missing_rules_test'; Path = $MissingRulesTestFile; Purpose = 'validation-only' }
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
        $fileInfo = Get-Item -LiteralPath $fullPath -Force
        if (($fileInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $fileInfo.Length -lt 64 -or $fileInfo.Length -gt $maxArtifactBytes) { Fail }
        $managed.Add([pscustomobject]@{
                Role = $definition.Role
                Purpose = $definition.Purpose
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
    return [pscustomobject]@{ Parent = $parent; Items = $managed.ToArray() }
}

function Read-ArtifactFact($Artifact) {
    $before = Get-Item -LiteralPath $Artifact.Path -Force
    if (($before.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $before.Length -lt 64 -or $before.Length -gt $maxArtifactBytes) { Fail }
    $stream = [IO.File]::Open($Artifact.Path, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        [IO.FileShare]::Read)
    try {
        if ($stream.Length -ne $before.Length -or $stream.Length -gt $maxArtifactBytes) { Fail }
        $bytes = [byte[]]::new([int]$stream.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $read = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            if ($read -le 0) { Fail }
            $offset += $read
        }
        if ($stream.ReadByte() -ne -1) { Fail }
    } finally { $stream.Dispose() }
    $after = Get-Item -LiteralPath $Artifact.Path -Force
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
        Role = $Artifact.Role
        Purpose = $Artifact.Purpose
        File = $Artifact.Leaf
        Bytes = $bytes.Length
        SHA256 = (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
    }
}

function Get-ArtifactFacts([object[]]$Artifacts) {
    $facts = [Collections.Generic.List[object]]::new()
    foreach ($artifact in $Artifacts) { $facts.Add((Read-ArtifactFact $artifact)) }
    return $facts.ToArray()
}

function Assert-SameFacts([object[]]$Before, [object[]]$After) {
    if ($Before.Count -ne $After.Count) { Fail }
    for ($index = 0; $index -lt $Before.Count; $index++) {
        if ($Before[$index].Role -cne $After[$index].Role -or
            $Before[$index].Purpose -cne $After[$index].Purpose -or
            $Before[$index].File -cne $After[$index].File -or
            $Before[$index].Bytes -ne $After[$index].Bytes -or
            $Before[$index].SHA256 -cne $After[$index].SHA256) { Fail }
    }
}

function Get-ManifestText([object[]]$Facts) {
    $canonicalScheme = $Scheme.ToLowerInvariant()
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add($sentinel)
    $lines.Add('# Offline candidate only; this file does not authorize or apply a deployment.')
    $lines.Add('# Absolute paths, target identities, credentials, timestamps, and runtime actions are omitted.')
    $lines.Add('schema: sentineledr-operational-prometheus-offline-deployment/v1')
    $lines.Add('deployment_authorized: false')
    $lines.Add('runtime_applied: false')
    $lines.Add('policy:')
    $lines.Add("  job_name: '$JobName'")
    $lines.Add("  instance_count: $($ExpectedInstance.Count)")
    $lines.Add("  scheme: $canonicalScheme")
    $lines.Add('  metrics_path: /metrics')
    $lines.Add("  scrape_interval: ${ScrapeIntervalSeconds}s")
    $lines.Add("  scrape_timeout: ${ScrapeTimeoutSeconds}s")
    $lines.Add("  stale_after: ${StaleAfterSeconds}s")
    $lines.Add("  warning_for: ${WarningForSeconds}s")
    $lines.Add("  critical_for: ${CriticalForSeconds}s")
    $lines.Add("  unknown_for: ${UnknownForSeconds}s")
    $lines.Add("  unknown_severity: $UnknownSeverity")
    $lines.Add("  stale_for: ${StaleForSeconds}s")
    $lines.Add("  stale_severity: $StaleSeverity")
    $lines.Add("  rules_evaluation_interval: ${RulesEvaluationIntervalSeconds}s")
    $lines.Add("  missing_for: ${MissingForSeconds}s")
    $lines.Add("  missing_severity: $MissingSeverity")
    $lines.Add("  missing_evaluation_interval: ${MissingEvaluationIntervalSeconds}s")
    $lines.Add('artifacts:')
    foreach ($fact in $Facts) {
        $lines.Add("  - role: $($fact.Role)")
        $lines.Add("    purpose: $($fact.Purpose)")
        $lines.Add("    file: '$($fact.File)'")
        $lines.Add("    bytes: $($fact.Bytes)")
        $lines.Add("    sha256: $($fact.SHA256)")
    }
    $lines.Add('')
    return ($lines -join "`n")
}

function Read-ManagedManifest([string]$Path) {
    $info = Get-Item -LiteralPath $Path -Force
    if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $info.Length -lt ($sentinel.Length + 1) -or $info.Length -gt $maxManifestBytes) { Fail }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        [IO.FileShare]::Read)
    try {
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
    if (-not ($leaf.EndsWith('.deployment.manifest.yml', [StringComparison]::OrdinalIgnoreCase) -or
            $leaf.EndsWith('.deployment.manifest.yaml', [StringComparison]::OrdinalIgnoreCase))) { Fail }
    $parent = [IO.Path]::GetDirectoryName($fullPath)
    if ([string]::IsNullOrEmpty($parent) -or
        -not $parent.Equals($ManagedParent, [StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $parent -PathType Container)) { Fail }
    $parentInfo = Get-Item -LiteralPath $parent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Fail }
    if (Test-Path -LiteralPath $fullPath) {
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { Fail }
        Read-ManagedManifest $fullPath
    } elseif (-not $AllowMissing) { Fail }
}

function Write-ManifestFile([string]$Path, [string]$ManagedParent, [string]$Text) {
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
        if ($bytes.Length -lt ($sentinel.Length + 1) -or $bytes.Length -gt $maxManifestBytes) { Fail }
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
    $managed = Get-ManagedArtifacts
    if (-not [string]::IsNullOrWhiteSpace($OutputFile)) {
        Assert-OutputTarget $OutputFile $managed.Parent $true
    }
    $rulesTestValidator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusRulesTest.ps1'
    $missingTestValidator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusMissingRulesTest.ps1'
    $scrapeValidator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusScrapeConfig.ps1'
    if (-not (Test-Path -LiteralPath $rulesTestValidator -PathType Leaf) -or
        -not (Test-Path -LiteralPath $missingTestValidator -PathType Leaf) -or
        -not (Test-Path -LiteralPath $scrapeValidator -PathType Leaf)) { Fail }

    Test-UpstreamPolicies $rulesTestValidator $missingTestValidator $scrapeValidator
    $factsBefore = @(Get-ArtifactFacts $managed.Items)
    $manifestText = Get-ManifestText $factsBefore
    if ($manifestText -notmatch '^[\x09\x0a\x20-\x7e]+$' -or
        [Text.Encoding]::ASCII.GetByteCount($manifestText) -gt $maxManifestBytes) { Fail }
    Test-UpstreamPolicies $rulesTestValidator $missingTestValidator $scrapeValidator
    $factsAfter = @(Get-ArtifactFacts $managed.Items)
    Assert-SameFacts $factsBefore $factsAfter

    if ([string]::IsNullOrWhiteSpace($OutputFile)) {
        Write-Output $manifestText.TrimEnd("`n")
    } else {
        Write-ManifestFile $OutputFile $managed.Parent $manifestText
        Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_DEPLOYMENT_MANIFEST_WRITTEN'
    }
    exit 0
} catch {
    [Console]::Error.WriteLine('SentinelEDR operational Prometheus deployment manifest generation failed')
    exit 4
}
