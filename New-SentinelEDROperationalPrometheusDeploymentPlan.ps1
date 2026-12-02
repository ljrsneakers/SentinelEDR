[CmdletBinding()]
param(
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
    [Parameter(Mandatory)] [ValidateRange(1, 3600)] [int]$MissingEvaluationIntervalSeconds,
    [string]$OutputFile = '',
    [ValidateRange(1, 30)] [int]$LockTimeoutSeconds = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$sentinel = '# SentinelEDR operational Prometheus offline human deployment plan v1 - managed file'
$maxFileBytes = 65536
$validatorTimeoutSeconds = 1500

function Fail {
    throw 'SentinelEDR operational Prometheus deployment plan generation failed'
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

function Get-ValidatorParameters {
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

function Get-ExpectedValidatorOutput {
    $canonicalScheme = $Scheme.ToLowerInvariant()
    return "SENTINELEDR PROMETHEUS DEPLOYMENT MANIFEST OK - " +
        "job=$JobName; scheme=$canonicalScheme; instances=$($ExpectedInstance.Count); artifacts=6; " +
        "stale_after=${StaleAfterSeconds}s; warning_for=${WarningForSeconds}s; " +
        "critical_for=${CriticalForSeconds}s; unknown_for=${UnknownForSeconds}s,$UnknownSeverity; " +
        "stale_for=${StaleForSeconds}s,$StaleSeverity; " +
        "rules_evaluation_interval=${RulesEvaluationIntervalSeconds}s; " +
        "scrape_interval=${ScrapeIntervalSeconds}s; scrape_timeout=${ScrapeTimeoutSeconds}s; " +
        "missing_for=${MissingForSeconds}s,$MissingSeverity; " +
        "missing_evaluation_interval=${MissingEvaluationIntervalSeconds}s"
}

function Test-ManifestPolicy([string]$ValidatorPath) {
    $output = Invoke-RepositoryScript $ValidatorPath (Get-ValidatorParameters) $validatorTimeoutSeconds
    if ($output -cne (Get-ExpectedValidatorOutput)) { Fail }
}

function Test-SourceLeaf([string]$Leaf, [string]$Role) {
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
        default { Fail }
    }
}

function Get-ManagedSources {
    $definitions = @(
        [pscustomobject]@{ Role = 'inventory'; Path = $InventoryFile },
        [pscustomobject]@{ Role = 'scrape_config'; Path = $ScrapeConfigFile },
        [pscustomobject]@{ Role = 'rules'; Path = $RulesFile },
        [pscustomobject]@{ Role = 'rules_test'; Path = $RulesTestFile },
        [pscustomobject]@{ Role = 'missing_rules'; Path = $MissingRulesFile },
        [pscustomobject]@{ Role = 'missing_rules_test'; Path = $MissingRulesTestFile },
        [pscustomobject]@{ Role = 'manifest'; Path = $ManifestFile }
    )
    $sources = [Collections.Generic.List[object]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $parent = ''
    foreach ($definition in $definitions) {
        if (-not [IO.Path]::IsPathRooted($definition.Path)) { Fail }
        try { $fullPath = [IO.Path]::GetFullPath($definition.Path) } catch { Fail }
        if (-not $seen.Add($fullPath) -or -not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { Fail }
        $leaf = [IO.Path]::GetFileName($fullPath)
        Test-SourceLeaf $leaf $definition.Role
        $currentParent = [IO.Path]::GetDirectoryName($fullPath)
        if ([string]::IsNullOrEmpty($parent)) { $parent = $currentParent }
        if ([string]::IsNullOrEmpty($currentParent) -or
            -not $currentParent.Equals($parent, [StringComparison]::OrdinalIgnoreCase)) { Fail }
        $info = Get-Item -LiteralPath $fullPath -Force
        if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $info.Length -lt 64 -or $info.Length -gt $maxFileBytes) { Fail }
        $sources.Add([pscustomobject]@{ Role = $definition.Role; Path = $fullPath; Leaf = $leaf })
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
    return [pscustomobject]@{ Parent = $parent; Items = $sources.ToArray() }
}

function Read-StableManifestFact($Manifest) {
    $before = Get-Item -LiteralPath $Manifest.Path -Force
    if (($before.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $before.Length -lt 64 -or $before.Length -gt $maxFileBytes) { Fail }
    $stream = [IO.File]::Open($Manifest.Path, [IO.FileMode]::Open,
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
    $after = Get-Item -LiteralPath $Manifest.Path -Force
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
        File = $Manifest.Leaf
        Bytes = $bytes.Length
        SHA256 = (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
        Data = $bytes
    }
}

function Assert-SameManifestFact($Before, $After) {
    if ($Before.File -cne $After.File -or $Before.Bytes -ne $After.Bytes -or
        $Before.SHA256 -cne $After.SHA256 -or $Before.Data.Length -ne $After.Data.Length) { Fail }
    for ($index = 0; $index -lt $Before.Data.Length; $index++) {
        if ($Before.Data[$index] -ne $After.Data[$index]) { Fail }
    }
}

function Get-PlanText($ManifestFact) {
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add($sentinel)
    $lines.Add('# Human-gated handoff only; this file does not authorize or apply a deployment.')
    $lines.Add('# Paths, commands, credentials, operator identities, timestamps, and runtime results are omitted.')
    $lines.Add('schema: sentineledr-operational-prometheus-offline-deployment-plan/v1')
    $lines.Add('plan_stage: pre-deployment')
    $lines.Add('execution_mode: human-only')
    $lines.Add('deployment_authorized: false')
    $lines.Add('runtime_applied: false')
    $lines.Add('approval_record_present: false')
    $lines.Add('source_manifest:')
    $lines.Add("  file: '$($ManifestFact.File)'")
    $lines.Add("  bytes: $($ManifestFact.Bytes)")
    $lines.Add("  sha256: $($ManifestFact.SHA256)")
    $lines.Add('gates_total: 9')
    $lines.Add('gates_completed: 0')
    $lines.Add('gates:')
    foreach ($gate in @('manifest_revalidation', 'trusted_promtool_verification',
            'offline_rules_validation', 'backup_and_rollback_readiness',
            'explicit_human_approval', 'manual_config_merge', 'manual_reload',
            'post_deploy_runtime_verification', 'rollback_if_needed')) {
        $lines.Add("  - id: $gate")
        $lines.Add('    state: not-performed')
    }
    $lines.Add('')
    return ($lines -join "`n")
}

function Read-ManagedPlan([string]$Path) {
    $info = Get-Item -LiteralPath $Path -Force
    if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $info.Length -lt ($sentinel.Length + 1) -or $info.Length -gt $maxFileBytes) { Fail }
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -ne $info.Length -or $bytes[$bytes.Length - 1] -ne 10 -or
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
    if ($leaf.Length -lt 5 -or $leaf.Length -gt 224 -or
        $leaf -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]+$' -or
        -not ($leaf.EndsWith('.deployment.plan.yml', [StringComparison]::OrdinalIgnoreCase) -or
            $leaf.EndsWith('.deployment.plan.yaml', [StringComparison]::OrdinalIgnoreCase))) { Fail }
    $parent = [IO.Path]::GetDirectoryName($fullPath)
    if ([string]::IsNullOrEmpty($parent) -or
        -not $parent.Equals($ManagedParent, [StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $parent -PathType Container)) { Fail }
    $parentInfo = Get-Item -LiteralPath $parent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Fail }
    if (Test-Path -LiteralPath $fullPath) {
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { Fail }
        Read-ManagedPlan $fullPath
    } elseif (-not $AllowMissing) { Fail }
}

function Write-PlanFile([string]$Path, [string]$ManagedParent, [string]$Text) {
    $fullPath = [IO.Path]::GetFullPath($Path)
    Assert-OutputTarget $fullPath $ManagedParent $true
    $leaf = [IO.Path]::GetFileName($fullPath)
    $lockPath = Join-Path $ManagedParent ".$leaf.lock"
    $tempPath = Join-Path $ManagedParent ".$leaf.$([Guid]::NewGuid().ToString('N')).tmp"
    $backupPath = Join-Path $ManagedParent ".$leaf.$([Guid]::NewGuid().ToString('N')).bak"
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
        if ($bytes.Length -lt ($sentinel.Length + 1) -or $bytes.Length -gt $maxFileBytes) { Fail }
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
    $managed = Get-ManagedSources
    if (-not [string]::IsNullOrWhiteSpace($OutputFile)) {
        Assert-OutputTarget $OutputFile $managed.Parent $true
    }
    $validator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusDeploymentManifest.ps1'
    if (-not (Test-Path -LiteralPath $validator -PathType Leaf)) { Fail }
    $manifest = @($managed.Items | Where-Object { $_.Role -ceq 'manifest' })
    if ($manifest.Count -ne 1) { Fail }

    Test-ManifestPolicy $validator
    $before = Read-StableManifestFact $manifest[0]
    $planText = Get-PlanText $before
    if ($planText -notmatch '^[\x09\x0a\x20-\x7e]+$' -or
        [Text.Encoding]::ASCII.GetByteCount($planText) -gt $maxFileBytes) { Fail }
    Test-ManifestPolicy $validator
    $after = Read-StableManifestFact $manifest[0]
    Assert-SameManifestFact $before $after

    if ([string]::IsNullOrWhiteSpace($OutputFile)) {
        Write-Output $planText.TrimEnd("`n")
    } else {
        Write-PlanFile $OutputFile $managed.Parent $planText
        Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_DEPLOYMENT_PLAN_WRITTEN'
    }
    exit 0
} catch {
    [Console]::Error.WriteLine('SentinelEDR operational Prometheus deployment plan generation failed')
    exit 4
}
