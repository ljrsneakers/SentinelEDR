[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateRange(1, 256)] [int]$KeepLatest,
    [Parameter(Mandatory)] [ValidateRange(1, 3650)] [int]$OlderThanDays,
    [ValidateRange(1048576, 8589934592)] [int64]$MaxHashBytes = 1073741824,
    [ValidateRange(1048576, 68719476736)] [int64]$MaxTotalHashBytes = 8589934592,
    [string]$BackupDirectory = '',
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$backupDir = if ([string]::IsNullOrWhiteSpace($BackupDirectory)) {
    [IO.Path]::GetFullPath((Join-Path $repoRoot 'deploy\backups'))
} else {
    [IO.Path]::GetFullPath($BackupDirectory)
}
$generated = [DateTimeOffset]::UtcNow
$futureLimit = $generated.AddMinutes(5)
$cutoff = $generated.AddDays(-$OlderThanDays)
$manifestKeys = @('created_at','database','dump_file','migration_count','migration_max',
    'postgres_major','schema','sha256','size')
$legacyProofKeys = @('audit_projection','catalog','dump_file','migration_count','migration_max',
    'postgres_major','restore','role_matrix','schema','sha256','verified_at')
$forwardProofKeys = @($legacyProofKeys +
    @('forward_migrated','validation_migration_count','validation_migration_max'))
$script:hashBudgetUsed = [int64]0
$script:metadataBudgetUsed = [int64]0
$script:metadataBudgetMax = [int64](32MB)
$script:capacityFailure = $false

function Fail([string]$Category) {
    throw "SentinelEDR PostgreSQL retention planning failed: $Category"
}

function Reject {
    throw [IO.InvalidDataException]::new('rejected')
}

function Test-ExactKeys($Object, [string[]]$Expected) {
    $actual = @($Object.PSObject.Properties.Name | Sort-Object)
    return -not [bool](Compare-Object ($Expected | Sort-Object) $actual)
}

function Convert-UTCField($Value) {
    if ($Value -is [DateTime]) {
        return [DateTimeOffset]::new(([DateTime]$Value).ToUniversalTime())
    }
    $text = [string]$Value
    if ($text -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { return $null }
    try {
        return [DateTimeOffset]::ParseExact($text, 'yyyy-MM-ddTHH:mm:ssZ',
            [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()
    } catch { return $null }
}

function Read-VerifiedBackup([string]$ManifestPath) {
    $manifestInfo = Get-Item -LiteralPath $ManifestPath -Force
    if (($manifestInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $manifestInfo.Length -lt 2 -or $manifestInfo.Length -gt 16384) { Reject }
    if ($script:metadataBudgetUsed -gt $script:metadataBudgetMax - $manifestInfo.Length) {
        $script:capacityFailure = $true
        Reject
    }
    $script:metadataBudgetUsed += [int64]$manifestInfo.Length
    $manifestName = [IO.Path]::GetFileName($ManifestPath)
    $baseName = [IO.Path]::GetFileNameWithoutExtension($manifestName)
    if ($baseName -notmatch '^sentineledr-pg-\d{8}T\d{6}Z-[0-9a-f]{8}$') { Reject }

    try { $manifest = Get-Content -Raw -LiteralPath $ManifestPath | ConvertFrom-Json } catch { Reject }
    if (-not (Test-ExactKeys $manifest $manifestKeys)) { Reject }
    $created = Convert-UTCField $manifest.created_at
    if ($null -eq $created -or $created -gt $futureLimit) { Reject }
    try {
        $size = [int64]$manifest.size
        $migrationCount = [int64]$manifest.migration_count
        $migrationMax = [int64]$manifest.migration_max
        $postgresMajor = [int]$manifest.postgres_major
    } catch { Reject }
    $dumpName = "$baseName.dump"
    if ($manifest.schema -ne 'sentineledr-postgres-backup-v1' -or
        $manifest.database -notmatch '^[a-z_][a-z0-9_]{0,62}$' -or
        $manifest.dump_file -cne $dumpName -or
        [string]$manifest.sha256 -notmatch '^[0-9a-f]{64}$' -or
        $size -lt 1 -or $size -gt $MaxHashBytes -or $postgresMajor -ne 16 -or
        $migrationCount -lt 1 -or $migrationCount -ne $migrationMax) { Reject }

    $dumpPath = Join-Path $backupDir $dumpName
    if (-not (Test-Path -LiteralPath $dumpPath -PathType Leaf)) { Reject }
    $dumpInfo = Get-Item -LiteralPath $dumpPath -Force
    if (($dumpInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $dumpInfo.Length -ne $size) { Reject }
    if ($script:hashBudgetUsed -gt $MaxTotalHashBytes - $size) {
        $script:capacityFailure = $true
        Reject
    }
    $script:hashBudgetUsed += $size
    try { $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $dumpPath).Hash.ToLowerInvariant() } catch { Reject }
    if ($actualHash -cne [string]$manifest.sha256) { Reject }

    $proofCount = 0
    $proofBytes = [int64]0
    $latestVerified = $null
    $proofPattern = "$dumpName.restore-*.json"
    try {
        foreach ($proofPath in [IO.Directory]::EnumerateFiles($backupDir, $proofPattern,
            [IO.SearchOption]::TopDirectoryOnly)) {
            $proofCount++
            if ($proofCount -gt 64) { Reject }
            $proofName = [IO.Path]::GetFileName($proofPath)
            $escapedDump = [Text.RegularExpressions.Regex]::Escape($dumpName)
            if ($proofName -notmatch "^$escapedDump\.restore-\d{8}T\d{6}Z-[0-9a-f]{12}\.json$") { Reject }
            $proofInfo = Get-Item -LiteralPath $proofPath -Force
            if (($proofInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                $proofInfo.Length -lt 2 -or $proofInfo.Length -gt 16384) { Reject }
            if ($script:metadataBudgetUsed -gt $script:metadataBudgetMax - $proofInfo.Length) {
                $script:capacityFailure = $true
                Reject
            }
            $script:metadataBudgetUsed += [int64]$proofInfo.Length
            try { $proof = Get-Content -Raw -LiteralPath $proofPath | ConvertFrom-Json } catch { Reject }
            $legacyProof = Test-ExactKeys $proof $legacyProofKeys
            $forwardProof = Test-ExactKeys $proof $forwardProofKeys
            if (-not $legacyProof -and -not $forwardProof) { Reject }
            $verified = Convert-UTCField $proof.verified_at
            if ($null -eq $verified -or $verified -lt $created -or $verified -gt $futureLimit) { Reject }
            try {
                $proofMigrationCount = [int64]$proof.migration_count
                $proofMigrationMax = [int64]$proof.migration_max
                $proofPostgresMajor = [int]$proof.postgres_major
            } catch { Reject }
            if ($proof.schema -ne 'sentineledr-postgres-restore-attestation-v1' -or
                $proof.dump_file -cne $dumpName -or $proof.sha256 -cne $actualHash -or
                $proofPostgresMajor -ne 16 -or $proofMigrationCount -ne $migrationCount -or
                $proofMigrationMax -ne $migrationMax -or $proof.catalog -ne $true -or
                $proof.restore -ne $true -or $proof.audit_projection -ne $true -or
                $proof.role_matrix -ne $true) { Reject }
            if ($forwardProof) {
                if (-not ($proof.forward_migrated -is [bool])) { Reject }
                try {
                    $validationMigrationCount = [int64]$proof.validation_migration_count
                    $validationMigrationMax = [int64]$proof.validation_migration_max
                } catch { Reject }
                if ($validationMigrationCount -lt 1 -or
                    $validationMigrationCount -ne $validationMigrationMax -or
                    $validationMigrationMax -lt $migrationMax -or
                    (-not [bool]$proof.forward_migrated -and
                        $validationMigrationMax -ne $migrationMax)) { Reject }
            }
            $proofBytes += [int64]$proofInfo.Length
            if ($null -eq $latestVerified -or $verified -gt $latestVerified) { $latestVerified = $verified }
        }
    } catch [IO.InvalidDataException] { throw } catch { Reject }
    if ($proofCount -lt 1 -or $null -eq $latestVerified) { Reject }

    return [pscustomobject]@{
        Created = $created
        DumpFile = $dumpName
        SizeBytes = $size
        ArtifactBytes = [int64]($size + $manifestInfo.Length + $proofBytes)
        SHA256 = $actualHash
        RestoreVerifiedAt = $latestVerified
        ProofCount = $proofCount
    }
}

if (-not (Test-Path -LiteralPath $backupDir -PathType Container)) { Fail 'backup-directory' }
try { $directoryInfo = Get-Item -LiteralPath $backupDir -Force } catch { Fail 'backup-directory' }
if (-not $directoryInfo.PSIsContainer -or
    ($directoryInfo.Attributes -band [IO.FileAttributes]::ReparsePoint)) { Fail 'backup-directory' }

$verified = [Collections.Generic.List[object]]::new()
$manifestCandidates = 0
$rejected = 0
try {
    foreach ($manifestPath in [IO.Directory]::EnumerateFiles($backupDir, 'sentineledr-pg-*.json',
        [IO.SearchOption]::TopDirectoryOnly)) {
        if ([IO.Path]::GetFileName($manifestPath) -match '\.dump\.restore-[^.]+\.json$') { continue }
        $manifestCandidates++
        if ($manifestCandidates -gt 512) { Fail 'manifest-capacity' }
        try { $verified.Add((Read-VerifiedBackup $manifestPath)) } catch { $rejected++ }
    }
} catch { Fail 'inventory' }
if ($script:capacityFailure) { Fail 'verification-capacity' }

$ordered = @($verified | Sort-Object `
    @{ Expression = { $_.Created }; Descending = $true },
    @{ Expression = { $_.DumpFile }; Descending = $false })
$retained = [Collections.Generic.List[object]]::new()
$candidates = [Collections.Generic.List[object]]::new()
$reclaimable = [int64]0

for ($index = 0; $index -lt $ordered.Count; $index++) {
    $item = $ordered[$index]
    $safe = [ordered]@{
        created_at = $item.Created.ToString('yyyy-MM-ddTHH:mm:ssZ')
        dump_file = $item.DumpFile
        size_bytes = $item.SizeBytes
        artifact_bytes = $item.ArtifactBytes
        sha256 = $item.SHA256
        restore_verified_at = $item.RestoreVerifiedAt.ToString('yyyy-MM-ddTHH:mm:ssZ')
        proof_count = $item.ProofCount
    }
    if ($index -lt $KeepLatest) {
        $safe.reason = 'keep_latest'
        $retained.Add([pscustomobject]$safe)
    } elseif ($item.Created -ge $cutoff) {
        $safe.reason = 'within_age'
        $retained.Add([pscustomobject]$safe)
    } else {
        $safe.reason = 'older_than_cutoff_and_outside_keep_latest'
        $candidates.Add([pscustomobject]$safe)
        $reclaimable += $item.ArtifactBytes
    }
}

$plan = [ordered]@{
    schema = 'sentineledr-postgres-retention-plan-v1'
    generated_at = $generated.ToString('yyyy-MM-ddTHH:mm:ssZ')
    cutoff_exclusive = $cutoff.ToString('yyyy-MM-ddTHH:mm:ssZ')
    policy = [ordered]@{
        keep_latest = $KeepLatest
        older_than_days = $OlderThanDays
        max_hash_bytes = $MaxHashBytes
        max_total_hash_bytes = $MaxTotalHashBytes
        max_metadata_bytes = $script:metadataBudgetMax
    }
    inventory = [ordered]@{
        manifest_candidates = $manifestCandidates
        verified_backups = $ordered.Count
        rejected_backups = $rejected
        retained_backups = $retained.Count
        candidate_backups = $candidates.Count
        reclaimable_bytes = $reclaimable
    }
    retained = @($retained)
    candidates = @($candidates)
    boundaries = @('read_only','no_delete','no_schedule','no_restore','no_upload')
}

if ($Json) {
    $plan | ConvertTo-Json -Depth 6
    exit 0
}

function Format-Bytes([int64]$Value) {
    if ($Value -ge 1GB) { return ('{0:N1} GiB' -f ($Value / 1GB)) }
    if ($Value -ge 1MB) { return ('{0:N1} MiB' -f ($Value / 1MB)) }
    if ($Value -ge 1KB) { return ('{0:N1} KiB' -f ($Value / 1KB)) }
    return "$Value B"
}

Write-Output 'SentinelEDR / BACKUP RETENTION PLAN (READ ONLY)'
Write-Output "POLICY          keep latest $KeepLatest; older than $OlderThanDays days"
Write-Output "VERIFIED        $($plan.inventory.verified_backups)"
Write-Output "REJECTED        $($plan.inventory.rejected_backups)"
Write-Output "RETAINED        $($plan.inventory.retained_backups)"
Write-Output "CANDIDATES      $($plan.inventory.candidate_backups)"
Write-Output "RECLAIMABLE     $(Format-Bytes $plan.inventory.reclaimable_bytes)"
foreach ($candidate in $plan.candidates) {
    Write-Output "  PLAN ONLY     $($candidate.dump_file) | $(Format-Bytes $candidate.artifact_bytes)"
}
Write-Output 'BOUNDARY        no files were deleted; no schedule or service mutation'
