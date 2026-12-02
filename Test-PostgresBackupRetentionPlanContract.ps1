[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$DumpPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR PostgreSQL retention plan contract test failed: $Category"
}

$sourceDump = [IO.Path]::GetFullPath($DumpPath)
$sourceManifest = [IO.Path]::ChangeExtension($sourceDump, '.json')
$sourceProof = Get-ChildItem -LiteralPath ([IO.Path]::GetDirectoryName($sourceDump)) -File |
    Where-Object { $_.Name -like "$([IO.Path]::GetFileName($sourceDump)).restore-*.json" } |
    Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
if (-not (Test-Path -LiteralPath $sourceDump -PathType Leaf) -or
    -not (Test-Path -LiteralPath $sourceManifest -PathType Leaf) -or $null -eq $sourceProof) {
    Fail 'fixture-missing'
}

try {
    $manifestSource = Get-Content -Raw -LiteralPath $sourceManifest | ConvertFrom-Json
    $proofSource = Get-Content -Raw -LiteralPath $sourceProof.FullName | ConvertFrom-Json
} catch { Fail 'fixture-json' }

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-retention-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
$createdPaths = [Collections.Generic.List[string]]::new()
$fixtures = [Collections.Generic.List[object]]::new()
$now = [DateTimeOffset]::UtcNow

function New-BackupFixture([DateTimeOffset]$Created, [string]$Suffix, [bool]$WithProof,
    [bool]$ForwardProof = $false) {
    $baseName = "sentineledr-pg-$($Created.ToString('yyyyMMddTHHmmssZ'))-$Suffix"
    $dumpName = "$baseName.dump"
    $manifestName = "$baseName.json"
    $dumpTarget = Join-Path $testRoot $dumpName
    $manifestTarget = Join-Path $testRoot $manifestName
    [IO.File]::Copy($sourceDump, $dumpTarget, $false)
    $createdPaths.Add($dumpTarget)
    $manifest = [ordered]@{
        schema = 'sentineledr-postgres-backup-v1'
        created_at = $Created.ToString('yyyy-MM-ddTHH:mm:ssZ')
        database = [string]$manifestSource.database
        postgres_major = [int]$manifestSource.postgres_major
        migration_count = [int64]$manifestSource.migration_count
        migration_max = [int64]$manifestSource.migration_max
        dump_file = $dumpName
        size = [int64](Get-Item -LiteralPath $dumpTarget).Length
        sha256 = [string]$manifestSource.sha256
    }
    [IO.File]::WriteAllText($manifestTarget, (($manifest | ConvertTo-Json -Compress) + "`n"),
        [Text.UTF8Encoding]::new($false))
    $createdPaths.Add($manifestTarget)
    $proofTarget = $null
    if ($WithProof) {
        $verified = $Created.AddHours(1)
        $proofName = "$dumpName.restore-$($verified.ToString('yyyyMMddTHHmmssZ'))-$($Suffix.Substring(0, 8))abcd.json"
        $proofTarget = Join-Path $testRoot $proofName
        $proof = [ordered]@{
            schema = 'sentineledr-postgres-restore-attestation-v1'
            verified_at = $verified.ToString('yyyy-MM-ddTHH:mm:ssZ')
            dump_file = $dumpName
            sha256 = [string]$proofSource.sha256
            postgres_major = [int]$proofSource.postgres_major
            migration_count = [int64]$proofSource.migration_count
            migration_max = [int64]$proofSource.migration_max
            catalog = $true
            restore = $true
            audit_projection = $true
            role_matrix = $true
        }
        if ($ForwardProof) {
            $proof.validation_migration_count = [int64]$proofSource.migration_count + 1
            $proof.validation_migration_max = [int64]$proofSource.migration_max + 1
            $proof.forward_migrated = $true
        }
        [IO.File]::WriteAllText($proofTarget, (($proof | ConvertTo-Json -Compress) + "`n"),
            [Text.UTF8Encoding]::new($false))
        $createdPaths.Add($proofTarget)
    }
    $fixture = [pscustomobject]@{
        Dump = $dumpTarget
        Manifest = $manifestTarget
        Proof = $proofTarget
        DumpName = $dumpName
    }
    $fixtures.Add($fixture)
    return $fixture
}

function Get-InventoryFingerprint {
    return (@(Get-ChildItem -LiteralPath $testRoot -File | Sort-Object Name | ForEach-Object {
        "$($_.Name)|$($_.Length)|$((Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash)"
    }) -join "`n")
}

try {
    $newest = New-BackupFixture $now.AddDays(-1) '11111111' $true $true
    $recent = New-BackupFixture $now.AddDays(-10) '22222222' $true
    $old = New-BackupFixture $now.AddDays(-40) '33333333' $true $true
    $oldest = New-BackupFixture $now.AddDays(-60) '44444444' $true
    $before = Get-InventoryFingerprint

    $plan = & (Join-Path $PSScriptRoot 'Get-PostgresBackupRetentionPlan.ps1') `
        -BackupDirectory $testRoot -KeepLatest 2 -OlderThanDays 30 -Json | ConvertFrom-Json
    if ($plan.schema -ne 'sentineledr-postgres-retention-plan-v1' -or
        $plan.inventory.manifest_candidates -ne 4 -or $plan.inventory.verified_backups -ne 4 -or
        $plan.inventory.rejected_backups -ne 0 -or $plan.inventory.retained_backups -ne 2 -or
        $plan.inventory.candidate_backups -ne 2 -or $plan.inventory.reclaimable_bytes -le 0 -or
        $plan.candidates[0].dump_file -cne $old.DumpName -or
        $plan.candidates[1].dump_file -cne $oldest.DumpName -or
        $plan.candidates[0].reason -ne 'older_than_cutoff_and_outside_keep_latest' -or
        @($plan.boundaries) -contains 'delete') { Fail 'base-plan' }
    $after = Get-InventoryFingerprint
    if ($before -cne $after) { Fail 'planner-mutated-files' }

    $capacityFailed = $false
    try {
        & (Join-Path $PSScriptRoot 'Get-PostgresBackupRetentionPlan.ps1') `
            -BackupDirectory $testRoot -KeepLatest 2 -OlderThanDays 30 `
            -MaxTotalHashBytes 1048576 -Json 2>$null | Out-Null
    } catch {
        $capacityFailed = $_.Exception.Message -eq
            'SentinelEDR PostgreSQL retention planning failed: verification-capacity'
    }
    if (-not $capacityFailed -or $before -cne (Get-InventoryFingerprint)) {
        Fail 'verification-capacity'
    }

    $stream = [IO.File]::Open($oldest.Dump, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite,
        [IO.FileShare]::None)
    try {
        $stream.Position = $stream.Length - 1
        $last = $stream.ReadByte()
        $stream.Position = $stream.Length - 1
        $stream.WriteByte([byte]($last -bxor 1))
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    $tampered = & (Join-Path $PSScriptRoot 'Get-PostgresBackupRetentionPlan.ps1') `
        -BackupDirectory $testRoot -KeepLatest 2 -OlderThanDays 30 -Json | ConvertFrom-Json
    if ($tampered.inventory.verified_backups -ne 3 -or
        $tampered.inventory.rejected_backups -ne 1 -or
        $tampered.inventory.candidate_backups -ne 1 -or
        $tampered.candidates[0].dump_file -cne $old.DumpName) { Fail 'tampered-dump' }
    $stream = [IO.File]::Open($oldest.Dump, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite,
        [IO.FileShare]::None)
    try {
        $stream.Position = $stream.Length - 1
        $last = $stream.ReadByte()
        $stream.Position = $stream.Length - 1
        $stream.WriteByte([byte]($last -bxor 1))
        $stream.Flush($true)
    } finally { $stream.Dispose() }

    $proofObject = Get-Content -Raw -LiteralPath $old.Proof | ConvertFrom-Json
    $validValidationCount = [int64]$proofObject.validation_migration_count
    $proofObject.validation_migration_count = [int64]$proofObject.migration_count - 1
    [IO.File]::WriteAllText($old.Proof, (($proofObject | ConvertTo-Json -Compress) + "`n"),
        [Text.UTF8Encoding]::new($false))
    $badForward = & (Join-Path $PSScriptRoot 'Get-PostgresBackupRetentionPlan.ps1') `
        -BackupDirectory $testRoot -KeepLatest 2 -OlderThanDays 30 -Json | ConvertFrom-Json
    if ($badForward.inventory.verified_backups -ne 3 -or
        $badForward.inventory.rejected_backups -ne 1 -or
        @($badForward.candidates).dump_file -contains $old.DumpName) { Fail 'bad-forward-proof' }

    $proofObject.validation_migration_count = $validValidationCount
    $proofObject | Add-Member -NotePropertyName unexpected -NotePropertyValue 'secret-sentinel'
    [IO.File]::WriteAllText($old.Proof, (($proofObject | ConvertTo-Json -Compress) + "`n"),
        [Text.UTF8Encoding]::new($false))
    $badProofRaw = & (Join-Path $PSScriptRoot 'Get-PostgresBackupRetentionPlan.ps1') `
        -BackupDirectory $testRoot -KeepLatest 2 -OlderThanDays 30 -Json
    if (($badProofRaw -join "`n") -match 'secret-sentinel') { Fail 'bad-proof-leak' }
    $badProof = $badProofRaw | ConvertFrom-Json
    if ($badProof.inventory.verified_backups -ne 3 -or
        $badProof.inventory.rejected_backups -ne 1 -or
        @($badProof.candidates).dump_file -contains $old.DumpName) { Fail 'bad-proof' }

    $unproved = New-BackupFixture $now.AddDays(-90) '55555555' $false
    $missingProof = & (Join-Path $PSScriptRoot 'Get-PostgresBackupRetentionPlan.ps1') `
        -BackupDirectory $testRoot -KeepLatest 2 -OlderThanDays 30 -Json | ConvertFrom-Json
    if ($missingProof.inventory.manifest_candidates -ne 5 -or
        $missingProof.inventory.rejected_backups -ne 2 -or
        @($missingProof.candidates).dump_file -contains $unproved.DumpName) { Fail 'missing-proof' }

    Write-Output 'POSTGRES_RETENTION_PLAN_CONTRACT_TEST_OK'
} finally {
    foreach ($path in $createdPaths) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force }
    }
    if (Test-Path -LiteralPath $testRoot -PathType Container) {
        $remaining = @(Get-ChildItem -LiteralPath $testRoot -Force)
        if ($remaining.Count -eq 0) { Remove-Item -LiteralPath $testRoot -Force }
    }
}
