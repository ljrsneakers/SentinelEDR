[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$DumpPath,
    [string]$ProjectName = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational status contract test failed: $Category"
}

$dump = [IO.Path]::GetFullPath($DumpPath)
$manifest = [IO.Path]::ChangeExtension($dump, '.json')
$proof = Get-ChildItem -LiteralPath ([IO.Path]::GetDirectoryName($dump)) -File |
    Where-Object { $_.Name -like "$([IO.Path]::GetFileName($dump)).restore-*.json" } |
    Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
if (-not (Test-Path -LiteralPath $dump -PathType Leaf) -or
    -not (Test-Path -LiteralPath $manifest -PathType Leaf) -or $null -eq $proof) { Fail 'fixture-missing' }

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-status-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
$copiedDump = Join-Path $testRoot ([IO.Path]::GetFileName($dump))
$copiedManifest = Join-Path $testRoot ([IO.Path]::GetFileName($manifest))
$badProof = Join-Path $testRoot "$([IO.Path]::GetFileName($dump)).restore-20000101T000000Z-badbadbadbad.json"
$goodProof = Join-Path $testRoot $proof.Name

try {
    [IO.File]::Copy($dump, $copiedDump, $false)
    [IO.File]::Copy($manifest, $copiedManifest, $false)

    $withoutProof = & (Join-Path $PSScriptRoot 'Get-SentinelEDRStatus.ps1') `
        -ProjectName $ProjectName -BackupDirectory $testRoot -Json | ConvertFrom-Json
    if (-not $withoutProof.backup.hash_verified -or
        $withoutProof.backup.state -ne 'warning' -or
        $null -ne $withoutProof.backup.restore_verified_at) { Fail 'missing-proof-state' }

    $manifestObject = Get-Content -Raw -LiteralPath $copiedManifest | ConvertFrom-Json
    $invalidProof = [ordered]@{
        schema = 'sentineledr-postgres-restore-attestation-v1'
        verified_at = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        dump_file = [IO.Path]::GetFileName($copiedDump)
        sha256 = [string]$manifestObject.sha256
        postgres_major = 16
        migration_count = [int64]$manifestObject.migration_count
        migration_max = [int64]$manifestObject.migration_max
        validation_migration_count = [int64]$manifestObject.migration_count - 1
        validation_migration_max = [int64]$manifestObject.migration_max - 1
        forward_migrated = $true
        catalog = $true
        restore = $true
        audit_projection = $true
        role_matrix = $true
    }
    [IO.File]::WriteAllText($badProof, (($invalidProof | ConvertTo-Json -Compress) + "`n"),
        [Text.UTF8Encoding]::new($false))
    $withBadProof = & (Join-Path $PSScriptRoot 'Get-SentinelEDRStatus.ps1') `
        -ProjectName $ProjectName -BackupDirectory $testRoot -Json | ConvertFrom-Json
    if ($null -ne $withBadProof.backup.restore_verified_at -or
        $withBadProof.backup.state -ne 'warning') { Fail 'bad-proof-accepted' }

    $legacyProof = [ordered]@{
        schema = 'sentineledr-postgres-restore-attestation-v1'
        verified_at = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        dump_file = [IO.Path]::GetFileName($copiedDump)
        sha256 = [string]$manifestObject.sha256
        postgres_major = 16
        migration_count = [int64]$manifestObject.migration_count
        migration_max = [int64]$manifestObject.migration_max
        catalog = $true
        restore = $true
        audit_projection = $true
        role_matrix = $true
    }
    [IO.File]::WriteAllText($badProof, (($legacyProof | ConvertTo-Json -Compress) + "`n"),
        [Text.UTF8Encoding]::new($false))
    $withLegacyProof = & (Join-Path $PSScriptRoot 'Get-SentinelEDRStatus.ps1') `
        -ProjectName $ProjectName -BackupDirectory $testRoot -Json | ConvertFrom-Json
    if ($withLegacyProof.backup.state -ne 'healthy' -or
        $null -eq $withLegacyProof.backup.restore_verified_at) { Fail 'legacy-proof-rejected' }
    Remove-Item -LiteralPath $badProof -Force

    [IO.File]::Copy($proof.FullName, $goodProof, $false)
    $withGoodProof = & (Join-Path $PSScriptRoot 'Get-SentinelEDRStatus.ps1') `
        -ProjectName $ProjectName -BackupDirectory $testRoot -Json | ConvertFrom-Json
    if ($withGoodProof.backup.state -ne 'healthy' -or
        $null -eq $withGoodProof.backup.restore_verified_at) { Fail 'good-proof-rejected' }

    $stream = [IO.File]::Open($copiedDump, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite,
        [IO.FileShare]::None)
    try {
        $stream.Position = $stream.Length - 1
        $last = $stream.ReadByte()
        $stream.Position = $stream.Length - 1
        $stream.WriteByte([byte]($last -bxor 1))
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    $tampered = & (Join-Path $PSScriptRoot 'Get-SentinelEDRStatus.ps1') `
        -ProjectName $ProjectName -BackupDirectory $testRoot -Json | ConvertFrom-Json
    if ($tampered.backup.state -ne 'invalid' -or $tampered.backup.hash_verified) {
        Fail 'tampered-dump-accepted'
    }

    Write-Output 'SENTINELEDR_STATUS_CONTRACT_TEST_OK'
} finally {
    foreach ($path in @($copiedDump, $copiedManifest, $badProof, $goodProof)) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force }
    }
    if (Test-Path -LiteralPath $testRoot -PathType Container) {
        $remaining = @(Get-ChildItem -LiteralPath $testRoot -Force)
        if ($remaining.Count -eq 0) { Remove-Item -LiteralPath $testRoot -Force }
    }
}
