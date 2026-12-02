[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$DumpPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR PostgreSQL backup contract test failed: $Category"
}

$dump = [IO.Path]::GetFullPath($DumpPath)
$manifestPath = [IO.Path]::ChangeExtension($dump, '.json')
if (-not (Test-Path -LiteralPath $dump -PathType Leaf) -or
    -not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { Fail 'fixture-missing' }

$tempManifest = Join-Path ([IO.Path]::GetTempPath()) "sedr-backup-contract-$([Guid]::NewGuid().ToString('N')).json"
try {
    [IO.File]::Copy($manifestPath, $tempManifest, $false)
    $manifest = Get-Content -Raw -LiteralPath $tempManifest | ConvertFrom-Json
    $manifest.sha256 = '0' * 64
    [IO.File]::WriteAllText(
        $tempManifest,
        ($manifest | ConvertTo-Json -Depth 4),
        [Text.UTF8Encoding]::new($false)
    )

    $beforeContainers = @(docker ps -a --format '{{.Names}}' | Where-Object { $_ -like 'sedr-restore-*' } | Sort-Object)
    $beforeNetworks = @(docker network ls --format '{{.Name}}' | Where-Object { $_ -like 'sedr-restore-*' } | Sort-Object)
    $caught = $false
    try {
        & (Join-Path $PSScriptRoot 'Test-PostgresRestore.ps1') -DumpPath $dump -ManifestPath $tempManifest
    } catch {
        if ($_.Exception.Message -notmatch 'failed: artifact-integrity$') { Fail 'unexpected-integrity-error' }
        $caught = $true
    }
    if (-not $caught) { Fail 'tamper-accepted' }

    $afterContainers = @(docker ps -a --format '{{.Names}}' | Where-Object { $_ -like 'sedr-restore-*' } | Sort-Object)
    $afterNetworks = @(docker network ls --format '{{.Name}}' | Where-Object { $_ -like 'sedr-restore-*' } | Sort-Object)
    if (Compare-Object $beforeContainers $afterContainers) { Fail 'tamper-created-container' }
    if (Compare-Object $beforeNetworks $afterNetworks) { Fail 'tamper-created-network' }

    Write-Output 'POSTGRES_BACKUP_CONTRACT_TEST_OK'
} finally {
    if (Test-Path -LiteralPath $tempManifest -PathType Leaf) {
        Remove-Item -LiteralPath $tempManifest -Force
    }
}
