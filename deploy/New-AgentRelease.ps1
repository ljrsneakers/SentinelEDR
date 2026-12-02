[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$Version,
    [ValidateSet('amd64', 'arm64')] [string]$Architecture = 'amd64',
    [string]$ReleaseID,
    [string]$PrivateKeyPath = (Join-Path $PSScriptRoot 'release-keys\release-signing.key'),
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'agent-releases')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail { throw 'SentinelEDR release creation failed' }

$Version = $Version.Trim()
if ($Version -notmatch '^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$') { Fail }
if ([string]::IsNullOrWhiteSpace($ReleaseID)) { $ReleaseID = "$Version-linux-$Architecture" }
$ReleaseID = $ReleaseID.Trim()
if ($ReleaseID.Length -gt 64 -or $ReleaseID -match '[\x00\r\n]') { Fail }
$PrivateKeyPath = [IO.Path]::GetFullPath($PrivateKeyPath)
if (-not (Test-Path -LiteralPath $PrivateKeyPath -PathType Leaf)) { Fail }
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('sentineledr-release-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot | Out-Null
try {
    $sourceMount = ((Resolve-Path (Join-Path $PSScriptRoot '..\agent')).Path -replace '\\', '/')
    $outputMount = ($tempRoot -replace '\\', '/')
    $build = 'GOOS=linux GOARCH=' + $Architecture + ' /usr/local/go/bin/go build -trimpath -ldflags="-s -w -X main.version=' + $Version + '" -o /out/security-agent ./cmd/agent && ' +
        'GOOS=windows GOARCH=amd64 /usr/local/go/bin/go build -trimpath -o /out/release-tool.exe ./cmd/release-tool'
    & docker run --rm -e CGO_ENABLED=0 `
        -v "${sourceMount}:/src:ro" -v "${outputMount}:/out" -w /src golang:1.22-alpine sh -c $build
    if ($LASTEXITCODE -ne 0) { Fail }
    $manifestTemp = Join-Path $tempRoot 'manifest.json'
    & (Join-Path $tempRoot 'release-tool.exe') sign -private $PrivateKeyPath -binary (Join-Path $tempRoot 'security-agent') `
        -release-id $ReleaseID -version $Version -arch $Architecture -out $manifestTemp
    if ($LASTEXITCODE -ne 0) { Fail }
    $manifest = Get-Content -Raw -LiteralPath $manifestTemp | ConvertFrom-Json
    if ($manifest.sha256 -notmatch '^[0-9a-f]{64}$') { Fail }
    $binaryOut = Join-Path $OutputDirectory "$($manifest.sha256).bin"
    $manifestOut = Join-Path $OutputDirectory "$($manifest.sha256).json"
    if ((Test-Path -LiteralPath $binaryOut) -or (Test-Path -LiteralPath $manifestOut)) { Fail }
    Move-Item -LiteralPath (Join-Path $tempRoot 'security-agent') -Destination $binaryOut
    Move-Item -LiteralPath $manifestTemp -Destination $manifestOut
    Write-Host "Signed Agent release created: $ReleaseID"
    Write-Host "Binary: $binaryOut"
    Write-Host "Manifest: $manifestOut"
}
finally {
    for ($attempt = 0; $attempt -lt 10 -and (Test-Path -LiteralPath $tempRoot); $attempt++) {
        try { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction Stop } catch {
            if ($attempt -eq 9) { throw }
            Start-Sleep -Milliseconds 200
        }
    }
}
