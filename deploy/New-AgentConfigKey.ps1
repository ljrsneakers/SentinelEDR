[CmdletBinding()]
param(
    [string]$PrivateKeyPath = (Join-Path $PSScriptRoot 'config-keys\config-signing.key'),
    [string]$PublicKeyPath = (Join-Path $PSScriptRoot 'config-keys\config-signing.pub')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Fail { throw 'SentinelEDR config key generation failed' }

$PrivateKeyPath = [IO.Path]::GetFullPath($PrivateKeyPath)
$PublicKeyPath = [IO.Path]::GetFullPath($PublicKeyPath)
if ($PrivateKeyPath -eq $PublicKeyPath -or (Test-Path -LiteralPath $PrivateKeyPath) -or
    (Test-Path -LiteralPath $PublicKeyPath)) { Fail }
$keyDirectory = Split-Path -Parent $PrivateKeyPath
if ($keyDirectory -ne (Split-Path -Parent $PublicKeyPath)) { Fail }
New-Item -ItemType Directory -Path $keyDirectory -Force | Out-Null

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('sentineledr-config-key-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot | Out-Null
try {
    $sourceMount = ((Resolve-Path (Join-Path $PSScriptRoot '..\agent')).Path -replace '\\', '/')
    $outputMount = ($tempRoot -replace '\\', '/')
    & docker run --rm -e CGO_ENABLED=0 -v "${sourceMount}:/src:ro" -v "${outputMount}:/out" -w /src `
        golang:1.22-alpine sh -c 'GOOS=windows GOARCH=amd64 /usr/local/go/bin/go build -trimpath -o /out/config-tool.exe ./cmd/config-tool'
    if ($LASTEXITCODE -ne 0) { Fail }
    & (Join-Path $tempRoot 'config-tool.exe') keygen -private $PrivateKeyPath -public $PublicKeyPath
    if ($LASTEXITCODE -ne 0) { Fail }
    Write-Host 'Configuration signing key created. Back up the private key offline.'
    Write-Host "Public key: $PublicKeyPath"
}
finally {
    if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
}
