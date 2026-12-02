[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateRange(1, 9007199254740991)] [long]$Revision,
    [string]$ConfigID,
    [string]$FullConfigPath = (Join-Path $PSScriptRoot '..\agent\configs\agent.yaml'),
    [string]$PrivateKeyPath = (Join-Path $PSScriptRoot 'config-keys\config-signing.key'),
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'agent-configs')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Fail { throw 'SentinelEDR managed config creation failed' }

if ([string]::IsNullOrWhiteSpace($ConfigID)) { $ConfigID = "config-r$Revision" }
$ConfigID = $ConfigID.Trim()
if ($ConfigID.Length -lt 1 -or $ConfigID.Length -gt 64 -or $ConfigID -match '[\x00\r\n]') { Fail }
$FullConfigPath = [IO.Path]::GetFullPath($FullConfigPath)
$PrivateKeyPath = [IO.Path]::GetFullPath($PrivateKeyPath)
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
if (-not (Test-Path -LiteralPath $FullConfigPath -PathType Leaf) -or
    -not (Test-Path -LiteralPath $PrivateKeyPath -PathType Leaf)) { Fail }
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('sentineledr-config-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot | Out-Null
try {
    $sourceMount = ((Resolve-Path (Join-Path $PSScriptRoot '..\agent')).Path -replace '\\', '/')
    $outputMount = ($tempRoot -replace '\\', '/')
    & docker run --rm -e CGO_ENABLED=0 -v "${sourceMount}:/src:ro" -v "${outputMount}:/out" -w /src `
        golang:1.22-alpine sh -c 'GOOS=windows GOARCH=amd64 /usr/local/go/bin/go build -trimpath -o /out/config-tool.exe ./cmd/config-tool'
    if ($LASTEXITCODE -ne 0) { Fail }
    $tool = Join-Path $tempRoot 'config-tool.exe'
    $managed = Join-Path $tempRoot 'managed.yaml'
    $manifest = Join-Path $tempRoot 'manifest.json'
    & $tool export -config $FullConfigPath -revision $Revision -out $managed
    if ($LASTEXITCODE -ne 0) { Fail }
    & $tool sign -private $PrivateKeyPath -config $managed -config-id $ConfigID -out $manifest
    if ($LASTEXITCODE -ne 0) { Fail }
    $parsed = Get-Content -Raw -LiteralPath $manifest | ConvertFrom-Json
    if ($parsed.sha256 -notmatch '^[0-9a-f]{64}$' -or [long]$parsed.revision -ne $Revision) { Fail }
    $configOut = Join-Path $OutputDirectory "$($parsed.sha256).yaml"
    $manifestOut = Join-Path $OutputDirectory "$($parsed.sha256).json"
    if ((Test-Path -LiteralPath $configOut) -or (Test-Path -LiteralPath $manifestOut)) { Fail }
    Move-Item -LiteralPath $managed -Destination $configOut
    Move-Item -LiteralPath $manifest -Destination $manifestOut
    Write-Host "Signed managed Agent configuration created: $ConfigID"
    Write-Host "Configuration: $configOut"
    Write-Host "Manifest: $manifestOut"
}
finally {
    if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
}
