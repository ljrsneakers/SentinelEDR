[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$FirstPackage,
    [Parameter(Mandatory)] [string]$FirstHostname,
    [Parameter(Mandatory)] [string]$SecondPackage,
    [Parameter(Mandatory)] [string]$SecondHostname,
    [string]$Endpoint = 'https://127.0.0.1:8443'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-PackageToken {
    param([Parameter(Mandatory)] [string]$Path)
    $tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('sentineledr-enrollment-e2e-' + [guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($tempRoot) | Out-Null
    try {
        $lines = [IO.File]::ReadAllLines((Resolve-Path -LiteralPath $Path).Path)
        $marker = [Array]::IndexOf($lines, '__SENTINELEDR_ARCHIVE_BELOW__')
        if ($marker -lt 0 -or $marker + 1 -ge $lines.Length) { throw 'invalid package' }
        $bytes = [Convert]::FromBase64String(($lines[($marker + 1)..($lines.Length - 1)] -join ''))
        $archive = Join-Path $tempRoot 'package.tar.gz'
        [IO.File]::WriteAllBytes($archive, $bytes)
        & tar -xzf $archive -C $tempRoot
        if ($LASTEXITCODE -ne 0) { throw 'invalid package' }
        $config = [IO.File]::ReadAllText((Join-Path $tempRoot 'sentineledr-agent\payload\agent.yaml'))
        $match = [regex]::Match($config, '(?m)^  enroll_token: "([A-Za-z0-9_-]{43})"$')
        if (-not $match.Success) { throw 'invalid package' }
        return $match.Groups[1].Value
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
    }
}

function New-TestCSR {
    $curve = [Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256')
    $key = [Security.Cryptography.ECDsa]::Create($curve)
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=sentineledr-e2e', $key, [Security.Cryptography.HashAlgorithmName]::SHA256)
    $der = $request.CreateSigningRequest()
    $pem = "-----BEGIN CERTIFICATE REQUEST-----`n" +
        [Convert]::ToBase64String($der, [Base64FormattingOptions]::InsertLineBreaks) +
        "`n-----END CERTIFICATE REQUEST-----`n"
    return [PSCustomObject]@{ Key = $key; PEM = $pem }
}

function Invoke-TestEnroll {
    param([string]$Token, [string]$Hostname, [string]$CSR)
    $body = @{ token = $Token; hostname = $Hostname; version = 'm4.327a-e2e'; csr_pem = $CSR } |
        ConvertTo-Json -Compress
    $parameters = @{
        Uri = "$Endpoint/api/v1/enroll"
        Method = 'Post'
        ContentType = 'application/json'
        Body = $body
        SkipCertificateCheck = $true
        SkipHttpErrorCheck = $true
    }
    return Invoke-WebRequest @parameters
}

$firstToken = Get-PackageToken -Path $FirstPackage
$secondToken = Get-PackageToken -Path $SecondPackage
if ($firstToken -eq $secondToken) { throw 'duplicate package identity' }

$firstCSR = New-TestCSR
$otherCSR = New-TestCSR
$secondCSR = New-TestCSR
try {
    $wrong = Invoke-TestEnroll -Token $firstToken -Hostname 'sentineledr-definitely-wrong-host' -CSR $firstCSR.PEM
    $first = Invoke-TestEnroll -Token $firstToken -Hostname $FirstHostname -CSR $firstCSR.PEM
    $replay = Invoke-TestEnroll -Token $firstToken -Hostname $FirstHostname -CSR $firstCSR.PEM
    $mismatched = Invoke-TestEnroll -Token $firstToken -Hostname $FirstHostname -CSR $otherCSR.PEM
    $second = Invoke-TestEnroll -Token $secondToken -Hostname $SecondHostname -CSR $secondCSR.PEM
    if ($wrong.StatusCode -ne 401 -or $first.StatusCode -ne 200 -or $replay.StatusCode -ne 200 -or
        $mismatched.StatusCode -ne 401 -or $second.StatusCode -ne 200) {
        throw 'unexpected enrollment status'
    }
    $firstBody = $first.Content | ConvertFrom-Json
    $replayBody = $replay.Content | ConvertFrom-Json
    if ($firstBody.agent_id -ne $replayBody.agent_id) { throw 'replay changed agent identity' }
    Write-Output 'host-bound enrollment e2e passed: wrong-host=401 first=200 replay=200 mismatched-key=401 second=200'
}
finally {
    $firstCSR.Key.Dispose()
    $otherCSR.Key.Dispose()
    $secondCSR.Key.Dispose()
    $firstToken = $null
    $secondToken = $null
}
