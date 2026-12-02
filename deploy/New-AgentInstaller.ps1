[CmdletBinding()]
param(
    [string]$CenterAddress,
    [ValidateRange(1, 65535)]
    [int]$CenterPort = 8443,
    [ValidateSet('amd64', 'arm64')]
    [string]$Architecture = 'amd64',
    [string[]]$TargetHostnames,
    [string]$TargetFile,
    [string]$OrganizationID = '00000000-0000-0000-0000-000000000001',
    [ValidateRange(1, 168)]
    [int]$TokenTTLHours = 24,
    [string]$ComposeProjectName,
    [string]$ReleasePublicKeyPath = (Join-Path $PSScriptRoot 'release-keys\release-signing.pub'),
    [string]$ConfigPublicKeyPath = (Join-Path $PSScriptRoot 'config-keys\config-signing.pub'),
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'artifacts')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Throw-FixedFailure {
    throw 'SentinelEDR Agent package generation failed'
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory)] [string]$FilePath,
        [Parameter(Mandatory)] [string[]]$ArgumentList
    )
    & $FilePath @ArgumentList
    if ($LASTEXITCODE -ne 0) {
        Throw-FixedFailure
    }
}

function Set-DotEnvValue {
    param(
        [Parameter(Mandatory)] [string]$Text,
        [Parameter(Mandatory)] [string]$Name,
        [Parameter(Mandatory)] [AllowEmptyString()] [string]$Value
    )
    if ($Value -match '[\r\n]') {
        Throw-FixedFailure
    }
    $line = "$Name=$Value"
    $pattern = "(?m)^$([regex]::Escape($Name))=.*$"
    if ([regex]::IsMatch($Text, $pattern)) {
        return [regex]::Replace($Text, $pattern, $line)
    }
    if ($Text.Length -gt 0 -and -not $Text.EndsWith("`n")) {
        $Text += "`n"
    }
    return $Text + $line + "`n"
}

function Merge-CommaValue {
    param(
        [Parameter(Mandatory)] [string]$Text,
        [Parameter(Mandatory)] [string]$Name,
        [Parameter(Mandatory)] [string]$Value
    )
    $match = [regex]::Match($Text, "(?m)^$([regex]::Escape($Name))=(.*)$")
    $items = [System.Collections.Generic.List[string]]::new()
    if ($match.Success) {
        foreach ($item in $match.Groups[1].Value.Split(',')) {
            $trimmed = $item.Trim()
            if ($trimmed.Length -gt 0 -and -not $items.Contains($trimmed)) {
                $items.Add($trimmed)
            }
        }
    }
    if (-not $items.Contains($Value)) {
        $items.Add($Value)
    }
    return Set-DotEnvValue -Text $Text -Name $Name -Value ($items -join ',')
}

function Wait-IngestReady {
    param([int]$ConfiguredTokens)
    for ($attempt = 0; $attempt -lt 45; $attempt++) {
        $logs = (& docker compose logs --no-color ingest 2>$null) -join "`n"
        if ($LASTEXITCODE -eq 0 -and
            $logs.Contains('"msg":"ingest listening (mTLS)"') -and
            $logs.Contains("`"configured_tokens`":$ConfiguredTokens")) {
            return
        }
        if ($logs.Contains('"level":"ERROR"') -or $logs.Contains('enrollment token seed failed')) {
            Throw-FixedFailure
        }
        Start-Sleep -Seconds 1
    }
    Throw-FixedFailure
}

function New-EnrollmentToken {
    $bytes = [byte[]]::new(32)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Get-DefaultCenterAddress {
    $addresses = @(Get-NetIPConfiguration |
        Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } |
        ForEach-Object { $_.IPv4Address.IPAddress } |
        Where-Object { $_ -and $_ -notlike '169.254.*' })
    if ($addresses.Count -ne 1) {
        Throw-FixedFailure
    }
    return $addresses[0]
}

function Test-DnsName {
    param([string]$Value)
    if ($Value.Length -lt 1 -or $Value.Length -gt 253 -or $Value.EndsWith('.')) {
        return $false
    }
    foreach ($label in $Value.Split('.')) {
        if ($label -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$') {
            return $false
        }
    }
    return $true
}

function Get-InstallTargets {
    $values = [System.Collections.Generic.List[string]]::new()
    if ($TargetHostnames) {
        foreach ($value in $TargetHostnames) { $values.Add($value) }
    }
    if (-not [string]::IsNullOrWhiteSpace($TargetFile)) {
        if ($TargetHostnames -or -not (Test-Path -LiteralPath $TargetFile -PathType Leaf)) {
            Throw-FixedFailure
        }
        $resolvedTargetFile = (Resolve-Path -LiteralPath $TargetFile).Path
        foreach ($line in [IO.File]::ReadAllLines($resolvedTargetFile)) {
            if (-not [string]::IsNullOrWhiteSpace($line)) { $values.Add($line) }
        }
    }
    if ($values.Count -eq 0) {
        return @()
    }
    if ($values.Count -gt 64) {
        Throw-FixedFailure
    }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $result = [System.Collections.Generic.List[string]]::new()
    foreach ($value in $values) {
        $hostname = $value.Trim().ToLowerInvariant()
        if (-not (Test-DnsName $hostname) -or -not $seen.Add($hostname)) {
            Throw-FixedFailure
        }
        $result.Add($hostname)
    }
    return $result.ToArray()
}

$deployRoot = $PSScriptRoot
$repoRoot = Split-Path -Parent $deployRoot
$agentRoot = Join-Path $repoRoot 'agent'
$templateRoot = Join-Path $deployRoot 'agent-installer'
$envPath = Join-Path $deployRoot '.env'
$caPath = Join-Path $deployRoot 'certs\ca.crt'

if ([string]::IsNullOrWhiteSpace($CenterAddress)) {
    $CenterAddress = Get-DefaultCenterAddress
}
$CenterAddress = $CenterAddress.Trim()
if ($CenterAddress -match '[\s/\\@?#]' -or $CenterAddress.Length -gt 253) {
    Throw-FixedFailure
}

$parsedIP = $null
$isIP = [System.Net.IPAddress]::TryParse($CenterAddress, [ref]$parsedIP)
if (-not $isIP -and -not (Test-DnsName $CenterAddress)) {
    Throw-FixedFailure
}
$endpointHost = if ($isIP -and $parsedIP.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
    "[$CenterAddress]"
} else {
    $CenterAddress
}
$endpoint = "https://${endpointHost}:$CenterPort"

foreach ($required in @($envPath, $caPath, (Join-Path $agentRoot 'go.mod'),
        (Join-Path $agentRoot 'configs\agent.yaml'),
        (Join-Path $templateRoot 'install.sh'),
        (Join-Path $templateRoot 'launcher.sh'),
        (Join-Path $deployRoot 'systemd\security-agent.service'))) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        Throw-FixedFailure
    }
}

$originalEnv = [IO.File]::ReadAllText($envPath, [Text.Encoding]::UTF8)
foreach ($name in @('ENROLL_TOKENS', 'ENROLL_TARGETS_JSON')) {
    $existing = [regex]::Match($originalEnv, "(?m)^$name=(.*)$")
    if ($existing.Success -and $existing.Groups[1].Value.Trim().Length -gt 0) {
        Throw-FixedFailure
    }
}
$targets = @(Get-InstallTargets)
$ReleasePublicKeyPath = [IO.Path]::GetFullPath($ReleasePublicKeyPath)
if (-not (Test-Path -LiteralPath $ReleasePublicKeyPath -PathType Leaf)) {
    Throw-FixedFailure
}
$releasePublicKey = [IO.File]::ReadAllText($ReleasePublicKeyPath, [Text.Encoding]::UTF8).Trim()
if ($releasePublicKey -notmatch '^sentineledr-agent-release-v1 [A-Za-z0-9+/]{43}$') {
    Throw-FixedFailure
}
$ConfigPublicKeyPath = [IO.Path]::GetFullPath($ConfigPublicKeyPath)
if (-not (Test-Path -LiteralPath $ConfigPublicKeyPath -PathType Leaf)) {
    Throw-FixedFailure
}
$configPublicKey = [IO.File]::ReadAllText($ConfigPublicKeyPath, [Text.Encoding]::UTF8).Trim()
if ($configPublicKey -notmatch '^sentineledr-agent-config-v1 [A-Za-z0-9+/]{43}$') {
    Throw-FixedFailure
}
if ($targets.Count -gt 0 -and $OrganizationID -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') {
    Throw-FixedFailure
}
$expiresAt = [DateTime]::UtcNow.AddHours($TokenTTLHours).ToString('yyyy-MM-ddTHH:mm:ssZ')
$packages = [System.Collections.Generic.List[object]]::new()
if ($targets.Count -eq 0) {
    $packages.Add([PSCustomObject]@{ Hostname = ''; Token = (New-EnrollmentToken); Artifact = "sentineledr-agent-linux-$Architecture.run" })
} else {
    foreach ($hostname in $targets) {
        $packages.Add([PSCustomObject]@{
            Hostname = $hostname
            Token = (New-EnrollmentToken)
            Artifact = "sentineledr-agent-$hostname-linux-$Architecture.run"
        })
    }
}

$seeded = $false
$composeTouched = $false
$runtimeCleared = $false
$createdArtifacts = [System.Collections.Generic.List[string]]::new()
$sanEnv = if ($isIP) { 'INGEST_SERVER_IPS' } else { 'INGEST_SERVER_DNS' }
$cleanEnv = Merge-CommaValue -Text $originalEnv -Name $sanEnv -Value $CenterAddress
$cleanEnv = Set-DotEnvValue -Text $cleanEnv -Name 'ENROLL_TOKENS' -Value ''
$cleanEnv = Set-DotEnvValue -Text $cleanEnv -Name 'ENROLL_TARGETS_JSON' -Value ''

$originalComposeProjectName = [Environment]::GetEnvironmentVariable('COMPOSE_PROJECT_NAME', 'Process')
if (-not [string]::IsNullOrWhiteSpace($ComposeProjectName)) {
    $ComposeProjectName = $ComposeProjectName.Trim().ToLowerInvariant()
    if ($ComposeProjectName -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$') { Throw-FixedFailure }
}

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('sentineledr-agent-' + [guid]::NewGuid().ToString('N'))
$commonRoot = Join-Path $tempRoot 'common'
New-Item -ItemType Directory -Path $commonRoot -Force | Out-Null

if ($ComposeProjectName) {
    [Environment]::SetEnvironmentVariable('COMPOSE_PROJECT_NAME', $ComposeProjectName, 'Process')
}
Push-Location $deployRoot
try {
    $sourceMount = ($agentRoot -replace '\\', '/')
    $outputMount = ($commonRoot -replace '\\', '/')
    Invoke-Checked docker @(
        'run', '--rm', '-e', 'CGO_ENABLED=0', '-e', 'GOOS=linux', '-e', "GOARCH=$Architecture",
        '-v', "${sourceMount}:/src:ro", '-v', "${outputMount}:/out", '-w', '/src',
        'golang:1.25', 'sh', '-c',
        'go build -trimpath -ldflags="-s -w -X main.version=m4.329a" -o /out/security-agent ./cmd/agent && go build -trimpath -ldflags="-s -w" -o /out/security-agent-updater ./cmd/update-helper'
    )
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    $launcher = [IO.File]::ReadAllText((Join-Path $templateRoot 'launcher.sh'), [Text.Encoding]::UTF8).TrimEnd("`r", "`n") + "`n"
    $baseConfig = [IO.File]::ReadAllText((Join-Path $agentRoot 'configs\agent.yaml'), [Text.Encoding]::UTF8)
    $baseConfig = [regex]::Replace($baseConfig, '(?m)^  endpoint:.*$', '  endpoint: "' + $endpoint + '"', 1)

    foreach ($package in $packages) {
        $artifactPath = Join-Path $OutputDirectory $package.Artifact
        if ((Test-Path -LiteralPath $artifactPath) -or (Test-Path -LiteralPath "$artifactPath.sha256")) {
            Throw-FixedFailure
        }
        $packageRoot = Join-Path $tempRoot ([guid]::NewGuid().ToString('N'))
        $bundleRoot = Join-Path $packageRoot 'sentineledr-agent'
        $payloadRoot = Join-Path $bundleRoot 'payload'
        New-Item -ItemType Directory -Path $payloadRoot -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $commonRoot 'security-agent') -Destination $payloadRoot
        Copy-Item -LiteralPath (Join-Path $commonRoot 'security-agent-updater') -Destination $payloadRoot
        Copy-Item -LiteralPath $caPath -Destination (Join-Path $payloadRoot 'ca.crt')
        Copy-Item -LiteralPath $ReleasePublicKeyPath -Destination (Join-Path $payloadRoot 'release-signing.pub')
        Copy-Item -LiteralPath $ConfigPublicKeyPath -Destination (Join-Path $payloadRoot 'config-signing.pub')
        Copy-Item -LiteralPath (Join-Path $deployRoot 'systemd\security-agent.service') -Destination (Join-Path $payloadRoot 'security-agent.service')
        Copy-Item -LiteralPath (Join-Path $templateRoot 'install.sh') -Destination (Join-Path $bundleRoot 'install.sh')
        $config = [regex]::Replace($baseConfig, '(?m)^  enroll_token:.*$', '  enroll_token: "' + $package.Token + '"', 1)
        [IO.File]::WriteAllText((Join-Path $payloadRoot 'agent.yaml'), $config, [Text.UTF8Encoding]::new($false))
        $payloadNames = @('security-agent', 'security-agent-updater', 'agent.yaml', 'ca.crt', 'release-signing.pub', 'config-signing.pub', 'security-agent.service')
        if ($package.Hostname) {
            [IO.File]::WriteAllText((Join-Path $payloadRoot 'expected-hostname'), "$($package.Hostname)`n", [Text.UTF8Encoding]::new($false))
            $payloadNames += 'expected-hostname'
        }
        $checksumLines = foreach ($name in $payloadNames) {
            $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $payloadRoot $name)).Hash.ToLowerInvariant()
            "$hash  payload/$name"
        }
        [IO.File]::WriteAllText((Join-Path $payloadRoot 'checksums.sha256'), (($checksumLines -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
        $archivePath = Join-Path $packageRoot 'sentineledr-agent.tar.gz'
        Invoke-Checked tar @('-czf', $archivePath, '-C', $packageRoot, 'sentineledr-agent')
        if ((Get-Item -LiteralPath $archivePath).Length -gt 64MB) { Throw-FixedFailure }
        $encoded = [Convert]::ToBase64String(
            [IO.File]::ReadAllBytes($archivePath), [Base64FormattingOptions]::InsertLineBreaks).Replace("`r`n", "`n")
        $artifactTemp = Join-Path $OutputDirectory ('.' + $package.Artifact + '.tmp.' + [guid]::NewGuid().ToString('N'))
        $hashTemp = "$artifactTemp.sha256"
        [IO.File]::WriteAllText($artifactTemp, $launcher + $encoded + "`n", [Text.UTF8Encoding]::new($false))
        $artifactHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $artifactTemp).Hash.ToLowerInvariant()
        [IO.File]::WriteAllText($hashTemp, "$artifactHash  $($package.Artifact)`n", [Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $artifactTemp -Destination $artifactPath
        Move-Item -LiteralPath $hashTemp -Destination "$artifactPath.sha256"
        $createdArtifacts.Add($artifactPath)
        $createdArtifacts.Add("$artifactPath.sha256")
    }

    [IO.File]::WriteAllText($envPath, $cleanEnv, [Text.UTF8Encoding]::new($false))
    if ($targets.Count -eq 0) {
        [Environment]::SetEnvironmentVariable('ENROLL_TOKENS', $packages[0].Token, 'Process')
    } else {
        $targetItems = @($packages | ForEach-Object {
            [ordered]@{ token = $_.Token; org_id = $OrganizationID; hostname = $_.Hostname; architecture = $Architecture; expires_at = $expiresAt }
        })
        $targetEnvelope = ConvertTo-Json -InputObject $targetItems -Compress
        [Environment]::SetEnvironmentVariable('ENROLL_TARGETS_JSON', $targetEnvelope, 'Process')
    }
    $composeTouched = $true
    Invoke-Checked docker @('compose', 'up', '-d', '--no-deps', '--force-recreate', 'ingest')
    Wait-IngestReady -ConfiguredTokens $packages.Count
    $seeded = $true

    [Environment]::SetEnvironmentVariable('ENROLL_TOKENS', $null, 'Process')
    [Environment]::SetEnvironmentVariable('ENROLL_TARGETS_JSON', $null, 'Process')
    Invoke-Checked docker @('compose', 'up', '-d', '--no-deps', '--force-recreate', 'ingest')
    Wait-IngestReady -ConfiguredTokens 0
    $runtimeCleared = $true

    Write-Host "SentinelEDR Agent installers created: $($packages.Count)"
    Write-Host "Center endpoint: $endpoint"
    foreach ($package in $packages) {
        Write-Host "Package: $(Join-Path $OutputDirectory $package.Artifact)"
        $installTarget = if ($package.Hostname) { $package.Hostname } else { 'target Linux host' }
        Write-Host "Install on ${installTarget}: sudo bash ./$($package.Artifact)"
    }
    Write-Host 'Delete every package after successful enrollment; each contains one host-bound credential.'
}
finally {
    [Environment]::SetEnvironmentVariable('ENROLL_TOKENS', $null, 'Process')
    [Environment]::SetEnvironmentVariable('ENROLL_TARGETS_JSON', $null, 'Process')
    if (Test-Path -LiteralPath $envPath) {
        $currentEnv = [IO.File]::ReadAllText($envPath, [Text.Encoding]::UTF8)
        $currentEnv = Set-DotEnvValue -Text $currentEnv -Name 'ENROLL_TOKENS' -Value ''
        $currentEnv = Set-DotEnvValue -Text $currentEnv -Name 'ENROLL_TARGETS_JSON' -Value ''
        [IO.File]::WriteAllText($envPath, $currentEnv, [Text.UTF8Encoding]::new($false))
    }
    if (-not $seeded) {
        [IO.File]::WriteAllText($envPath, $originalEnv, [Text.UTF8Encoding]::new($false))
        foreach ($path in $createdArtifacts) {
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
        }
    }
    if ($composeTouched -and -not $runtimeCleared) {
        & docker compose up -d --no-deps --force-recreate ingest *> $null
    }
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force
    }
    Pop-Location
    [Environment]::SetEnvironmentVariable('COMPOSE_PROJECT_NAME', $originalComposeProjectName, 'Process')
    $packages = $null
    $targetEnvelope = $null
}
