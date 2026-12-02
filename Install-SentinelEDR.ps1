[CmdletBinding()]
param(
    [string]$AdminUsername = 'admin',
    [ValidateSet('owner', 'admin')]
    [string]$AdminRole = 'owner',
    [switch]$NoStart,
    [switch]$NoBrowser,
    [string]$AgentInstallerEndpoint = '',
    [switch]$WithMonitoring
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$DeployDir = Join-Path $RepoRoot 'deploy'
$EnvFile = Join-Path $DeployDir '.env'

function New-RandomBytes([int]$Count) {
    $bytes = [byte[]]::new($Count)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) }
    finally { $rng.Dispose() }
    return $bytes
}

function New-Base64UrlSecret([int]$Count = 36) {
    return [Convert]::ToBase64String((New-RandomBytes $Count)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

# Windows PowerShell 5.1 treats UTF-8 files without a BOM as the active ANSI
# code page. Keep user-facing Chinese text encoded in ASCII source so the
# one-click entrypoint parses consistently on every Windows locale.
function Get-InstallerText([string]$Encoded) {
    return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Encoded))
}

function Get-ExistingEnvKeys([string]$Path) {
    $result = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    if (Test-Path -LiteralPath $Path) {
        foreach ($line in [IO.File]::ReadAllLines($Path)) {
            if ($line -match '^([A-Z][A-Z0-9_]*)=') { [void]$result.Add($Matches[1]) }
        }
    }
    # PowerShell enumerates collection output. An empty HashSet would therefore
    # become $null on a fresh install; the unary comma returns the set itself.
    return ,$result
}

function Get-EnvValue([string]$Path, [string]$Name, [string]$Fallback) {
    if (Test-Path -LiteralPath $Path) {
        foreach ($line in [IO.File]::ReadAllLines($Path)) {
            if ($line.StartsWith("$Name=", [StringComparison]::Ordinal)) {
                return $line.Substring($Name.Length + 1)
            }
        }
    }
    return $Fallback
}

function Add-MissingEnv([string]$Path, [Collections.Specialized.OrderedDictionary]$Defaults) {
    $existing = Get-ExistingEnvKeys $Path
    $lines = [Collections.Generic.List[string]]::new()
    if (-not (Test-Path -LiteralPath $Path)) {
        $lines.Add('# SentinelEDR generated local configuration. Protect this file and rotate for production.')
    }
    foreach ($entry in $Defaults.GetEnumerator()) {
        if (-not $existing.Contains([string]$entry.Key)) {
            $lines.Add(('{0}={1}' -f $entry.Key, $entry.Value))
        }
    }
    if ($lines.Count -gt 0) {
        [IO.File]::AppendAllLines($Path, $lines, [Text.UTF8Encoding]::new($false))
    }
}

function Resolve-AgentInstallerEndpoint([string]$Configured) {
    $candidate = $Configured.Trim()
    if ([string]::IsNullOrEmpty($candidate)) {
        $addresses = [Collections.Generic.List[string]]::new()
        try {
            foreach ($network in @(Get-NetIPConfiguration -ErrorAction Stop)) {
                if ($null -eq $network.IPv4DefaultGateway) { continue }
                foreach ($address in @($network.IPv4Address)) {
                    if ($null -ne $address -and -not [string]::IsNullOrWhiteSpace($address.IPAddress)) {
                        $addresses.Add([string]$address.IPAddress)
                    }
                }
            }
        } catch {}
        if ($addresses.Count -eq 0) {
            try {
                foreach ($address in [Net.Dns]::GetHostAddresses([Net.Dns]::GetHostName())) {
                    if ($address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) {
                        $addresses.Add($address.ToString())
                    }
                }
            } catch {}
        }
        foreach ($addressText in $addresses) {
            $parsed = $null
            if ([Net.IPAddress]::TryParse($addressText, [ref]$parsed) -and
                -not [Net.IPAddress]::IsLoopback($parsed) -and
                -not $parsed.Equals([Net.IPAddress]::Any) -and
                -not $addressText.StartsWith('169.254.', [StringComparison]::Ordinal)) {
                $candidate = "https://${addressText}:8443"
                break
            }
        }
    }
    $uri = $null
    if ([string]::IsNullOrWhiteSpace($candidate) -or
        -not [Uri]::TryCreate($candidate, [UriKind]::Absolute, [ref]$uri) -or
        $uri.Scheme -ne 'https' -or $uri.Port -lt 1 -or $uri.Port -gt 65535 -or
        -not [string]::IsNullOrEmpty($uri.UserInfo) -or $uri.AbsolutePath -ne '/' -or
        -not [string]::IsNullOrEmpty($uri.Query) -or -not [string]::IsNullOrEmpty($uri.Fragment)) {
        throw (Get-InstallerText '5peg5rOV56Gu5a6aIEFnZW50IOWuieijheerr+eCue+8jOivt+S9v+eUqCAtQWdlbnRJbnN0YWxsZXJFbmRwb2ludCDmjIflrprlj6/ovr7nmoQgSFRUUFMg5Zyw5Z2A44CC')
    }
    $hostIP = $null
    $isIP = [Net.IPAddress]::TryParse($uri.Host, [ref]$hostIP)
    if (($isIP -and ([Net.IPAddress]::IsLoopback($hostIP) -or $hostIP.Equals([Net.IPAddress]::Any))) -or
        $uri.Host.Equals('localhost', [StringComparison]::OrdinalIgnoreCase)) {
        throw (Get-InstallerText '5peg5rOV56Gu5a6aIEFnZW50IOWuieijheerr+eCue+8jOivt+S9v+eUqCAtQWdlbnRJbnN0YWxsZXJFbmRwb2ludCDmjIflrprlj6/ovr7nmoQgSFRUUFMg5Zyw5Z2A44CC')
    }
    return [pscustomobject]@{ Endpoint = $uri.AbsoluteUri.TrimEnd('/'); Host = $uri.Host; IsIP = $isIP }
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw (Get-InstallerText '5pyq5qOA5rWL5YiwIERvY2tlcuOAguivt+WFiOWuieijheW5tuWQr+WKqCBEb2NrZXIgRGVza3RvcOOAgg==')
}
$dockerInfo = & docker info --format '{{.ServerVersion}}' 2>$null
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($dockerInfo)) {
    throw (Get-InstallerText 'RG9ja2VyIERlc2t0b3Ag5bCa5pyq6L+Q6KGM44CC6K+35ZCv5YqoIERvY2tlciBEZXNrdG9wIOWQjumHjeivleOAgg==')
}

$hmacKey = [Convert]::ToBase64String((New-RandomBytes 32))
$configuredWebPort = Get-EnvValue $EnvFile 'WEB_PORT' '8081'
$installerEndpoint = Resolve-AgentInstallerEndpoint $AgentInstallerEndpoint
$defaults = [ordered]@{
    REDIS_ADMIN_PASSWORD = New-Base64UrlSecret
    REDIS_INGEST_PASSWORD = New-Base64UrlSecret
    REDIS_WORKER_PASSWORD = New-Base64UrlSecret
    REDIS_REPLAY_PASSWORD = New-Base64UrlSecret
    REDIS_RETIRE_PASSWORD = New-Base64UrlSecret
    POSTGRES_PASSWORD = New-Base64UrlSecret
    POSTGRES_MIGRATOR_PASSWORD = New-Base64UrlSecret
    POSTGRES_INGEST_PASSWORD = New-Base64UrlSecret
    POSTGRES_API_PASSWORD = New-Base64UrlSecret
    POSTGRES_WORKER_PASSWORD = New-Base64UrlSecret
    POSTGRES_ADMIN_PASSWORD = New-Base64UrlSecret
    POSTGRES_REPLAY_PASSWORD = New-Base64UrlSecret
    POSTGRES_RETIRE_PASSWORD = New-Base64UrlSecret
    POSTGRES_MIGRATOR_ACTIVE_SLOT = 'a'
    POSTGRES_INGEST_ACTIVE_SLOT = 'a'
    POSTGRES_API_ACTIVE_SLOT = 'a'
    POSTGRES_WORKER_ACTIVE_SLOT = 'a'
    POSTGRES_ADMIN_ACTIVE_SLOT = 'a'
    POSTGRES_REPLAY_ACTIVE_SLOT = 'a'
    POSTGRES_RETIRE_ACTIVE_SLOT = 'a'
    POSTGRES_FINALIZE_LEGACY_LOGINS = '0'
    JWT_SECRET = New-Base64UrlSecret 48
    JWT_PREVIOUS_SECRET = ''
    JWT_TTL_MINUTES = '15'
    MFA_MASTER_KEY = New-Base64UrlSecret 32
    MFA_PREVIOUS_MASTER_KEY = ''
    MFA_TOTP_REWRAP_ENABLED = '0'
    REFRESH_MASTER_KEY = New-Base64UrlSecret 32
    REFRESH_PREVIOUS_MASTER_KEY = ''
    AUTH_PUBLIC_ORIGIN = "http://127.0.0.1:$configuredWebPort"
    AUTH_REFRESH_COOKIE_SECURE = '0'
    AI_SETTINGS_MASTER_KEY = New-Base64UrlSecret 32
    ALERT_CREDENTIALS_MASTER_KEY = New-Base64UrlSecret 32
    ALERT_OUTBOX_MASTER_KEY = New-Base64UrlSecret 32
    ALERT_OUTBOX_PREVIOUS_MASTER_KEY = ''
    EVENTS_HMAC_ACTIVE_KID = 'local-v1'
    EVENTS_HMAC_KEYS = "local-v1:$hmacKey"
    REDIS_MAXMEMORY_BYTES = '536870912'
    REDIS_CONTAINER_MEMORY_BYTES = '1073741824'
    WEB_HTTP_BIND_HOST = '127.0.0.1'
    WEB_PORT = '8081'
    AGENT_INSTALLER_ENDPOINT = $installerEndpoint.Endpoint
}
if ($installerEndpoint.IsIP) { $defaults['INGEST_SERVER_IPS'] = $installerEndpoint.Host }
else { $defaults['INGEST_SERVER_DNS'] = $installerEndpoint.Host }
Add-MissingEnv $EnvFile $defaults
if ($WithMonitoring) {
    $monitoringDefaults = [ordered]@{
        PROMETHEUS_BIND_HOST = '127.0.0.1'
        PROMETHEUS_PORT = '9090'
        PROMETHEUS_RETENTION_TIME = '15d'
    }
    Add-MissingEnv $EnvFile $monitoringDefaults
}
$webPort = Get-EnvValue $EnvFile 'WEB_PORT' '8081'
$prometheusPort = Get-EnvValue $EnvFile 'PROMETHEUS_PORT' '9090'
Write-Host (Get-InstallerText '5pys5Zyw5a6J5YWo6YWN572u5bey5bCx57uq44CC') -ForegroundColor Green

if ($NoStart) {
    Write-Host (Get-InstallerText '5bey5oyJIC1Ob1N0YXJ0IOS7heWujOaIkOmFjee9ru+8jOacquWQr+WKqOS7u+S9leWuueWZqOOAgg==')
    exit 0
}

Push-Location $DeployDir
try {
    Write-Host (Get-InstallerText '5q2j5Zyo5p6E5bu65bm25ZCv5YqoIFNlbnRpbmVsRURS77yM6K+356iN5YCZ4oCm') -ForegroundColor Cyan
    $composeUpArgs = @('compose')
    if ($WithMonitoring) { $composeUpArgs += @('--profile', 'monitoring') }
    $composeUpArgs += @('up', '-d', '--build')
    & docker @composeUpArgs
    if ($LASTEXITCODE -ne 0) { throw (Get-InstallerText 'RG9ja2VyIENvbXBvc2Ug5ZCv5Yqo5aSx6LSl44CC') }

    $plainPassword = [Environment]::GetEnvironmentVariable('SENTINELEDR_ADMIN_PASSWORD', 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_ADMIN_PASSWORD', $null, 'Process')
    if ([string]::IsNullOrEmpty($plainPassword)) {
        $secure = Read-Host (Get-InstallerText '6K6+572u566h55CG5ZGY5a+G56CB77yI6Iez5bCRIDgg5Liq5a2X56ym77yJ') -AsSecureString
        $handle = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try { $plainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($handle) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($handle) }
    }
    if ([string]::IsNullOrEmpty($plainPassword) -or $plainPassword.Length -lt 8) {
        throw (Get-InstallerText '566h55CG5ZGY5a+G56CB6Iez5bCR6ZyA6KaBIDgg5Liq5a2X56ym44CC')
    }
    [Environment]::SetEnvironmentVariable('ADMIN_PASSWORD', $plainPassword, 'Process')
    try {
        & docker compose --profile tools run --rm adminctl -username $AdminUsername -role $AdminRole
        if ($LASTEXITCODE -ne 0) { throw (Get-InstallerText '566h55CG5ZGY6LSm5oi35Yid5aeL5YyW5aSx6LSl44CC') }
    }
    finally {
        [Environment]::SetEnvironmentVariable('ADMIN_PASSWORD', $null, 'Process')
        $plainPassword = $null
    }

    Write-Host ''
    Write-Host (Get-InstallerText 'U2VudGluZWxFRFIg5bey5ZCv5Yqo44CC') -ForegroundColor Green
    Write-Host ((Get-InstallerText '55m75b2V5Zyw5Z2A77yaaHR0cDovLzEyNy4wLjAuMTp7MH0=') -f $webPort)
    Write-Host ((Get-InstallerText '55So5oi35ZCN77yaezB9') -f $AdminUsername)
    Write-Host (Get-InstallerText 'QUkg6YWN572u77ya55m75b2V5ZCO6L+b5YWl44CM57O757uf6K6+572u44CN44CC')
    if ($WithMonitoring) {
        Write-Host ('Prometheus: http://127.0.0.1:{0}' -f $prometheusPort)
    }
    if (-not $NoBrowser) { Start-Process ('http://127.0.0.1:{0}' -f $webPort) }
}
finally {
    Pop-Location
}
