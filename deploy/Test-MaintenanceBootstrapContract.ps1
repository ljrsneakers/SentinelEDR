[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR maintenance bootstrap contract failed: $Category"
}

$commandPath = Join-Path $PSScriptRoot '..\agent\cmd\maintenance-bootstrap\main.go'
$linuxPath = Join-Path $PSScriptRoot '..\agent\internal\toolupgrade\bootstrap_linux.go'
$capabilityPath = Join-Path $PSScriptRoot '..\agent\internal\toolupgrade\capability_linux.go'
$agentPath = Join-Path $PSScriptRoot '..\agent\cmd\agent\main.go'
foreach ($path in @($commandPath, $linuxPath, $capabilityPath, $agentPath)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Fail 'source-missing' }
}
$command = Get-Content -Raw -LiteralPath $commandPath
$linux = Get-Content -Raw -LiteralPath $linuxPath
$capability = Get-Content -Raw -LiteralPath $capabilityPath
$agent = Get-Content -Raw -LiteralPath $agentPath

$requiredCommand = @(
    'bootstrapRoot   = "/opt/security-agent/tool-bootstrap/quarantinekeyctl"',
    'transactionRoot = "/opt/security-agent/tool-update/quarantinekeyctl"',
    'toolPath        = "/opt/security-agent/bin/security-agent-quarantinekeyctl"',
    'publicKeyPath   = "/opt/security-agent/certs/release-signing.pub"',
    '"approve-initial-maintenance-bootstrap"',
    '"confirm-agent-stopped"',
    '"expected-agent-id"',
    '"architecture"',
    'status=bootstrapped'
)
foreach ($needle in $requiredCommand) {
    if (-not $command.Contains($needle, [StringComparison]::Ordinal)) { Fail 'fixed-command-boundary' }
}
$requiredLinux = @(
    'os.Geteuid() != 0',
    'tls.X509KeyPair',
    'x509.ExtKeyUsageClientAuth',
    'decoder.DisallowUnknownFields()',
    'verifyRelease(key, release)',
    'validateELF(tempPath, release.Architecture)',
    'unix.RENAME_NOREPLACE',
    'installedBootstrapMatches',
    'requireEmptyTransactionRoot'
)
foreach ($needle in $requiredLinux) {
    if (-not $linux.Contains($needle, [StringComparison]::Ordinal)) { Fail 'verification-boundary' }
}
if (-not $capability.Contains('"-maintenance-cli-capability"', [StringComparison]::Ordinal) -or
    -not $capability.Contains('DaemonCapabilityV1+"\n"', [StringComparison]::Ordinal) -or
    -not $agent.Contains('fmt.Println(toolupgrade.DaemonCapabilityV1)', [StringComparison]::Ordinal)) {
    Fail 'daemon-capability-boundary'
}

$forbiddenCommand = @(
    '(?i)flags\.(String|Bool)\("(path|url|tool|command|shell|private|signature|manifest|candidate)',
    '(?i)"https?://',
    '(?i)http\.(Post|Put|Patch|Delete)\(',
    '(?i)exec\.Command',
    '(?i)release-signing-private|private_key'
)
foreach ($pattern in $forbiddenCommand) {
    if ($command -match $pattern) { Fail 'expanded-command-surface' }
}
if ($linux -match '(?m)\bos\.Rename\(' -or $linux -match '(?m)\bwriteState\(' -or
    $linux -match '(?m)\bpreviousFile\b' -or $linux -match '(?m)\bstateFile\b') {
    Fail 'synthetic-known-good-or-rename-fallback'
}

Write-Output 'MAINTENANCE_BOOTSTRAP_CONTRACT_OK'
