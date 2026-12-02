[CmdletBinding()]
param(
    [string]$ProjectName = '',
    [switch]$ApproveMonitoringActivation
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$deployDir = Join-Path $repoRoot 'deploy'
$composeFile = [IO.Path]::GetFullPath((Join-Path $deployDir 'docker-compose.yml'))
$envFile = Join-Path $deployDir '.env'
$preflightScript = Join-Path $repoRoot 'Test-SentinelEDRMonitoringActivationReadiness.ps1'
$profileScript = Join-Path $repoRoot 'Get-SentinelEDRMonitoringProfileState.ps1'
$readinessScript = Join-Path $repoRoot 'Test-SentinelEDRPrometheusReadiness.ps1'
$approvalPhrase = 'APPROVE SENTINELEDR MONITORING PULL AND START'
try { $engine = (Get-Process -Id $PID).Path }
catch {
    Write-Output 'SENTINELEDR MONITORING ACTIVATION BLOCKED - unavailable'
    exit 2
}

function Complete-Activation([string]$Message, [int]$Code) {
    Write-Output $Message
    exit $Code
}

function Invoke-DockerSafe([string[]]$Arguments) {
    $previousPreference = $ErrorActionPreference
    $previousEncoding = [Console]::OutputEncoding
    try {
        $ErrorActionPreference = 'Continue'
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        $output = @(& docker @Arguments 2>$null)
        return [pscustomobject][ordered]@{ code = [int]$LASTEXITCODE; output = @($output) }
    } catch {
        return [pscustomobject][ordered]@{ code = 255; output = @() }
    } finally {
        [Console]::OutputEncoding = $previousEncoding
        $ErrorActionPreference = $previousPreference
    }
}

function Invoke-ScriptSafe([string]$Script, [string[]]$Arguments) {
    try {
        $output = @(& $engine -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Script @Arguments 2>$null)
        return [pscustomobject][ordered]@{ code = [int]$LASTEXITCODE; output = @($output) }
    } catch {
        return [pscustomobject][ordered]@{ code = 255; output = @() }
    }
}

function Test-ExactKeys($Object, [string[]]$Expected) {
    if ($null -eq $Object) { return $false }
    $actual = @($Object.PSObject.Properties.Name | Sort-Object)
    return -not [bool](Compare-Object ($Expected | Sort-Object) $actual)
}

function Get-Preflight([string]$ValidatedProjectName) {
    $arguments = @('-Json')
    if (-not [string]::IsNullOrEmpty($ValidatedProjectName)) {
        $arguments = @('-ProjectName', $ValidatedProjectName, '-Json')
    }
    $call = Invoke-ScriptSafe $preflightScript $arguments
    $text = @($call.output) -join "`n"
    if ([Text.Encoding]::UTF8.GetByteCount($text) -gt 8192 -or @($call.output).Count -ne 1) {
        return $null
    }
    try { $result = $text | ConvertFrom-Json }
    catch { return $null }
    $keys = @('boundaries','checked_at','compose_state','images_cached','images_expected',
        'port_state','profile_expected','profile_running','profile_state','reason','schema','state')
    if (-not (Test-ExactKeys $result $keys) -or
        [string]$result.schema -cne 'sentineledr-monitoring-activation-readiness-v1' -or
        @('ready','already-running','blocked','unknown') -notcontains [string]$result.state -or
        [int]$result.images_cached -lt 0 -or [int]$result.images_cached -gt 2 -or
        [int]$result.images_expected -ne 2 -or [int]$result.profile_expected -ne 2 -or
        [int]$result.profile_running -lt 0 -or [int]$result.profile_running -gt 2) {
        return $null
    }
    $expectedCode = switch ([string]$result.state) {
        'ready' { 0 }
        'already-running' { 1 }
        'blocked' { 2 }
        default { 3 }
    }
    if ($call.code -ne $expectedCode) { return $null }
    return $result
}

function Resolve-ProjectName {
    if (-not [string]::IsNullOrWhiteSpace($ProjectName)) {
        if ($ProjectName -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$') { return $null }
        return $ProjectName
    }
    $call = Invoke-DockerSafe @('compose','ls','--format','json')
    $raw = @($call.output) -join "`n"
    if ($call.code -ne 0 -or [Text.Encoding]::UTF8.GetByteCount($raw) -gt 262144) { return $null }
    try { $projects = $raw | ConvertFrom-Json }
    catch { return $null }
    $found = [Collections.Generic.List[string]]::new()
    foreach ($project in $projects) {
        $name = [string]$project.Name
        if ($name -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$') { continue }
        foreach ($pathValue in ([string]$project.ConfigFiles -split ',')) {
            if ([string]::IsNullOrWhiteSpace($pathValue)) { continue }
            try { $candidate = [IO.Path]::GetFullPath($pathValue.Trim()) } catch { continue }
            $comparison = if ([IO.Path]::DirectorySeparatorChar -eq '\') {
                [StringComparison]::OrdinalIgnoreCase
            } else { [StringComparison]::Ordinal }
            if ([string]::Equals($candidate, $composeFile, $comparison)) {
                $found.Add($name)
                break
            }
        }
    }
    $unique = @($found | Sort-Object -Unique)
    if ($unique.Count -ne 1) { return $null }
    return $unique[0]
}

function Get-ValidatedPort {
    $port = 9090
    if (-not (Test-Path -LiteralPath $envFile)) { return $port }
    try {
        $info = Get-Item -LiteralPath $envFile -Force
        if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $info.Length -gt 1048576) {
            return $null
        }
        $seenBind = $false
        $seenPort = $false
        foreach ($line in [IO.File]::ReadLines($envFile)) {
            if ($line -match '^PROMETHEUS_BIND_HOST=(.*)$') {
                $bindText = [string]$Matches[1]
                if ($seenBind -or $bindText -cne '127.0.0.1') { return $null }
                $seenBind = $true
            } elseif ($line -match '^PROMETHEUS_PORT=(.*)$') {
                $portText = [string]$Matches[1]
                if ($seenPort -or $portText -notmatch '^\d{1,5}$') { return $null }
                $seenPort = $true
                try { $port = [int]$portText } catch { return $null }
                if ($port -lt 1 -or $port -gt 65535) { return $null }
            }
        }
    } catch { return $null }
    return $port
}

function Invoke-MonitoringRollback([string]$ValidatedProjectName) {
    $base = @('compose','-p',$ValidatedProjectName,'-f',$composeFile,'--profile','monitoring')
    $null = Invoke-DockerSafe ($base + @('stop','-t','10','prometheus','node-exporter'))
    $null = Invoke-DockerSafe ($base + @('rm','-f','-s','-v','prometheus','node-exporter'))
}

$startAttempted = $false
$resolvedProject = ''
try {
if (-not (Test-Path -LiteralPath $composeFile -PathType Leaf) -or
    -not (Test-Path -LiteralPath $preflightScript -PathType Leaf) -or
    -not (Test-Path -LiteralPath $profileScript -PathType Leaf) -or
    -not (Test-Path -LiteralPath $readinessScript -PathType Leaf) -or
    -not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Complete-Activation 'SENTINELEDR MONITORING ACTIVATION BLOCKED - unavailable' 2
}

$initial = Get-Preflight $ProjectName
if ($null -eq $initial) {
    Complete-Activation 'SENTINELEDR MONITORING ACTIVATION BLOCKED - preflight-failed' 2
}
if ([string]$initial.state -ceq 'already-running') {
    Complete-Activation 'SENTINELEDR MONITORING ACTIVATION ALREADY ACTIVE - no changes' 0
}
$eligible = ([string]$initial.state -ceq 'ready' -and [string]$initial.reason -ceq 'none') -or
    ([string]$initial.state -ceq 'blocked' -and [string]$initial.reason -ceq 'pull-required')
if (-not $eligible) {
    Complete-Activation 'SENTINELEDR MONITORING ACTIVATION BLOCKED - preflight-not-ready' 2
}

if (-not $ApproveMonitoringActivation) {
    $entered = Read-Host "Type exactly: $approvalPhrase"
    if ([string]$entered -cne $approvalPhrase) {
        Complete-Activation 'SENTINELEDR MONITORING ACTIVATION CANCELLED - no changes' 2
    }
}

$resolvedProject = Resolve-ProjectName
$port = Get-ValidatedPort
if ([string]::IsNullOrEmpty($resolvedProject) -or $null -eq $port) {
    Complete-Activation 'SENTINELEDR MONITORING ACTIVATION BLOCKED - configuration-changed' 2
}
$base = @('compose','-p',$resolvedProject,'-f',$composeFile,'--profile','monitoring')

if ([string]$initial.reason -ceq 'pull-required') {
    $pull = Invoke-DockerSafe ($base + @('pull','node-exporter','prometheus'))
    if ($pull.code -ne 0) {
        Complete-Activation 'SENTINELEDR MONITORING ACTIVATION FAILED - pull; no containers started' 2
    }
}

$confirmed = Get-Preflight $resolvedProject
if ($null -eq $confirmed -or [string]$confirmed.state -cne 'ready' -or
    [string]$confirmed.reason -cne 'none') {
    Complete-Activation 'SENTINELEDR MONITORING ACTIVATION BLOCKED - pre-start-state-changed' 2
}

$startAttempted = $true
$up = Invoke-DockerSafe ($base + @('up','-d','--no-deps','--no-build','--pull','never',
    'node-exporter','prometheus'))
if ($up.code -ne 0) {
    Invoke-MonitoringRollback $resolvedProject
    Complete-Activation 'SENTINELEDR MONITORING ACTIVATION FAILED - start; monitoring containers removed; cached artifacts may remain' 2
}

try { $profile = & $profileScript -ProjectName $resolvedProject -ComposeFile $composeFile }
catch { $profile = $null }
$profileReady = $null -ne $profile -and (Test-ExactKeys $profile @('expected','running','state')) -and
    [string]$profile.state -ceq 'running' -and [int]$profile.running -eq 2 -and [int]$profile.expected -eq 2
if (-not $profileReady) {
    Invoke-MonitoringRollback $resolvedProject
    Complete-Activation 'SENTINELEDR MONITORING ACTIVATION FAILED - container-state; monitoring containers removed; cached artifacts may remain' 2
}

$probe = Invoke-ScriptSafe $readinessScript @('-Port', [string]$port)
if ($probe.code -ne 0 -or @($probe.output).Count -ne 1 -or
    [string]$probe.output[0] -cne 'SENTINELEDR PROMETHEUS READINESS READY') {
    Invoke-MonitoringRollback $resolvedProject
    Complete-Activation 'SENTINELEDR MONITORING ACTIVATION FAILED - readiness; monitoring containers removed; cached artifacts may remain' 2
}

Complete-Activation 'SENTINELEDR MONITORING ACTIVATION OK - containers running and Prometheus ready; scrape, rules and alerts not claimed' 0
} catch {
    if ($startAttempted -and -not [string]::IsNullOrEmpty($resolvedProject)) {
        try { Invoke-MonitoringRollback $resolvedProject } catch {}
        Complete-Activation 'SENTINELEDR MONITORING ACTIVATION FAILED - internal; monitoring containers removed; cached artifacts may remain' 2
    }
    Complete-Activation 'SENTINELEDR MONITORING ACTIVATION BLOCKED - internal' 2
}
