[CmdletBinding()]
param(
    [string]$ProjectName = '',
    [switch]$ApproveMonitoringDeactivation
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$composeFile = [IO.Path]::GetFullPath((Join-Path $repoRoot 'deploy\docker-compose.yml'))
$preflightScript = Join-Path $repoRoot 'Test-SentinelEDRMonitoringActivationReadiness.ps1'
$profileScript = Join-Path $repoRoot 'Get-SentinelEDRMonitoringProfileState.ps1'
$approvalPhrase = 'APPROVE SENTINELEDR MONITORING STOP AND REMOVE CONTAINERS'
try { $engine = (Get-Process -Id $PID).Path }
catch {
    Write-Output 'SENTINELEDR MONITORING DEACTIVATION BLOCKED - unavailable'
    exit 2
}

function Complete-Deactivation([string]$Message, [int]$Code) {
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
        @('valid','invalid','unavailable') -notcontains [string]$result.compose_state -or
        @('disabled','running','abnormal','unavailable') -notcontains [string]$result.profile_state -or
        [int]$result.profile_running -lt 0 -or [int]$result.profile_running -gt 2 -or
        [int]$result.profile_expected -ne 2 -or [int]$result.images_expected -ne 2) {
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

$mutationAttempted = $false
try {
    if (-not (Test-Path -LiteralPath $composeFile -PathType Leaf) -or
        -not (Test-Path -LiteralPath $preflightScript -PathType Leaf) -or
        -not (Test-Path -LiteralPath $profileScript -PathType Leaf) -or
        -not (Get-Command docker -ErrorAction SilentlyContinue)) {
        Complete-Deactivation 'SENTINELEDR MONITORING DEACTIVATION BLOCKED - unavailable' 2
    }

    $initial = Get-Preflight $ProjectName
    if ($null -eq $initial -or [string]$initial.compose_state -cne 'valid') {
        Complete-Deactivation 'SENTINELEDR MONITORING DEACTIVATION BLOCKED - preflight-failed' 2
    }
    if ([string]$initial.profile_state -ceq 'disabled' -and [int]$initial.profile_running -eq 0) {
        Complete-Deactivation 'SENTINELEDR MONITORING DEACTIVATION ALREADY DISABLED - no changes' 0
    }
    if (@('running','abnormal') -notcontains [string]$initial.profile_state) {
        Complete-Deactivation 'SENTINELEDR MONITORING DEACTIVATION BLOCKED - state-unavailable' 2
    }

    if (-not $ApproveMonitoringDeactivation) {
        $entered = Read-Host "Type exactly: $approvalPhrase"
        if ([string]$entered -cne $approvalPhrase) {
            Complete-Deactivation 'SENTINELEDR MONITORING DEACTIVATION CANCELLED - no changes' 2
        }
    }

    $resolvedProject = Resolve-ProjectName
    if ([string]::IsNullOrEmpty($resolvedProject)) {
        Complete-Deactivation 'SENTINELEDR MONITORING DEACTIVATION BLOCKED - project-changed' 2
    }
    $confirmed = Get-Preflight $resolvedProject
    if ($null -eq $confirmed -or [string]$confirmed.compose_state -cne 'valid') {
        Complete-Deactivation 'SENTINELEDR MONITORING DEACTIVATION BLOCKED - pre-stop-state-changed' 2
    }
    if ([string]$confirmed.profile_state -ceq 'disabled' -and [int]$confirmed.profile_running -eq 0) {
        Complete-Deactivation 'SENTINELEDR MONITORING DEACTIVATION ALREADY DISABLED - no changes' 0
    }
    if (@('running','abnormal') -notcontains [string]$confirmed.profile_state) {
        Complete-Deactivation 'SENTINELEDR MONITORING DEACTIVATION BLOCKED - pre-stop-state-changed' 2
    }
    $base = @('compose','-p',$resolvedProject,'-f',$composeFile,'--profile','monitoring')
    $mutationAttempted = $true
    $stop = Invoke-DockerSafe ($base + @('stop','-t','10','prometheus','node-exporter'))
    $remove = Invoke-DockerSafe ($base + @('rm','-f','-s','prometheus','node-exporter'))
    $final = Get-Preflight $resolvedProject
    if ($null -ne $final -and
        [string]$final.compose_state -ceq 'valid' -and
        [string]$final.profile_state -ceq 'disabled' -and [int]$final.profile_running -eq 0) {
        Complete-Deactivation 'SENTINELEDR MONITORING DEACTIVATION OK - containers removed; images, data, network, configuration and textfiles preserved' 0
    }
    Complete-Deactivation 'SENTINELEDR MONITORING DEACTIVATION FAILED - state requires review; preserved artifacts were not deleted' 2
} catch {
    if ($mutationAttempted) {
        Complete-Deactivation 'SENTINELEDR MONITORING DEACTIVATION FAILED - state requires review; preserved artifacts were not deleted' 2
    }
    Complete-Deactivation 'SENTINELEDR MONITORING DEACTIVATION BLOCKED - internal' 2
}
