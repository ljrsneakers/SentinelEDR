[CmdletBinding()]
param(
    [string]$ProjectName = '',
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$deployDir = Join-Path $repoRoot 'deploy'
$composeFile = [IO.Path]::GetFullPath((Join-Path $deployDir 'docker-compose.yml'))
$envFile = Join-Path $deployDir '.env'
$profileScript = Join-Path $repoRoot 'Get-SentinelEDRMonitoringProfileState.ps1'
$unknownProfile = [pscustomobject][ordered]@{ state = 'unavailable'; running = 0; expected = 2 }

function Test-ExactKeys($Object, [string[]]$Expected) {
    if ($null -eq $Object) { return $false }
    $actual = @($Object.PSObject.Properties.Name | Sort-Object)
    return -not [bool](Compare-Object ($Expected | Sort-Object) $actual)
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

function Complete-Readiness([string]$State, [string]$Reason, [int]$Code,
    [string]$ComposeState, $Profile, [string]$PortState, [int]$CachedImages) {
    $result = [pscustomobject][ordered]@{
        schema = 'sentineledr-monitoring-activation-readiness-v1'
        checked_at = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        state = $State
        reason = $Reason
        compose_state = $ComposeState
        profile_state = [string]$Profile.state
        profile_running = [int]$Profile.running
        profile_expected = 2
        port_state = $PortState
        images_cached = $CachedImages
        images_expected = 2
        boundaries = @('read_only','no_pull','no_start','no_reload','no_health_claim','port_snapshot_racy')
    }
    if ($Json) {
        $result | ConvertTo-Json -Depth 3 -Compress
    } else {
        $label = $State.ToUpperInvariant()
        Write-Output ("SENTINELEDR MONITORING PREFLIGHT $label - reason=$Reason; " +
            "compose=$ComposeState; profile=$($Profile.state),$($Profile.running)/2; " +
            "port=$PortState; images=$CachedImages/2")
    }
    exit $Code
}

function Get-SafeServices([string[]]$Arguments) {
    $call = Invoke-DockerSafe $Arguments
    $raw = @($call.output)
    if ($call.code -ne 0 -or $raw.Count -gt 32) { return $null }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $result = [Collections.Generic.List[string]]::new()
    foreach ($value in $raw) {
        $service = ([string]$value).Trim()
        if ($service -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$' -or -not $seen.Add($service)) {
            return $null
        }
        $result.Add($service)
    }
    return ,$result.ToArray()
}

function Test-SameSet([string[]]$Actual, [string[]]$Expected) {
    return -not [bool](Compare-Object ($Actual | Sort-Object) ($Expected | Sort-Object))
}

if (-not (Test-Path -LiteralPath $composeFile -PathType Leaf) -or
    -not (Test-Path -LiteralPath $profileScript -PathType Leaf) -or
    -not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Complete-Readiness 'unknown' 'unavailable' 3 'unavailable' $unknownProfile 'unknown' 0
}

$call = Invoke-DockerSafe @('info','--format','{{.ServerVersion}}')
if ($call.code -ne 0) {
    Complete-Readiness 'unknown' 'unavailable' 3 'unavailable' $unknownProfile 'unknown' 0
}
$call = Invoke-DockerSafe @('compose','version')
if ($call.code -ne 0) {
    Complete-Readiness 'unknown' 'unavailable' 3 'unavailable' $unknownProfile 'unknown' 0
}

if ([string]::IsNullOrWhiteSpace($ProjectName)) {
    $call = Invoke-DockerSafe @('compose','ls','--format','json')
    $rawProjects = (@($call.output) -join "`n")
    if ($call.code -ne 0 -or [Text.Encoding]::UTF8.GetByteCount($rawProjects) -gt 262144) {
        Complete-Readiness 'unknown' 'unavailable' 3 'unavailable' $unknownProfile 'unknown' 0
    }
    try { $projects = $rawProjects | ConvertFrom-Json }
    catch { Complete-Readiness 'unknown' 'unavailable' 3 'unavailable' $unknownProfile 'unknown' 0 }
    $projectMatches = [Collections.Generic.List[string]]::new()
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
                $projectMatches.Add($name)
                break
            }
        }
    }
    $unique = @($projectMatches | Sort-Object -Unique)
    if ($unique.Count -ne 1) {
        Complete-Readiness 'unknown' 'unavailable' 3 'unavailable' $unknownProfile 'unknown' 0
    }
    $ProjectName = $unique[0]
} elseif ($ProjectName -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$') {
    Complete-Readiness 'unknown' 'unavailable' 3 'unavailable' $unknownProfile 'unknown' 0
}

$port = 9090
$envValid = $true
if (Test-Path -LiteralPath $envFile) {
    try {
        $info = Get-Item -LiteralPath $envFile -Force
        if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $info.Length -gt 1048576) {
            $envValid = $false
        } else {
            $seenBind = $false
            $seenPort = $false
            foreach ($line in [IO.File]::ReadLines($envFile)) {
                if ($line -match '^PROMETHEUS_BIND_HOST=(.*)$') {
                    $bindText = [string]$Matches[1]
                    if ($seenBind -or $bindText -cne '127.0.0.1') { $envValid = $false; break }
                    $seenBind = $true
                } elseif ($line -match '^PROMETHEUS_PORT=(.*)$') {
                    $portText = [string]$Matches[1]
                    if ($seenPort -or $portText -notmatch '^\d{1,5}$') { $envValid = $false; break }
                    $seenPort = $true
                    try { $port = [int]$portText } catch { $envValid = $false; break }
                    if ($port -lt 1 -or $port -gt 65535) { $envValid = $false; break }
                }
            }
        }
    } catch { $envValid = $false }
}
if (-not $envValid) {
    Complete-Readiness 'blocked' 'configuration-invalid' 2 'invalid' $unknownProfile 'unknown' 0
}

$call = Invoke-DockerSafe @('compose','-p',$ProjectName,'-f',$composeFile,'--profile','monitoring','config','--quiet')
if ($call.code -ne 0 -or @($call.output).Count -ne 0) {
    Complete-Readiness 'blocked' 'compose-invalid' 2 'invalid' $unknownProfile 'unknown' 0
}
$defaultServices = Get-SafeServices @('compose','-p',$ProjectName,'-f',$composeFile,'config','--services')
$profileServices = Get-SafeServices @('compose','-p',$ProjectName,'-f',$composeFile,'--profile','monitoring','config','--services')
$expectedDefault = @('api','dbroles','ingest','installer-renderer','migrate','pdf-renderer','postgres','redis','web','worker')
$expectedProfile = @($expectedDefault + @('node-exporter','prometheus'))
if ($null -eq $defaultServices -or $null -eq $profileServices -or
    -not (Test-SameSet $defaultServices $expectedDefault) -or
    -not (Test-SameSet $profileServices $expectedProfile)) {
    Complete-Readiness 'blocked' 'compose-invalid' 2 'invalid' $unknownProfile 'unknown' 0
}

try { $profile = & $profileScript -ProjectName $ProjectName -ComposeFile $composeFile }
catch { $profile = $unknownProfile }
if (-not (Test-ExactKeys $profile @('expected','running','state')) -or
    @('disabled','running','abnormal','unavailable') -notcontains [string]$profile.state -or
    [int]$profile.expected -ne 2 -or [int]$profile.running -lt 0 -or [int]$profile.running -gt 2) {
    $profile = $unknownProfile
}

$cached = 0
foreach ($image in @('prom/prometheus:v3.5.5','prom/node-exporter:v1.12.1')) {
    $call = Invoke-DockerSafe @('image','inspect',$image,'--format','{{.Id}}')
    if ($call.code -eq 0 -and @($call.output).Count -eq 1) { $cached++ }
}

$portState = 'unknown'
try {
    $listeners = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
    $portState = if (@($listeners | Where-Object { $_.Port -eq $port }).Count -gt 0) {
        'occupied'
    } else { 'available' }
} catch { $portState = 'unknown' }

if ($profile.state -eq 'unavailable') {
    Complete-Readiness 'unknown' 'unavailable' 3 'valid' $profile $portState $cached
}
if ($profile.state -eq 'running') {
    Complete-Readiness 'already-running' 'already-running' 1 'valid' $profile $portState $cached
}
if ($profile.state -eq 'abnormal') {
    Complete-Readiness 'blocked' 'profile-abnormal' 2 'valid' $profile $portState $cached
}
if ($portState -eq 'unknown') {
    Complete-Readiness 'unknown' 'unavailable' 3 'valid' $profile $portState $cached
}
if ($portState -eq 'occupied') {
    Complete-Readiness 'blocked' 'port-occupied' 2 'valid' $profile $portState $cached
}
if ($cached -ne 2) {
    Complete-Readiness 'blocked' 'pull-required' 2 'valid' $profile $portState $cached
}
Complete-Readiness 'ready' 'none' 0 'valid' $profile $portState $cached
