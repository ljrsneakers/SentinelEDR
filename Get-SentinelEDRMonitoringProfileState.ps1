[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$ProjectName,
    [Parameter(Mandatory)] [string]$ComposeFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-State([string]$State, [int]$Running) {
    return [pscustomobject][ordered]@{
        state = $State
        running = $Running
        expected = 2
    }
}

function Get-ServiceLines([string[]]$DockerArguments) {
    $raw = @(& docker @DockerArguments 2>$null)
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0 -or $raw.Count -gt 64) { return $null }
    $result = [Collections.Generic.List[string]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($lineValue in $raw) {
        $line = ([string]$lineValue).Trim()
        if ($line -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$' -or -not $seen.Add($line)) {
            return $null
        }
        $result.Add($line)
    }
    return ,$result.ToArray()
}

try {
    if ($ProjectName -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$') { return (New-State 'unavailable' 0) }
    try { $resolvedCompose = [IO.Path]::GetFullPath($ComposeFile) }
    catch { return (New-State 'unavailable' 0) }
    if (-not [IO.Path]::IsPathRooted($ComposeFile) -or
        -not (Test-Path -LiteralPath $resolvedCompose -PathType Leaf)) {
        return (New-State 'unavailable' 0)
    }
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { return (New-State 'unavailable' 0) }

    $base = @('compose', '-p', $ProjectName, '-f', $resolvedCompose, '--profile', 'monitoring', 'ps')
    $present = Get-ServiceLines ($base + @('-a', '--services'))
    if ($null -eq $present) { return (New-State 'unavailable' 0) }
    $running = Get-ServiceLines ($base + @('--services', '--status', 'running'))
    if ($null -eq $running) { return (New-State 'unavailable' 0) }
    foreach ($service in $running) {
        if ($present -notcontains $service) { return (New-State 'unavailable' 0) }
    }

    $expected = @('node-exporter', 'prometheus')
    $presentMonitoring = @($expected | Where-Object { $present -ccontains $_ })
    $runningMonitoring = @($expected | Where-Object { $running -ccontains $_ })
    if ($presentMonitoring.Count -eq 0 -and $runningMonitoring.Count -eq 0) {
        return (New-State 'disabled' 0)
    }
    if ($presentMonitoring.Count -eq 2 -and $runningMonitoring.Count -eq 2) {
        return (New-State 'running' 2)
    }
    return (New-State 'abnormal' $runningMonitoring.Count)
}
catch {
    return (New-State 'unavailable' 0)
}
