[CmdletBinding()]
param(
    [ValidateSet('Status', 'Prepare', 'Activate', 'Finalize')]
    [string]$Stage = 'Status',
    [ValidatePattern('^[a-z0-9][a-z0-9_-]{0,62}$')]
    [string]$ProjectName = 'deploy',
    [switch]$ApproveAlertOutboxKeyRotation
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$DeployDir = Join-Path $RepoRoot 'deploy'
$EnvFile = Join-Path $DeployDir '.env'
$LockFile = Join-Path $DeployDir '.alert-outbox-key-rotation.lock'

function Test-Base64UrlKey([string]$Value) {
    if ($Value -notmatch '^[A-Za-z0-9_-]{43}$') { return $false }
    try {
        $raw = [Convert]::FromBase64String($Value.Replace('-', '+').Replace('_', '/') + '=')
        return $raw.Length -eq 32 -and
            [Convert]::ToBase64String($raw).TrimEnd('=').Replace('+', '-').Replace('/', '_') -ceq $Value
    }
    catch { return $false }
}

function New-Base64UrlKey {
    $raw = [byte[]]::new(32)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($raw) }
    finally { $rng.Dispose() }
    return [Convert]::ToBase64String($raw).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Read-ManagedEnv {
    if (-not (Test-Path -LiteralPath $EnvFile -PathType Leaf)) {
        throw 'SentinelEDR environment is unavailable.'
    }
    $item = Get-Item -LiteralPath $EnvFile -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $item.Length -gt 1MB) {
        throw 'SentinelEDR environment is invalid.'
    }
    $lines = [IO.File]::ReadAllLines($EnvFile)
    $values = @{}
    foreach ($line in $lines) {
        if ($line -match '^([A-Z][A-Z0-9_]*)=(.*)$') {
            if ($values.ContainsKey($Matches[1])) { throw 'SentinelEDR environment is invalid.' }
            $values[$Matches[1]] = $Matches[2]
        }
    }
    if (-not $values.ContainsKey('ALERT_OUTBOX_MASTER_KEY') -or
        -not (Test-Base64UrlKey ([string]$values['ALERT_OUTBOX_MASTER_KEY']))) {
        throw 'Alert outbox active key configuration is invalid.'
    }
    if (-not $values.ContainsKey('ALERT_OUTBOX_PREVIOUS_MASTER_KEY')) {
        $values['ALERT_OUTBOX_PREVIOUS_MASTER_KEY'] = ''
    }
    $previous = [string]$values['ALERT_OUTBOX_PREVIOUS_MASTER_KEY']
    if ($previous -ne '' -and (-not (Test-Base64UrlKey $previous) -or
        $previous -ceq [string]$values['ALERT_OUTBOX_MASTER_KEY'])) {
        throw 'Alert outbox previous key configuration is invalid.'
    }
    return [pscustomobject]@{ Lines = $lines; Values = $values }
}

function Write-ManagedEnv([string[]]$Lines, [string]$Active, [string]$Previous) {
    $next = [Collections.Generic.List[string]]::new()
    $activeSeen = $false
    $previousSeen = $false
    foreach ($line in $Lines) {
        if ($line -match '^ALERT_OUTBOX_MASTER_KEY=') {
            if ($activeSeen) { throw 'SentinelEDR environment is invalid.' }
            $next.Add("ALERT_OUTBOX_MASTER_KEY=$Active")
            $activeSeen = $true
        }
        elseif ($line -match '^ALERT_OUTBOX_PREVIOUS_MASTER_KEY=') {
            if ($previousSeen) { throw 'SentinelEDR environment is invalid.' }
            $next.Add("ALERT_OUTBOX_PREVIOUS_MASTER_KEY=$Previous")
            $previousSeen = $true
        }
        else { $next.Add($line) }
    }
    if (-not $activeSeen) { throw 'Alert outbox active key configuration is unavailable.' }
    if (-not $previousSeen) { $next.Add("ALERT_OUTBOX_PREVIOUS_MASTER_KEY=$Previous") }

    $operation = [Guid]::NewGuid().ToString('N')
    $temporary = Join-Path $DeployDir ('.alert-outbox-key-rotation.' + $operation + '.tmp')
    $backup = Join-Path $DeployDir ('.alert-outbox-key-rotation.' + $operation + '.bak')
    try {
        [IO.File]::WriteAllLines($temporary, $next, [Text.UTF8Encoding]::new($false))
        [IO.File]::Replace($temporary, $EnvFile, $backup, $true)
    }
    finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
        if (Test-Path -LiteralPath $backup) { Remove-Item -LiteralPath $backup -Force }
    }
}

function Invoke-WorkerRoll {
    Push-Location $DeployDir
    try {
        & docker compose -p $ProjectName up -d --no-deps worker 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Worker rollout failed; current key overlap was retained.' }
        for ($attempt = 0; $attempt -lt 30; $attempt++) {
            $running = @(& docker compose -p $ProjectName ps --status running --services worker 2>$null)
            if ($LASTEXITCODE -eq 0 -and $running.Count -eq 1 -and $running[0] -ceq 'worker') { return }
            Start-Sleep -Seconds 1
        }
        throw 'Worker rollout did not become running; current key overlap was retained.'
    }
    finally { Pop-Location }
}

function Get-KeyStatus {
    Push-Location $DeployDir
    try {
        $output = @(& docker compose -p $ProjectName run --rm --no-deps worker -alert-outbox-key-status 2>$null)
        if ($LASTEXITCODE -ne 0) { throw 'Alert outbox key status is unavailable.' }
    }
    finally { Pop-Location }
    $status = $null
    foreach ($line in $output) {
        try {
            $candidate = $line | ConvertFrom-Json -ErrorAction Stop
            if ($null -ne $candidate.phase -and $null -ne $candidate.unexpired_previous_payloads -and
                $null -ne $candidate.retirement_ready) { $status = $candidate }
        }
        catch { }
    }
    if ($null -eq $status -or $status.phase -notin @('active', 'prepared', 'activated') -or
        [int64]$status.unexpired_previous_payloads -lt 0 -or
        $status.retirement_ready -isnot [bool]) {
        throw 'Alert outbox key status is invalid.'
    }
    return $status
}

if ($Stage -ne 'Status' -and -not $ApproveAlertOutboxKeyRotation) {
    throw 'Key rotation requires -ApproveAlertOutboxKeyRotation.'
}
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Docker is unavailable.'
}

$lock = $null
try {
    $lock = [IO.File]::Open($LockFile, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $environment = Read-ManagedEnv
    $active = [string]$environment.Values['ALERT_OUTBOX_MASTER_KEY']
    $previous = [string]$environment.Values['ALERT_OUTBOX_PREVIOUS_MASTER_KEY']
    $status = $null

    switch ($Stage) {
        'Status' {
            $status = Get-KeyStatus
        }
        'Prepare' {
            if ($previous -eq '') {
                $previous = New-Base64UrlKey
                Write-ManagedEnv $environment.Lines $active $previous
                Invoke-WorkerRoll
            }
            else {
                try { $status = Get-KeyStatus }
                catch {
                    # A process stop after the atomic env replacement but before
                    # the Worker rollout leaves a recoverable prepared overlap.
                    Invoke-WorkerRoll
                    $status = Get-KeyStatus
                }
            }
            if ($null -eq $status) { $status = Get-KeyStatus }
            if ($status.phase -ne 'prepared') { throw 'Alert outbox key prepare did not converge.' }
        }
        'Activate' {
            if ($previous -eq '') {
                $status = Get-KeyStatus
                if ($status.phase -ne 'activated') { throw 'Alert outbox key prepare is required.' }
            }
            else {
                try { $before = Get-KeyStatus }
                catch {
                    # The env may already have been swapped by a prior interrupted
                    # activation. Rolling the current overlap completes or fails closed.
                    Invoke-WorkerRoll
                    $before = Get-KeyStatus
                }
                if ($before.phase -eq 'prepared') {
                    Write-ManagedEnv $environment.Lines $previous $active
                    Invoke-WorkerRoll
                }
                elseif ($before.phase -ne 'activated') { throw 'Alert outbox key activation is not allowed.' }
                $status = Get-KeyStatus
                if ($status.phase -ne 'activated') { throw 'Alert outbox key activation did not converge.' }
            }
        }
        'Finalize' {
            if ($previous -eq '') {
                try { $status = Get-KeyStatus }
                catch {
                    # Recover an interrupted finalize whose env replacement landed
                    # before the Worker reconciled the retirement transaction.
                    Invoke-WorkerRoll
                    $status = Get-KeyStatus
                }
                if ($status.phase -ne 'active') { throw 'Alert outbox key finalize is incomplete.' }
            }
            else {
                $before = Get-KeyStatus
                if ($before.phase -ne 'activated' -or -not [bool]$before.retirement_ready -or
                    [int64]$before.unexpired_previous_payloads -ne 0) {
                    throw 'Alert outbox previous key is still required.'
                }
                Write-ManagedEnv $environment.Lines $active ''
                Invoke-WorkerRoll
                $status = Get-KeyStatus
                if ($status.phase -ne 'active') { throw 'Alert outbox key finalize did not converge.' }
            }
        }
    }
    Write-Output ('ALERT OUTBOX KEY ROTATION OK - stage={0}; phase={1}; previous_payloads={2}; retirement_ready={3}' -f
        $Stage.ToLowerInvariant(), $status.phase, [int64]$status.unexpired_previous_payloads,
        ([bool]$status.retirement_ready).ToString().ToLowerInvariant())
}
finally {
    if ($null -ne $lock) { $lock.Dispose() }
}
