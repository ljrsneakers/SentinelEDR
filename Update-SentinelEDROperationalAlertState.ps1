[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$StateDirectory,
    [Parameter(Mandatory)] [ValidateRange(1, 100)] [int]$FailureThreshold,
    [Parameter(Mandatory)] [ValidateRange(1, 100)] [int]$RecoveryThreshold,
    [ValidateRange(1, 30)] [int]$LockTimeoutSeconds = 5,
    [string]$ProjectName = '',
    [string]$BackupDirectory = '',
    [string]$StatusFile = '',
    [ValidatePattern('^[0-9a-f]{64}$')] [string]$AcknowledgeEnvelope = '',
    [string]$NowUTC = '',
    [switch]$InitializeStateDirectory,
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$stateName = 'operational-alert-state-v1.json'
$lockName = '.operational-alert-state-v1.lock'
$maxStateBytes = 65536
$onWindows = [IO.Path]::DirectorySeparatorChar -eq '\'

function Fail([string]$Category) {
    throw "SentinelEDR operational alert state failed: $Category"
}

trap {
    if ($_.Exception.Message -match '^SentinelEDR operational alert state failed: [a-z-]+$') {
        throw $_.Exception.Message
    }
    throw 'SentinelEDR operational alert state failed: operation'
}

function Get-Now {
    if ([string]::IsNullOrWhiteSpace($NowUTC)) { return [DateTimeOffset]::UtcNow }
    if ($NowUTC -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { Fail 'time' }
    try {
        return [DateTimeOffset]::ParseExact($NowUTC, 'yyyy-MM-ddTHH:mm:ssZ',
            [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()
    } catch { Fail 'time' }
}

function Test-ExactKeys($Object, [string[]]$Expected) {
    if ($null -eq $Object) { return $false }
    $actual = @($Object.PSObject.Properties.Name | Sort-Object)
    return -not [bool](Compare-Object ($Expected | Sort-Object) $actual)
}

function Convert-UTCField($Value) {
    if ($Value -is [DateTime]) {
        return [DateTimeOffset]::new(([DateTime]$Value).ToUniversalTime())
    }
    $text = [string]$Value
    if ($text -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { return $null }
    try {
        return [DateTimeOffset]::ParseExact($text, 'yyyy-MM-ddTHH:mm:ssZ',
            [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()
    } catch { return $null }
}

function Test-Integer($Value, [int64]$Minimum, [int64]$Maximum) {
    if ($null -eq $Value -or $Value -is [bool] -or $Value -isnot [ValueType]) { return $false }
    $text = [Convert]::ToString($Value, [Globalization.CultureInfo]::InvariantCulture)
    $parsed = [int64]0
    return $text -match '^\d{1,19}$' -and
        [int64]::TryParse($text, [Globalization.NumberStyles]::Integer,
            [Globalization.CultureInfo]::InvariantCulture, [ref]$parsed) -and
        $parsed -ge $Minimum -and $parsed -le $Maximum
}

function Get-AllowedSIDs {
    $current = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    return @($current, 'S-1-5-18', 'S-1-5-32-544')
}

function Test-SecureACL([string]$Path, [bool]$RequireProtected = $false) {
    if (-not $onWindows) { Fail 'platform' }
    try {
        $acl = Get-Acl -LiteralPath $Path
        $allowed = Get-AllowedSIDs
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($allowed -notcontains $owner -or ($RequireProtected -and -not $acl.AreAccessRulesProtected)) {
            return $false
        }
        $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        foreach ($rule in $rules) {
            if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
                $allowed -notcontains $rule.IdentityReference.Value) { return $false }
        }
        return $true
    } catch { return $false }
}

function Initialize-StateDirectory([string]$Path) {
    if (-not $onWindows) { Fail 'platform' }
    if (Test-Path -LiteralPath $Path) { Fail 'initialize-exists' }
    $parent = [IO.Path]::GetDirectoryName($Path)
    if ([string]::IsNullOrEmpty($parent) -or -not (Test-Path -LiteralPath $parent -PathType Container)) {
        Fail 'initialize-parent'
    }
    $parentInfo = Get-Item -LiteralPath $parent -Force
    if ($parentInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { Fail 'initialize-parent' }
    [void][IO.Directory]::CreateDirectory($Path)
    try {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $inheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
            [Security.AccessControl.InheritanceFlags]::ObjectInherit
        foreach ($sidText in (Get-AllowedSIDs)) {
            $sid = [Security.Principal.SecurityIdentifier]::new($sidText)
            $rule = [Security.AccessControl.FileSystemAccessRule]::new($sid,
                [Security.AccessControl.FileSystemRights]::FullControl, $inheritance,
                [Security.AccessControl.PropagationFlags]::None,
                [Security.AccessControl.AccessControlType]::Allow)
            [void]$acl.AddAccessRule($rule)
        }
        $acl.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User)
        Set-Acl -LiteralPath $Path -AclObject $acl
        if (-not (Test-SecureACL $Path $true)) { Fail 'initialize-acl' }
    } catch {
        if (Test-Path -LiteralPath $Path -PathType Container) {
            $remaining = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue)
            if ($remaining.Count -eq 0) { Remove-Item -LiteralPath $Path -Force }
        }
        Fail 'initialize-acl'
    }
}

function Assert-SecureFile([string]$Path, [int64]$MaximumBytes, [bool]$AllowEmpty) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Fail 'state-file' }
    $info = Get-Item -LiteralPath $Path -Force
    if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $info.Length -gt $MaximumBytes -or (-not $AllowEmpty -and $info.Length -lt 2) -or
        -not (Test-SecureACL $Path)) { Fail 'state-file' }
}

function Get-EnvelopeID([string]$InstanceID, [int64]$Generation, [string]$Transition,
    [string]$FromState, [string]$ToState) {
    $material = "sentineledr-operational-alert-envelope-v1`0$InstanceID`0$Generation`0$Transition`0$FromState`0$ToState"
    $bytes = [Text.Encoding]::UTF8.GetBytes($material)
    try {
        $algorithm = [Security.Cryptography.SHA256]::Create()
        try { $hash = $algorithm.ComputeHash($bytes) } finally { $algorithm.Dispose() }
        return (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}

function New-InitialState {
    return [pscustomobject][ordered]@{
        schema = 'sentineledr-operational-alert-state-v1'
        instance_id = [Guid]::NewGuid().ToString('N')
        generation = [int64]0
        failure_threshold = $FailureThreshold
        recovery_threshold = $RecoveryThreshold
        committed_state = 'healthy'
        consecutive_failures = 0
        consecutive_healthy = 0
        last_observed = 'none'
        pending = $null
        last_committed_id = $null
    }
}

function Assert-Envelope($Envelope, $State) {
    $keys = @('created_at','failure_count','from_state','generation','id','recovery_count',
        'schema','severity','summary','to_state','transition')
    if (-not (Test-ExactKeys $Envelope $keys) -or
        $Envelope.schema -ne 'sentineledr-operational-alert-envelope-v1' -or
        [string]$Envelope.id -notmatch '^[0-9a-f]{64}$' -or
        -not (Test-Integer $Envelope.generation 1 ([int64]::MaxValue)) -or
        [int64]$Envelope.generation -ne [int64]$State.generation -or
        $null -eq (Convert-UTCField $Envelope.created_at) -or
        [string]$Envelope.transition -notin @('firing','recovered') -or
        [string]$Envelope.from_state -notin @('healthy','firing') -or
        [string]$Envelope.to_state -notin @('healthy','firing') -or
        [string]$Envelope.severity -notin @('healthy','warning','critical','unknown') -or
        -not (Test-Integer $Envelope.failure_count 0 100) -or
        -not (Test-Integer $Envelope.recovery_count 0 100) -or
        [string]$Envelope.summary -notmatch '^SENTINELEDR (OK|WARNING|CRITICAL|UNKNOWN) - [\x20-\x7e]{1,1000}$') {
        Fail 'state-envelope'
    }
    if (($Envelope.transition -eq 'firing' -and
            ($Envelope.from_state -ne 'healthy' -or $Envelope.to_state -ne 'firing' -or
             $Envelope.severity -eq 'healthy' -or $State.committed_state -ne 'healthy')) -or
        ($Envelope.transition -eq 'recovered' -and
            ($Envelope.from_state -ne 'firing' -or $Envelope.to_state -ne 'healthy' -or
             $Envelope.severity -ne 'healthy' -or $State.committed_state -ne 'firing'))) {
        Fail 'state-envelope'
    }
    $expectedID = Get-EnvelopeID $State.instance_id ([int64]$Envelope.generation) `
        $Envelope.transition $Envelope.from_state $Envelope.to_state
    if ($Envelope.id -cne $expectedID) { Fail 'state-envelope' }
}

function Assert-State($State) {
    $keys = @('committed_state','consecutive_failures','consecutive_healthy','failure_threshold',
        'generation','instance_id','last_committed_id','last_observed','pending',
        'recovery_threshold','schema')
    if (-not (Test-ExactKeys $State $keys) -or
        $State.schema -ne 'sentineledr-operational-alert-state-v1' -or
        [string]$State.instance_id -notmatch '^[0-9a-f]{32}$' -or
        -not (Test-Integer $State.generation 0 ([int64]::MaxValue)) -or
        -not (Test-Integer $State.failure_threshold 1 100) -or
        -not (Test-Integer $State.recovery_threshold 1 100) -or
        [int]$State.failure_threshold -ne $FailureThreshold -or
        [int]$State.recovery_threshold -ne $RecoveryThreshold -or
        [string]$State.committed_state -notin @('healthy','firing') -or
        -not (Test-Integer $State.consecutive_failures 0 100) -or
        -not (Test-Integer $State.consecutive_healthy 0 100) -or
        [string]$State.last_observed -notin @('none','healthy','warning','critical','unknown') -or
        ($null -ne $State.last_committed_id -and
            [string]$State.last_committed_id -notmatch '^[0-9a-f]{64}$')) { Fail 'state-contract' }
    if ($null -ne $State.pending) { Assert-Envelope $State.pending $State }
}

function Read-State([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return New-InitialState }
    Assert-SecureFile $Path $maxStateBytes $false
    try { $state = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json } catch { Fail 'state-json' }
    Assert-State $state
    return $state
}

function Write-State([string]$Path, $State) {
    Assert-State $State
    $jsonText = ($State | ConvertTo-Json -Depth 6 -Compress) + "`n"
    if ([Text.Encoding]::UTF8.GetByteCount($jsonText) -gt $maxStateBytes) { Fail 'state-capacity' }
    $temp = Join-Path ([IO.Path]::GetDirectoryName($Path)) ".$stateName.$([Guid]::NewGuid().ToString('N')).tmp"
    $backup = Join-Path ([IO.Path]::GetDirectoryName($Path)) ".$stateName.$([Guid]::NewGuid().ToString('N')).bak"
    try {
        $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write,
            [IO.FileShare]::None)
        try {
            $bytes = [Text.UTF8Encoding]::new($false).GetBytes($jsonText)
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        if (-not (Test-SecureACL $temp)) { Fail 'state-temp-acl' }
        if (Test-Path -LiteralPath $Path) {
            Assert-SecureFile $Path $maxStateBytes $false
            [IO.File]::Replace($temp, $Path, $backup)
        } else {
            [IO.File]::Move($temp, $Path)
        }
        Assert-SecureFile $Path $maxStateBytes $false
    } finally {
        if (Test-Path -LiteralPath $temp -PathType Leaf) { Remove-Item -LiteralPath $temp -Force }
        if (Test-Path -LiteralPath $backup -PathType Leaf) { Remove-Item -LiteralPath $backup -Force }
    }
}

function New-Envelope($State, [string]$Transition, [string]$Severity, [string]$Summary,
    [DateTimeOffset]$Now) {
    if ([int64]$State.generation -eq [int64]::MaxValue) { Fail 'generation' }
    $next = [int64]$State.generation + 1
    $from = if ($Transition -eq 'firing') { 'healthy' } else { 'firing' }
    $to = if ($Transition -eq 'firing') { 'firing' } else { 'healthy' }
    return [pscustomobject][ordered]@{
        schema = 'sentineledr-operational-alert-envelope-v1'
        id = Get-EnvelopeID $State.instance_id $next $Transition $from $to
        generation = $next
        created_at = $Now.ToString('yyyy-MM-ddTHH:mm:ssZ')
        transition = $Transition
        from_state = $from
        to_state = $to
        severity = $Severity
        summary = $Summary
        failure_count = [int]$State.consecutive_failures
        recovery_count = [int]$State.consecutive_healthy
    }
}

function Get-Result($State, [string]$Action, [bool]$Duplicate) {
    return [pscustomobject][ordered]@{
        schema = 'sentineledr-operational-alert-result-v1'
        action = $Action
        duplicate = $Duplicate
        committed_state = $State.committed_state
        generation = [int64]$State.generation
        consecutive_failures = [int]$State.consecutive_failures
        consecutive_healthy = [int]$State.consecutive_healthy
        last_observed = $State.last_observed
        pending = $State.pending
        boundaries = @('local_only','no_schedule','no_send','no_credentials','at_least_once_envelope')
    }
}

function Write-Result($State, [string]$Action, [bool]$Duplicate) {
    $result = Get-Result $State $Action $Duplicate
    if ($Json) { $result | ConvertTo-Json -Depth 7; return }
    if ($null -ne $State.pending) {
        Write-Output "SENTINELEDR ALERT PENDING - id=$($State.pending.id); transition=$($State.pending.transition); severity=$($State.pending.severity)"
    } else {
        Write-Output "SENTINELEDR ALERT STATE - action=$Action; committed=$($State.committed_state); observed=$($State.last_observed); failures=$($State.consecutive_failures)/$FailureThreshold; healthy=$($State.consecutive_healthy)/$RecoveryThreshold"
    }
}

try { $stateDir = [IO.Path]::GetFullPath($StateDirectory) } catch { Fail 'state-directory' }
if ($InitializeStateDirectory) {
    Initialize-StateDirectory $stateDir
    Write-Output 'SENTINELEDR_OPERATIONAL_ALERT_STATE_DIRECTORY_READY'
    exit 0
}
if (-not (Test-Path -LiteralPath $stateDir -PathType Container)) { Fail 'state-directory' }
$dirInfo = Get-Item -LiteralPath $stateDir -Force
if (($dirInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    -not (Test-SecureACL $stateDir $true)) {
    Fail 'state-directory'
}

$statePath = Join-Path $stateDir $stateName
$lockPath = Join-Path $stateDir $lockName
if (Test-Path -LiteralPath $lockPath) { Assert-SecureFile $lockPath 0 $true }
$lockStream = $null
$deadline = [DateTime]::UtcNow.AddSeconds($LockTimeoutSeconds)
do {
    try {
        $lockStream = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate,
            [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        break
    } catch [IO.IOException] {
        if ([DateTime]::UtcNow -ge $deadline) { Fail 'busy' }
        Start-Sleep -Milliseconds 100
    }
} while ($true)

try {
    if (-not (Test-SecureACL $lockPath)) { Fail 'lock-acl' }
    $state = Read-State $statePath
    if (-not [string]::IsNullOrEmpty($AcknowledgeEnvelope)) {
        if ($null -eq $state.pending) {
            if ($state.last_committed_id -ceq $AcknowledgeEnvelope) {
                Write-Result $state 'acknowledged' $true
                exit 0
            }
            Fail 'ack-id'
        }
        if ($state.pending.id -cne $AcknowledgeEnvelope) { Fail 'ack-id' }
        if ([int64]$state.generation -eq [int64]::MaxValue) { Fail 'generation' }
        $state.committed_state = $state.pending.to_state
        $state.last_committed_id = $state.pending.id
        $state.pending = $null
        $state.consecutive_failures = 0
        $state.consecutive_healthy = 0
        $state.generation = [int64]$state.generation + 1
        Write-State $statePath $state
        Write-Result $state 'acknowledged' $false
        exit 0
    }

    if ($null -ne $state.pending) {
        Write-Result $state 'pending_replay' $true
        exit 0
    }

    $probe = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalReadiness.ps1'
    if (-not (Test-Path -LiteralPath $probe -PathType Leaf)) { Fail 'probe' }
    $engineName = if ($PSVersionTable.PSEdition -eq 'Core') {
        if ($onWindows) { 'pwsh.exe' } else { 'pwsh' }
    } else { 'powershell.exe' }
    $engine = Join-Path $PSHOME $engineName
    if (-not (Test-Path -LiteralPath $engine -PathType Leaf)) { Fail 'probe-engine' }
    $probeArgs = @('-NoProfile','-File',$probe)
    if (-not [string]::IsNullOrWhiteSpace($ProjectName)) { $probeArgs += @('-ProjectName',$ProjectName) }
    if (-not [string]::IsNullOrWhiteSpace($BackupDirectory)) { $probeArgs += @('-BackupDirectory',$BackupDirectory) }
    if (-not [string]::IsNullOrWhiteSpace($StatusFile)) { $probeArgs += @('-StatusFile',$StatusFile) }
    $probeOutput = @(& $engine @probeArgs 2>$null)
    $probeCode = $LASTEXITCODE
    $summary = $probeOutput -join "`n"
    if ($probeCode -notin @(0,1,2,3) -or
        $summary -notmatch '^SENTINELEDR (OK|WARNING|CRITICAL|UNKNOWN) - [\x20-\x7e]{1,1000}$') {
        Fail 'probe-result'
    }
    $observed = @('healthy','warning','critical','unknown')[$probeCode]
    $now = Get-Now
    $transition = $null
    if ($state.committed_state -eq 'healthy') {
        $state.consecutive_healthy = 0
        if ($observed -eq 'healthy') {
            $state.consecutive_failures = 0
        } else {
            $state.consecutive_failures = [Math]::Min($FailureThreshold,
                [int]$state.consecutive_failures + 1)
            if ([int]$state.consecutive_failures -ge $FailureThreshold) { $transition = 'firing' }
        }
    } else {
        $state.consecutive_failures = 0
        if ($observed -eq 'healthy') {
            $state.consecutive_healthy = [Math]::Min($RecoveryThreshold,
                [int]$state.consecutive_healthy + 1)
            if ([int]$state.consecutive_healthy -ge $RecoveryThreshold) { $transition = 'recovered' }
        } else {
            $state.consecutive_healthy = 0
        }
    }
    $state.last_observed = $observed
    if ([int64]$state.generation -eq [int64]::MaxValue) { Fail 'generation' }
    if ($null -ne $transition) {
        $severity = if ($transition -eq 'recovered') { 'healthy' } else { $observed }
        $state.pending = New-Envelope $state $transition $severity $summary $now
        $state.generation = [int64]$state.pending.generation
    } else {
        $state.generation = [int64]$state.generation + 1
    }
    Write-State $statePath $state
    Write-Result $state $(if ($null -eq $transition) { 'observed' } else { 'pending_created' }) $false
} finally {
    if ($null -ne $lockStream) { $lockStream.Dispose() }
}
