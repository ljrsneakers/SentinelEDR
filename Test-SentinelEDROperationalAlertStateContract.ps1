[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational alert state contract test failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-alert-state-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
$createdFiles = [Collections.Generic.List[string]]::new()
$createdDirs = [Collections.Generic.List[string]]::new()
$createdDirs.Add($testRoot)
$updater = Join-Path $PSScriptRoot 'Update-SentinelEDROperationalAlertState.ps1'

function New-Status([string]$Overall) {
    $now = [DateTimeOffset]::UtcNow
    $storageState = if ($Overall -eq 'warning') { 'warning' } else { 'healthy' }
    $freeBytes = if ($Overall -eq 'warning') { [int64]15600 } else { [int64]25000 }
    $freePercent = if ($Overall -eq 'warning') { 15.6 } else { 25.0 }
    $serviceState = if ($Overall -eq 'critical') { 'critical' } else { 'healthy' }
    $running = if ($Overall -eq 'critical') { 6 } else { 7 }
    $missing = @()
    if ($Overall -eq 'critical') { $missing = @('web') }
    return [pscustomobject][ordered]@{
        schema = 'sentineledr-operational-status-v1'; checked_at = $now.ToString('yyyy-MM-ddTHH:mm:ssZ')
        overall = $Overall; project = 'sentineledr-alert-contract'
        services = [pscustomobject][ordered]@{ state=$serviceState; running=$running; expected=7; missing=$missing }
        backup = [pscustomobject][ordered]@{
            state='healthy'; created_at=$now.AddHours(-1).ToString('yyyy-MM-ddTHH:mm:ssZ')
            age_hours=1.0; size_bytes=[int64]1024; hash_verified=$true
            restore_verified_at=$now.AddMinutes(-30).ToString('yyyy-MM-ddTHH:mm:ssZ')
            migration_version=[int64]79; manifest_candidates=1; valid_manifests=1
            manifest_rejection='none'; directory_total_bytes=[int64]100000
            directory_free_bytes=$freeBytes; directory_free_percent=$freePercent
        }
        backup_storage = [pscustomobject][ordered]@{
            state=$storageState; total_bytes=[int64]100000; free_bytes=$freeBytes; free_percent=$freePercent
        }
        postgres = [pscustomobject][ordered]@{
            state='healthy'; size_bytes=[int64]4096; migration_count=[int64]79
            migration_max=[int64]79; postgres_major=16
        }
        redis = [pscustomobject][ordered]@{
            state='healthy'; used_memory_bytes=[int64]1024; maxmemory_bytes=[int64]524288
            usage_percent=0.2; aof_enabled=$true; aof_rewrite_status='ok'
        }
        boundaries = @('read_only','no_delete','no_restore','no_upload','no_consistency_claim')
    }
}

function Write-Status([string]$Name, [string]$Overall) {
    $path = Join-Path $testRoot $Name
    [IO.File]::WriteAllText($path, (((New-Status $Overall) | ConvertTo-Json -Depth 6 -Compress) + "`n"),
        [Text.UTF8Encoding]::new($false))
    if (-not $createdFiles.Contains($path)) { $createdFiles.Add($path) }
    return $path
}

function Invoke-State([string]$Engine, [string]$StateDir, [string]$StatusPath,
    [string]$Ack = '', [bool]$Initialize = $false, [int]$Failure = 2, [int]$Recovery = 2) {
    $arguments = @('-NoProfile','-File',$updater,'-StateDirectory',$StateDir,
        '-FailureThreshold',"$Failure",'-RecoveryThreshold',"$Recovery",'-Json')
    if ($Initialize) { $arguments += '-InitializeStateDirectory' }
    elseif (-not [string]::IsNullOrEmpty($Ack)) { $arguments += @('-AcknowledgeEnvelope',$Ack) }
    else { $arguments += @('-StatusFile',$StatusPath) }
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine @arguments 2>$null)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    return [pscustomobject]@{ Code=$code; Text=($output -join "`n") }
}

function Parse-Success($Result, [string]$Category) {
    if ($Result.Code -ne 0) { Fail $Category }
    try { return $Result.Text | ConvertFrom-Json } catch { Fail $Category }
}

function Track-StateFiles([string]$StateDir) {
    foreach ($name in @('operational-alert-state-v1.json','.operational-alert-state-v1.lock')) {
        $path = Join-Path $StateDir $name
        if (-not $createdFiles.Contains($path)) { $createdFiles.Add($path) }
    }
}

$engineName = if ($PSVersionTable.PSEdition -eq 'Core') {
    if ([IO.Path]::DirectorySeparatorChar -eq '\') { 'pwsh.exe' } else { 'pwsh' }
} else { 'powershell.exe' }
$currentEngine = Join-Path $PSHOME $engineName
if (-not (Test-Path -LiteralPath $currentEngine -PathType Leaf)) { Fail 'engine-missing' }
$engines = @($currentEngine)

$warningFile = Write-Status 'warning.json' 'warning'
$criticalFile = Write-Status 'critical.json' 'critical'
$healthyFile = Write-Status 'healthy.json' 'healthy'
$unknownFile = Join-Path $testRoot 'unknown.json'
[IO.File]::WriteAllText($unknownFile, '{}', [Text.UTF8Encoding]::new($false))
$createdFiles.Add($unknownFile)

try {
    $engineIndex = 0
    foreach ($engine in $engines) {
        $stateDir = Join-Path $testRoot "state-$engineIndex"
        $createdDirs.Add($stateDir)
        $init = Invoke-State $engine $stateDir '' '' $true
        if ($init.Code -ne 0 -or $init.Text -ne 'SENTINELEDR_OPERATIONAL_ALERT_STATE_DIRECTORY_READY') {
            Fail 'initialize'
        }
        Track-StateFiles $stateDir

        $first = Parse-Success (Invoke-State $engine $stateDir $warningFile) 'first-failure'
        if ($first.action -ne 'observed' -or $first.consecutive_failures -ne 1 -or $null -ne $first.pending) {
            Fail 'first-failure'
        }
        $second = Parse-Success (Invoke-State $engine $stateDir $criticalFile) 'firing'
        if ($second.action -ne 'pending_created' -or $second.pending.transition -ne 'firing' -or
            $second.pending.severity -ne 'critical' -or $second.pending.failure_count -ne 2) { Fail 'firing' }
        $pendingID = [string]$second.pending.id
        $pendingJSON = $second.pending | ConvertTo-Json -Depth 5 -Compress
        $statePath = Join-Path $stateDir 'operational-alert-state-v1.json'
        $pendingHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $statePath).Hash

        $replay = Parse-Success (Invoke-State $engine $stateDir $criticalFile) 'pending-replay'
        if ($replay.action -ne 'pending_replay' -or -not $replay.duplicate -or
            ($replay.pending | ConvertTo-Json -Depth 5 -Compress) -cne $pendingJSON -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $statePath).Hash -cne $pendingHash) {
            Fail 'pending-replay'
        }

        $wrong = Invoke-State $engine $stateDir '' ('0' * 64)
        if ($wrong.Code -eq 0 -or (Get-FileHash -Algorithm SHA256 -LiteralPath $statePath).Hash -cne $pendingHash) {
            Fail 'wrong-ack'
        }
        $acked = Parse-Success (Invoke-State $engine $stateDir '' $pendingID) 'ack'
        if ($acked.action -ne 'acknowledged' -or $acked.duplicate -or
            $acked.committed_state -ne 'firing' -or $null -ne $acked.pending) { Fail 'ack' }
        $ackedHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $statePath).Hash
        $duplicate = Parse-Success (Invoke-State $engine $stateDir '' $pendingID) 'ack-replay'
        if (-not $duplicate.duplicate -or $duplicate.committed_state -ne 'firing' -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $statePath).Hash -cne $ackedHash) {
            Fail 'ack-replay'
        }

        $recoverOne = Parse-Success (Invoke-State $engine $stateDir $healthyFile) 'recover-one'
        if ($recoverOne.consecutive_healthy -ne 1 -or $null -ne $recoverOne.pending) { Fail 'recover-one' }
        $recoverTwo = Parse-Success (Invoke-State $engine $stateDir $healthyFile) 'recovered'
        if ($recoverTwo.pending.transition -ne 'recovered' -or
            $recoverTwo.pending.severity -ne 'healthy' -or $recoverTwo.pending.recovery_count -ne 2) {
            Fail 'recovered'
        }
        $recoveryID = [string]$recoverTwo.pending.id
        $recovered = Parse-Success (Invoke-State $engine $stateDir '' $recoveryID) 'recovery-ack'
        if ($recovered.committed_state -ne 'healthy' -or $null -ne $recovered.pending) {
            Fail 'recovery-ack'
        }

        $unknownOne = Parse-Success (Invoke-State $engine $stateDir $unknownFile) 'unknown-one'
        $unknownTwo = Parse-Success (Invoke-State $engine $stateDir $unknownFile) 'unknown-two'
        if ($unknownOne.last_observed -ne 'unknown' -or $unknownTwo.pending.transition -ne 'firing' -or
            $unknownTwo.pending.severity -ne 'unknown') { Fail 'unknown' }
        $engineIndex++
    }

    $badACLDir = Join-Path $testRoot 'bad-acl'
    [void][IO.Directory]::CreateDirectory($badACLDir)
    $createdDirs.Add($badACLDir)
    $badACL = Invoke-State $engines[0] $badACLDir $warningFile
    if ($badACL.Code -eq 0 -or (Test-Path -LiteralPath (Join-Path $badACLDir 'operational-alert-state-v1.json'))) {
        Fail 'bad-acl'
    }

    $badStateDir = Join-Path $testRoot 'bad-state'
    $createdDirs.Add($badStateDir)
    $init = Invoke-State $engines[0] $badStateDir '' '' $true
    if ($init.Code -ne 0) { Fail 'bad-state-init' }
    Track-StateFiles $badStateDir
    $badStatePath = Join-Path $badStateDir 'operational-alert-state-v1.json'
    [IO.File]::WriteAllText($badStatePath, "{}`n", [Text.UTF8Encoding]::new($false))
    $badBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $badStatePath).Hash
    $badState = Invoke-State $engines[0] $badStateDir $warningFile
    if ($badState.Code -eq 0 -or (Get-FileHash -Algorithm SHA256 -LiteralPath $badStatePath).Hash -cne $badBefore) {
        Fail 'bad-state-preserved'
    }

    $overflowDir = Join-Path $testRoot 'overflow-state'
    $createdDirs.Add($overflowDir)
    $init = Invoke-State $engines[0] $overflowDir '' '' $true
    if ($init.Code -ne 0) { Fail 'overflow-init' }
    Track-StateFiles $overflowDir
    [void](Parse-Success (Invoke-State $engines[0] $overflowDir $healthyFile) 'overflow-baseline')
    $overflowPath = Join-Path $overflowDir 'operational-alert-state-v1.json'
    $overflowState = Get-Content -Raw -LiteralPath $overflowPath | ConvertFrom-Json
    $overflowState.generation = [int64]::MaxValue
    [IO.File]::WriteAllText($overflowPath, (($overflowState | ConvertTo-Json -Depth 6 -Compress) + "`n"),
        [Text.UTF8Encoding]::new($false))
    $overflowBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $overflowPath).Hash
    $overflow = Invoke-State $engines[0] $overflowDir $healthyFile
    if ($overflow.Code -eq 0 -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $overflowPath).Hash -cne $overflowBefore) {
        Fail 'generation-overflow'
    }

    $raceDir = Join-Path $testRoot 'race-state'
    $createdDirs.Add($raceDir)
    $init = Invoke-State $engines[0] $raceDir '' '' $true 1 1
    if ($init.Code -ne 0) { Fail 'race-init' }
    Track-StateFiles $raceDir
    $raceOut1 = Join-Path $testRoot 'race-1.out'
    $raceOut2 = Join-Path $testRoot 'race-2.out'
    $raceErr1 = Join-Path $testRoot 'race-1.err'
    $raceErr2 = Join-Path $testRoot 'race-2.err'
    foreach ($path in @($raceOut1,$raceOut2,$raceErr1,$raceErr2)) { $createdFiles.Add($path) }
    $raceArgs = @('-NoProfile','-File',$updater,'-StateDirectory',$raceDir,
        '-FailureThreshold','1','-RecoveryThreshold','1','-StatusFile',$warningFile,'-Json')
    $process1 = Start-Process -FilePath $engines[0] -ArgumentList $raceArgs -PassThru `
        -RedirectStandardOutput $raceOut1 -RedirectStandardError $raceErr1
    $process2 = Start-Process -FilePath $engines[0] -ArgumentList $raceArgs -PassThru `
        -RedirectStandardOutput $raceOut2 -RedirectStandardError $raceErr2
    [void]$process1.Handle
    [void]$process2.Handle
    $process1.WaitForExit()
    $process2.WaitForExit()
    $process1.Refresh()
    $process2.Refresh()
    if ($process1.ExitCode -ne 0 -or $process2.ExitCode -ne 0) { Fail 'race-process' }
    try {
        $race1 = Get-Content -Raw -LiteralPath $raceOut1 | ConvertFrom-Json
        $race2 = Get-Content -Raw -LiteralPath $raceOut2 | ConvertFrom-Json
    } catch { Fail 'race-json' }
    $actions = @($race1.action,$race2.action)
    $actions = @($actions | Sort-Object)
    if (($actions -join ',') -ne 'pending_created,pending_replay' -or
        $race1.pending.id -cne $race2.pending.id) { Fail 'race-winner' }

    Write-Output 'SENTINELEDR_OPERATIONAL_ALERT_STATE_CONTRACT_TEST_OK'
} finally {
    foreach ($path in $createdFiles) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force }
    }
    foreach ($path in @($createdDirs | Sort-Object Length -Descending)) {
        if (Test-Path -LiteralPath $path -PathType Container) {
            $remaining = @(Get-ChildItem -LiteralPath $path -Force)
            if ($remaining.Count -eq 0) { Remove-Item -LiteralPath $path -Force }
        }
    }
}
