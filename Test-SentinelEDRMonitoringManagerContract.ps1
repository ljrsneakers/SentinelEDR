[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$manager = Join-Path $repoRoot 'Manage-SentinelEDRMonitoring.ps1'
$engine = (Get-Process -Id $PID).Path

function Fail([string]$Category) {
    throw "SentinelEDR monitoring manager contract failed: $Category"
}

if (-not (Test-Path -LiteralPath $manager -PathType Leaf)) { Fail 'fixture-missing' }
$sourceBytes = [IO.File]::ReadAllBytes($manager)
$sourceText = [Text.Encoding]::ASCII.GetString($sourceBytes)
$children = @('Get-SentinelEDRStatus.ps1','Test-SentinelEDRMonitoringActivationReadiness.ps1',
    'Enable-SentinelEDRMonitoring.ps1','Disable-SentinelEDRMonitoring.ps1')
if (@($sourceBytes | Where-Object { $_ -gt 127 }).Count -ne 0 -or
    $sourceText -match '(?i)(ApproveMonitoring|APPROVE SENTINELEDR|\bdocker\b|https?://|Invoke-Expression|Start-Process|\bpurge\b|\breload\b)' -or
    $sourceText -match '(?i)(%\*|\$args\b|ArgumentList)' -or
    @($children | Where-Object { ([regex]::Matches($sourceText, [regex]::Escape($_))).Count -ne 1 }).Count -ne 0) {
    Fail 'static-boundary'
}

$entryCandidates = @(Get-ChildItem -LiteralPath $repoRoot -File -Filter '*.cmd' | Where-Object {
    [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($_.FullName)).Contains(
        'Manage-SentinelEDRMonitoring.ps1')
})
if ($entryCandidates.Count -ne 1) { Fail 'entry-missing' }
$entryBytes = [IO.File]::ReadAllBytes($entryCandidates[0].FullName)
$entryText = [Text.Encoding]::ASCII.GetString($entryBytes)
if (@($entryBytes | Where-Object { $_ -gt 127 }).Count -ne 0 -or
    $entryText -match '(?<!\r)\n' -or $entryText -notmatch '\r\n' -or
    $entryText -notmatch 'powershell\.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Manage-SentinelEDRMonitoring\.ps1"' -or
    $entryText -match '(?i)(%\*|ApproveMonitoring|APPROVE SENTINELEDR)') {
    Fail 'entry-boundary'
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('sedr monitoring manager ' + [Guid]::NewGuid().ToString('N'))
$copyRoot = Join-Path $testRoot 'repo with spaces'
$fakeBin = Join-Path $testRoot 'bin'
$copyManager = Join-Path $copyRoot 'Manage-SentinelEDRMonitoring.ps1'
$childLog = Join-Path $testRoot 'children.log'
$dockerLog = Join-Path $testRoot 'docker.log'
[IO.Directory]::CreateDirectory($copyRoot) | Out-Null
[IO.Directory]::CreateDirectory($fakeBin) | Out-Null
[IO.File]::Copy($manager, $copyManager)

$fakeChild = @'
[IO.File]::AppendAllText($env:SENTINELEDR_MANAGER_CHILD_LOG,
    (([IO.Path]::GetFileName($MyInvocation.MyCommand.Path) + '|' + $args.Count + '|' + ($args -join ',')) +
    [Environment]::NewLine), [Text.Encoding]::UTF8)
if ($env:SENTINELEDR_MANAGER_CHILD_SECRET_ERROR -eq '1') {
    Write-Error 'secret-child-error-sentinel' -ErrorAction Continue
}
Write-Output 'SENTINELEDR FIXED CHILD OUTPUT'
exit ([int]$env:SENTINELEDR_MANAGER_CHILD_EXIT)
'@
foreach ($child in $children) {
    [IO.File]::WriteAllText((Join-Path $copyRoot $child), $fakeChild, [Text.UTF8Encoding]::new($false))
}
$fakeDocker = @'
[IO.File]::AppendAllText($env:SENTINELEDR_MANAGER_DOCKER_LOG, (($args -join ' ') + [Environment]::NewLine),
    [Text.Encoding]::UTF8)
Write-Error 'secret-docker-error-sentinel' -ErrorAction Continue
exit 1
'@
[IO.File]::WriteAllText((Join-Path $fakeBin 'docker.ps1'), $fakeDocker, [Text.UTF8Encoding]::new($false))

$oldPath = [Environment]::GetEnvironmentVariable('PATH', 'Process')
$variableNames = @('SENTINELEDR_MANAGER_CHILD_LOG','SENTINELEDR_MANAGER_DOCKER_LOG',
    'SENTINELEDR_MANAGER_CHILD_EXIT','SENTINELEDR_MANAGER_CHILD_SECRET_ERROR')
$oldValues = @{}
foreach ($name in $variableNames) { $oldValues[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }

function Invoke-Scenario([string]$Name, [string]$InputText, [int]$ChildExit,
    [int]$ExpectedCode, [string]$ExpectedChild = '', [bool]$SecretError = $false) {
    [IO.File]::WriteAllText($childLog, '', [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($dockerLog, '', [Text.UTF8Encoding]::new($false))
    [Environment]::SetEnvironmentVariable('SENTINELEDR_MANAGER_CHILD_EXIT', [string]$ChildExit, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_MANAGER_CHILD_SECRET_ERROR',
        $(if ($SecretError) { '1' } else { '0' }), 'Process')
    $output = @($InputText | & $engine -NoProfile -ExecutionPolicy Bypass -File $copyManager 2>&1)
    $code = $LASTEXITCODE
    $text = $output -join "`n"
    if ($code -ne $ExpectedCode) { Fail ('code-' + $Name + '-' + $code) }
    if ([Text.Encoding]::UTF8.GetByteCount($text) -gt 4096 -or
        $text -match '(?i)(secret-|repo with spaces|sedr monitoring manager|docker|https?://)') {
        Fail ('output-boundary-' + $Name)
    }
    $calls = @([IO.File]::ReadAllLines($childLog) | Where-Object { $_ -ne '' })
    if ([string]::IsNullOrEmpty($ExpectedChild)) {
        if ($calls.Count -ne 0) { Fail ('unexpected-child-' + $Name) }
    } elseif ($calls.Count -ne 1 -or $calls[0] -cne ($ExpectedChild + '|0|')) {
        Fail ('child-' + $Name + '-' + ($calls -join ','))
    }
    if ([IO.File]::ReadAllText($dockerLog).Length -ne 0) { Fail ('docker-' + $Name) }
}

function Invoke-EofScenario {
    [IO.File]::WriteAllText($childLog, '', [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($dockerLog, '', [Text.UTF8Encoding]::new($false))
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $engine
    $start.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $copyManager.Replace('"', '""') + '"'
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.CreateNoWindow = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) { Fail 'eof-start' }
        $process.StandardInput.Close()
        if (-not $process.WaitForExit(10000)) {
            $process.Kill()
            Fail 'eof-timeout'
        }
        $output = $process.StandardOutput.ReadToEnd()
        $childCount = @([IO.File]::ReadAllLines($childLog) | Where-Object { $_ -ne '' }).Count
        $dockerBytes = [IO.File]::ReadAllText($dockerLog).Length
        $outputBytes = [Text.Encoding]::UTF8.GetByteCount($output)
        if ($process.ExitCode -ne 2 -or $outputBytes -gt 4096 -or
            $childCount -ne 0 -or $dockerBytes -ne 0) {
            Fail ('eof-boundary-' + $process.ExitCode + '-' + $outputBytes + '-' + $childCount + '-' + $dockerBytes)
        }
    } finally {
        $process.Dispose()
    }
}

try {
    [Environment]::SetEnvironmentVariable('PATH', ($fakeBin + [IO.Path]::PathSeparator + $oldPath), 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_MANAGER_CHILD_LOG', $childLog, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_MANAGER_DOCKER_LOG', $dockerLog, 'Process')

    Invoke-Scenario 'exit' '0' 0 0
    Invoke-Scenario 'empty' '' 0 2
    Invoke-EofScenario
    Invoke-Scenario 'invalid' '9' 0 2
    Invoke-Scenario 'whitespace' ' 1' 0 2
    Invoke-Scenario 'status' '1' 0 0 'Get-SentinelEDRStatus.ps1'
    Invoke-Scenario 'status-exit-7' '1' 7 7 'Get-SentinelEDRStatus.ps1'
    Invoke-Scenario 'preflight-ready' '2' 0 0 'Test-SentinelEDRMonitoringActivationReadiness.ps1'
    Invoke-Scenario 'preflight-blocked' '2' 2 2 'Test-SentinelEDRMonitoringActivationReadiness.ps1'
    Invoke-Scenario 'enable' '3' 0 0 'Enable-SentinelEDRMonitoring.ps1'
    Invoke-Scenario 'enable-cancelled' '3' 2 2 'Enable-SentinelEDRMonitoring.ps1'
    Invoke-Scenario 'disable' '4' 0 0 'Disable-SentinelEDRMonitoring.ps1'
    Invoke-Scenario 'disable-failed' '4' 2 2 'Disable-SentinelEDRMonitoring.ps1'
    Invoke-Scenario 'secret-stderr' '1' 0 0 'Get-SentinelEDRStatus.ps1' -SecretError $true
    Invoke-Scenario 'repeat-enable-one' '3' 0 0 'Enable-SentinelEDRMonitoring.ps1'
    Invoke-Scenario 'repeat-enable-two' '3' 0 0 'Enable-SentinelEDRMonitoring.ps1'

    $statusPath = Join-Path $copyRoot 'Get-SentinelEDRStatus.ps1'
    Remove-Item -LiteralPath $statusPath -Force
    Invoke-Scenario 'missing-child' '1' 0 2
    [IO.File]::WriteAllText($statusPath, $fakeChild, [Text.UTF8Encoding]::new($false))

    $preflightPath = Join-Path $copyRoot 'Test-SentinelEDRMonitoringActivationReadiness.ps1'
    Remove-Item -LiteralPath $preflightPath -Force
    [IO.Directory]::CreateDirectory($preflightPath) | Out-Null
    Invoke-Scenario 'directory-child' '2' 0 2
}
finally {
    [Environment]::SetEnvironmentVariable('PATH', $oldPath, 'Process')
    foreach ($name in $variableNames) {
        [Environment]::SetEnvironmentVariable($name, $oldValues[$name], 'Process')
    }
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
}

Write-Output 'SENTINELEDR MONITORING MANAGER CONTRACT OK'
