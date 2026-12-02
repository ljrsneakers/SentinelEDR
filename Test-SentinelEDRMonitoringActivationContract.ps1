[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$activation = Join-Path $repoRoot 'Enable-SentinelEDRMonitoring.ps1'
$readiness = Join-Path $repoRoot 'Test-SentinelEDRPrometheusReadiness.ps1'
$engine = (Get-Process -Id $PID).Path

function Fail([string]$Category) {
    throw "SentinelEDR monitoring activation contract failed: $Category"
}

foreach ($file in @($activation, $readiness)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { Fail 'fixture-missing' }
    $bytes = [IO.File]::ReadAllBytes($file)
    if (@($bytes | Where-Object { $_ -gt 127 }).Count -ne 0) { Fail 'source-non-ascii' }
}
$activationText = [IO.File]::ReadAllText($activation)
$readinessText = [IO.File]::ReadAllText($readiness)
if ($activationText -notmatch [regex]::Escape('APPROVE SENTINELEDR MONITORING PULL AND START') -or
    $activationText -notmatch [regex]::Escape("@('pull','node-exporter','prometheus')") -or
    $activationText -notmatch [regex]::Escape("@('up','-d','--no-deps','--no-build','--pull','never',") -or
    $activationText -notmatch [regex]::Escape("@('stop','-t','10','prometheus','node-exporter')") -or
    $activationText -notmatch [regex]::Escape("@('rm','-f','-s','-v','prometheus','node-exporter')") -or
    $activationText -match "@\('down'|@\('restart'|@\('image','rm'|@\('pull','api'" -or
    $readinessText -notmatch 'UseProxy\s*=\s*\$false' -or
    $readinessText -notmatch 'AllowAutoRedirect\s*=\s*\$false' -or
    $readinessText -notmatch 'ResponseHeadersRead' -or
    $readinessText -match 'ReadAs(String|ByteArray|Stream)') {
    Fail 'static-boundary'
}

$entryCandidates = @(Get-ChildItem -LiteralPath $repoRoot -File -Filter '*.cmd' | Where-Object {
    [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($_.FullName)).Contains(
        'Enable-SentinelEDRMonitoring.ps1')
})
if ($entryCandidates.Count -ne 1) { Fail 'entry-missing' }
$entryBytes = [IO.File]::ReadAllBytes($entryCandidates[0].FullName)
$entryText = [Text.Encoding]::ASCII.GetString($entryBytes)
if (@($entryBytes | Where-Object { $_ -gt 127 }).Count -ne 0 -or
    $entryText -match '(?<!\r)\n' -or $entryText -notmatch '\r\n' -or
    $entryText -notmatch 'powershell\.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Enable-SentinelEDRMonitoring\.ps1" %\*' -or
    $entryText -match 'ApproveMonitoringActivation') {
    Fail 'entry-boundary'
}

$realDocker = Get-Command docker -ErrorAction SilentlyContinue
$runtimeBefore = $null
if ($null -ne $realDocker) {
    $realRunning = @(& $realDocker.Source ps -q --filter 'label=com.docker.compose.project=sentineledr-m4306' 2>$null)
    $realImages = @(& $realDocker.Source image ls 'prom/prometheus:v3.5.5' --format '{{.ID}}' 2>$null;
        & $realDocker.Source image ls 'prom/node-exporter:v1.12.1' --format '{{.ID}}' 2>$null)
    $runtimeBefore = (($realRunning | Sort-Object) -join ',') + '|' + (($realImages | Sort-Object) -join ',')
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('sedr monitoring activation ' + [Guid]::NewGuid().ToString('N'))
$copyRoot = Join-Path $testRoot 'repo'
$copyDeploy = Join-Path $copyRoot 'deploy'
$fakeBin = Join-Path $testRoot 'bin'
$copyActivation = Join-Path $copyRoot 'Enable-SentinelEDRMonitoring.ps1'
$copyPreflight = Join-Path $copyRoot 'Test-SentinelEDRMonitoringActivationReadiness.ps1'
$copyProfile = Join-Path $copyRoot 'Get-SentinelEDRMonitoringProfileState.ps1'
$copyReadiness = Join-Path $copyRoot 'Test-SentinelEDRPrometheusReadiness.ps1'
$copyCompose = Join-Path $copyDeploy 'docker-compose.yml'
$dockerLog = Join-Path $testRoot 'docker.log'
$preflightCount = Join-Path $testRoot 'preflight.count'
[IO.Directory]::CreateDirectory($copyDeploy) | Out-Null
[IO.Directory]::CreateDirectory($fakeBin) | Out-Null
[IO.File]::Copy($activation, $copyActivation)
[IO.File]::WriteAllText($copyCompose, "services:`n", [Text.Encoding]::ASCII)
[IO.File]::WriteAllText((Join-Path $copyDeploy '.env'),
    "PROMETHEUS_BIND_HOST=127.0.0.1`nPROMETHEUS_PORT=19090`n", [Text.Encoding]::ASCII)

$fakePreflight = @'
$count = 0
if (Test-Path -LiteralPath $env:SENTINELEDR_ACTIVATION_PREFLIGHT_COUNT) {
    $count = [int][IO.File]::ReadAllText($env:SENTINELEDR_ACTIVATION_PREFLIGHT_COUNT)
}
$count++
[IO.File]::WriteAllText($env:SENTINELEDR_ACTIVATION_PREFLIGHT_COUNT, [string]$count)
$value = if ($count -eq 1) { $env:SENTINELEDR_ACTIVATION_PREFLIGHT_INITIAL } else {
    $env:SENTINELEDR_ACTIVATION_PREFLIGHT_POST
}
$parts = $value -split ':'
$state = $parts[0]
$reason = $parts[1]
$code = switch ($state) { 'ready' { 0 }; 'already-running' { 1 }; 'blocked' { 2 }; default { 3 } }
$result = [pscustomobject][ordered]@{
    schema = 'sentineledr-monitoring-activation-readiness-v1'
    checked_at = '2026-08-26T00:00:00Z'
    state = $state
    reason = $reason
    compose_state = 'valid'
    profile_state = $(if ($state -eq 'already-running') { 'running' } else { 'disabled' })
    profile_running = $(if ($state -eq 'already-running') { 2 } else { 0 })
    profile_expected = 2
    port_state = 'available'
    images_cached = $(if ($reason -eq 'pull-required') { 0 } else { 2 })
    images_expected = 2
    boundaries = @('read_only')
}
$result | ConvertTo-Json -Compress
exit $code
'@
[IO.File]::WriteAllText($copyPreflight, $fakePreflight, [Text.UTF8Encoding]::new($false))

$fakeProfile = @'
if ($env:SENTINELEDR_ACTIVATION_PROFILE -eq 'running') {
    [pscustomobject][ordered]@{ state = 'running'; running = 2; expected = 2 }
} elseif ($env:SENTINELEDR_ACTIVATION_PROFILE -eq 'abnormal') {
    [pscustomobject][ordered]@{ state = 'abnormal'; running = 1; expected = 2 }
} else {
    Write-Error 'secret-profile-error-sentinel' -ErrorAction Continue
    exit 1
}
'@
[IO.File]::WriteAllText($copyProfile, $fakeProfile, [Text.UTF8Encoding]::new($false))

$fakeReadiness = @'
if ($env:SENTINELEDR_ACTIVATION_READINESS -eq 'ready') {
    Write-Output 'SENTINELEDR PROMETHEUS READINESS READY'
    exit 0
}
Write-Error 'secret-readiness-error-sentinel' -ErrorAction Continue
Write-Output 'SENTINELEDR PROMETHEUS READINESS NOT READY'
exit 2
'@
[IO.File]::WriteAllText($copyReadiness, $fakeReadiness, [Text.UTF8Encoding]::new($false))

$fakeDocker = @'
[IO.File]::AppendAllText($env:SENTINELEDR_ACTIVATION_DOCKER_LOG, (($args -join ' ') + [Environment]::NewLine),
    [Text.Encoding]::UTF8)
$joined = $args -join ' '
if ($joined -eq 'compose ls --format json') {
    $escaped = $env:SENTINELEDR_ACTIVATION_COMPOSE_FILE.Replace('\', '\\')
    Write-Output ('[{"Name":"sentineledr-contract","ConfigFiles":"' + $escaped + '"}]')
    exit 0
}
if ($args -contains 'pull') {
    if ($env:SENTINELEDR_ACTIVATION_FAIL_STAGE -eq 'pull') {
        Write-Error 'secret-pull-error-sentinel' -ErrorAction Continue
        exit 1
    }
    exit 0
}
if ($args -contains 'up') {
    if ($env:SENTINELEDR_ACTIVATION_FAIL_STAGE -eq 'up') {
        Write-Error 'secret-up-error-sentinel' -ErrorAction Continue
        exit 1
    }
    exit 0
}
if ($args -contains 'stop' -or $args -contains 'rm') { exit 0 }
Write-Error 'secret-unexpected-command-sentinel' -ErrorAction Continue
exit 1
'@
[IO.File]::WriteAllText((Join-Path $fakeBin 'docker.ps1'), $fakeDocker,
    [Text.UTF8Encoding]::new($false))

$oldPath = [Environment]::GetEnvironmentVariable('PATH', 'Process')
$variableNames = @('SENTINELEDR_ACTIVATION_DOCKER_LOG','SENTINELEDR_ACTIVATION_COMPOSE_FILE',
    'SENTINELEDR_ACTIVATION_PREFLIGHT_COUNT','SENTINELEDR_ACTIVATION_PREFLIGHT_INITIAL',
    'SENTINELEDR_ACTIVATION_PREFLIGHT_POST','SENTINELEDR_ACTIVATION_PROFILE',
    'SENTINELEDR_ACTIVATION_READINESS','SENTINELEDR_ACTIVATION_FAIL_STAGE')
$oldValues = @{}
foreach ($name in $variableNames) { $oldValues[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }

function Get-MutationCommands {
    if (-not (Test-Path -LiteralPath $dockerLog)) { return @() }
    return @([IO.File]::ReadAllLines($dockerLog) | Where-Object { $_ -ne '' })
}

function Invoke-Scenario([string]$Name, [string]$Initial, [string]$Post, [int]$ExpectedCode,
    [string[]]$ExpectedCommands, [string]$FailureStage = '', [string]$Profile = 'running',
    [string]$Ready = 'ready', [bool]$Approved = $true, [string]$InputText = '',
    [bool]$AutoProject = $false) {
    [IO.File]::WriteAllText($dockerLog, '', [Text.UTF8Encoding]::new($false))
    if (Test-Path -LiteralPath $preflightCount) { Remove-Item -LiteralPath $preflightCount -Force }
    [Environment]::SetEnvironmentVariable('SENTINELEDR_ACTIVATION_PREFLIGHT_INITIAL', $Initial, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_ACTIVATION_PREFLIGHT_POST', $Post, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_ACTIVATION_FAIL_STAGE', $FailureStage, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_ACTIVATION_PROFILE', $Profile, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_ACTIVATION_READINESS', $Ready, 'Process')
    $arguments = @('-NoProfile','-ExecutionPolicy','Bypass','-File',$copyActivation)
    if (-not $AutoProject) { $arguments += @('-ProjectName','sentineledr-contract') }
    if ($Approved) { $arguments += '-ApproveMonitoringActivation' }
    if ($Approved) {
        $output = @(& $engine @arguments 2>&1)
    } else {
        $output = @($InputText | & $engine @arguments 2>&1)
    }
    $code = $LASTEXITCODE
    $text = $output -join "`n"
    if ($code -ne $ExpectedCode) { Fail ('code-' + $Name + '-' + $code) }
    if ([Text.Encoding]::UTF8.GetByteCount($text) -gt 4096 -or
        $text -match '(?i)(secret-|sentineledr-contract|19090|sedr monitoring activation|docker compose|[a-f0-9]{64})') {
        Fail ('output-boundary-' + $Name)
    }
    $actual = @(Get-MutationCommands)
    if ((($actual) -join "`n") -cne (($ExpectedCommands) -join "`n")) {
        Fail ('commands-' + $Name + '-' + (($actual) -join '|'))
    }
    foreach ($command in $actual) {
        if ($command -match '(?i)(^| )(api|worker|ingest|postgres|redis|web|migrate|dbroles|pdf-renderer|installer-renderer)( |$)' -or
            $command -match '(?i)(^| )(down|restart|image rm|build|remove-orphans)( |$)') {
            Fail ('command-scope-' + $Name)
        }
    }
}

function Get-BaseCommand([string]$VerbAndTail) {
    return "compose -p sentineledr-contract -f $copyCompose --profile monitoring $VerbAndTail"
}

function Get-FreePort {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = ([Net.IPEndPoint]$listener.LocalEndpoint).Port
    $listener.Stop()
    return $port
}

function Start-FakeHttp([int]$Port, [string]$Status, [string]$ExtraHeader, [string]$Body,
    [int]$DelayMilliseconds, [string]$ReadyFile, [string]$RequestFile) {
    return Start-Job -ArgumentList @($Port,$Status,$ExtraHeader,$Body,$DelayMilliseconds,$ReadyFile,$RequestFile) -ScriptBlock {
        param($Port,$Status,$ExtraHeader,$Body,$DelayMilliseconds,$ReadyFile,$RequestFile)
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, [int]$Port)
        $listener.Start()
        [IO.File]::WriteAllText($ReadyFile, 'ready')
        try {
            $accepted = 0
            $deadline = [DateTime]::UtcNow.AddSeconds(15)
            while ($accepted -lt 8 -and [DateTime]::UtcNow -lt $deadline) {
                if (-not $listener.Pending()) {
                    Start-Sleep -Milliseconds 20
                    continue
                }
                $client = $listener.AcceptTcpClient()
                $accepted++
                try {
                    $stream = $client.GetStream()
                    $buffer = New-Object byte[] 4096
                    $read = $stream.Read($buffer, 0, $buffer.Length)
                    if ($read -gt 0) {
                        $request = [Text.Encoding]::ASCII.GetString($buffer, 0, $read)
                        [IO.File]::AppendAllText($RequestFile, (($request -split "`r`n")[0] + [Environment]::NewLine))
                    }
                    if ($DelayMilliseconds -gt 0) { Start-Sleep -Milliseconds $DelayMilliseconds }
                    $bodyBytes = [Text.Encoding]::ASCII.GetBytes($Body)
                    $header = "HTTP/1.1 $Status`r`nContent-Length: $($bodyBytes.Length)`r`nConnection: close`r`n$ExtraHeader`r`n"
                    $headerBytes = [Text.Encoding]::ASCII.GetBytes($header)
                    $stream.Write($headerBytes, 0, $headerBytes.Length)
                    if ($bodyBytes.Length -gt 0) { $stream.Write($bodyBytes, 0, $bodyBytes.Length) }
                    $stream.Flush()
                } catch {
                } finally {
                    $client.Dispose()
                }
            }
        } finally {
            $listener.Stop()
        }
    }
}

function Invoke-HttpScenario([string]$Name, [string]$Status, [int]$ExpectedCode,
    [string]$ExtraHeader = '', [string]$Body = '', [int]$DelayMilliseconds = 0,
    [bool]$NoServer = $false) {
    $port = Get-FreePort
    $readyFile = Join-Path $testRoot ($Name + '.ready')
    $requestFile = Join-Path $testRoot ($Name + '.requests')
    $job = $null
    try {
        if (-not $NoServer) {
            $job = Start-FakeHttp $port $Status $ExtraHeader $Body $DelayMilliseconds $readyFile $requestFile
            $deadline = [DateTime]::UtcNow.AddSeconds(10)
            while (-not (Test-Path -LiteralPath $readyFile) -and [DateTime]::UtcNow -lt $deadline) {
                Start-Sleep -Milliseconds 50
            }
            if (-not (Test-Path -LiteralPath $readyFile)) { Fail ('http-server-' + $Name) }
        }
        $output = @(& $engine -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $readiness `
            -Port $port -ProbeWindowMilliseconds 700 2>&1)
        $code = $LASTEXITCODE
        $text = $output -join "`n"
        if ($code -ne $ExpectedCode -or $text -match '(?i)(secret-|Location:|invalid|exception|http://)' -or
            [Text.Encoding]::UTF8.GetByteCount($text) -gt 128) {
            Fail ('http-result-' + $Name + '-' + $code)
        }
        if (-not $NoServer -and $DelayMilliseconds -eq 0) {
            $requests = @()
            if (Test-Path -LiteralPath $requestFile) {
                $requests = @([IO.File]::ReadAllLines($requestFile))
            }
            if ($requests.Count -lt 1 -or @($requests | Where-Object { $_ -cne 'GET /-/ready HTTP/1.1' }).Count -ne 0) {
                Fail ('http-path-' + $Name)
            }
        }
    } finally {
        if ($null -ne $job) {
            Stop-Job -Job $job -ErrorAction SilentlyContinue
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
}

try {
    [Environment]::SetEnvironmentVariable('PATH', ($fakeBin + [IO.Path]::PathSeparator + $oldPath), 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_ACTIVATION_DOCKER_LOG', $dockerLog, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_ACTIVATION_COMPOSE_FILE', $copyCompose, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_ACTIVATION_PREFLIGHT_COUNT', $preflightCount, 'Process')

    $pull = Get-BaseCommand 'pull node-exporter prometheus'
    $up = Get-BaseCommand 'up -d --no-deps --no-build --pull never node-exporter prometheus'
    $stop = Get-BaseCommand 'stop -t 10 prometheus node-exporter'
    $remove = Get-BaseCommand 'rm -f -s -v prometheus node-exporter'
    $list = 'compose ls --format json'

    Invoke-Scenario 'already-running' 'already-running:already-running' 'unknown:unavailable' 0 @() `
        -Approved $false
    Invoke-Scenario 'blocked' 'blocked:port-occupied' 'unknown:unavailable' 2 @()
    Invoke-Scenario 'approval-mismatch' 'ready:none' 'ready:none' 2 @() `
        -Approved $false -InputText 'APPROVE SENTINELEDR MONITORING START'
    Invoke-Scenario 'approval-exact' 'ready:none' 'ready:none' 0 @($up) `
        -Approved $false -InputText 'APPROVE SENTINELEDR MONITORING PULL AND START'
    Invoke-Scenario 'ready' 'ready:none' 'ready:none' 0 @($up)
    Invoke-Scenario 'auto-project' 'ready:none' 'ready:none' 0 @($list,$up) -AutoProject $true
    Invoke-Scenario 'pull-required' 'blocked:pull-required' 'ready:none' 0 @($pull,$up)
    Invoke-Scenario 'pull-failure' 'blocked:pull-required' 'ready:none' 2 @($pull) -FailureStage 'pull'
    Invoke-Scenario 'post-pull-drift' 'blocked:pull-required' 'blocked:port-occupied' 2 @($pull)
    Invoke-Scenario 'up-failure' 'ready:none' 'ready:none' 2 @($up,$stop,$remove) -FailureStage 'up'
    Invoke-Scenario 'profile-failure' 'ready:none' 'ready:none' 2 @($up,$stop,$remove) -Profile 'abnormal'
    Invoke-Scenario 'readiness-failure' 'ready:none' 'ready:none' 2 @($up,$stop,$remove) -Ready 'failed'

    Invoke-HttpScenario 'http-200' '200 OK' 0 -Body 'ready'
    Invoke-HttpScenario 'http-503-secret-body' '503 Service Unavailable' 2 -Body ('secret-body-sentinel-' * 4096)
    Invoke-HttpScenario 'http-redirect' '302 Found' 2 `
        -ExtraHeader "Location: http://secret-redirect-sentinel.invalid/`r`n"
    Invoke-HttpScenario 'http-timeout' '200 OK' 2 -DelayMilliseconds 2000
    Invoke-HttpScenario 'http-connect-failure' '' 2 -NoServer $true
}
finally {
    [Environment]::SetEnvironmentVariable('PATH', $oldPath, 'Process')
    foreach ($name in $variableNames) {
        [Environment]::SetEnvironmentVariable($name, $oldValues[$name], 'Process')
    }
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
}

if ($null -ne $runtimeBefore) {
    $runningAfter = @(& $realDocker.Source ps -q --filter 'label=com.docker.compose.project=sentineledr-m4306' 2>$null)
    $imagesAfter = @(& $realDocker.Source image ls 'prom/prometheus:v3.5.5' --format '{{.ID}}' 2>$null;
        & $realDocker.Source image ls 'prom/node-exporter:v1.12.1' --format '{{.ID}}' 2>$null)
    $runtimeAfter = (($runningAfter | Sort-Object) -join ',') + '|' + (($imagesAfter | Sort-Object) -join ',')
    if ($runtimeAfter -cne $runtimeBefore) { Fail 'runtime-mutated' }
}

Write-Output 'SENTINELEDR MONITORING ACTIVATION CONTRACT OK'
