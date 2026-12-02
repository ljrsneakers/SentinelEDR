[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus rules contract test failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-rules-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
$ruleFile = Join-Path $testRoot 'sentineledr-operational.rules.yml'
$foreignFile = Join-Path $testRoot 'foreign.rules.yml'
$badExtension = Join-Path $testRoot 'sentineledr-operational.yml'
$generator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusRules.ps1'

function Invoke-Generator([string]$Engine, [string]$Output = '',
    [int]$StaleAfter = 300, [int]$WarningFor = 120, [int]$CriticalFor = 60,
    [int]$UnknownFor = 180, [int]$StaleFor = 120,
    [string]$UnknownSeverity = 'warning', [string]$StaleSeverity = 'critical') {
    $arguments = @('-NoProfile','-File',$generator,
        '-StaleAfterSeconds',$StaleAfter,
        '-WarningForSeconds',$WarningFor,
        '-CriticalForSeconds',$CriticalFor,
        '-UnknownForSeconds',$UnknownFor,
        '-StaleForSeconds',$StaleFor,
        '-UnknownSeverity',$UnknownSeverity,
        '-StaleSeverity',$StaleSeverity)
    if (-not [string]::IsNullOrWhiteSpace($Output)) { $arguments += @('-OutputFile',$Output) }
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $lines = @(& $Engine @arguments 2>$null)
    } finally { $ErrorActionPreference = $previousPreference }
    return [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($lines -join "`n") }
}

function Assert-Rules([string]$Text, [int]$StaleAfter = 300,
    [int]$WarningFor = 120, [int]$CriticalFor = 60,
    [int]$UnknownFor = 180, [int]$StaleFor = 120,
    [string]$UnknownSeverity = 'warning', [string]$StaleSeverity = 'critical') {
    if (-not $Text.StartsWith('# SentinelEDR operational alert rules v1 - managed file',
            [StringComparison]::Ordinal) -or
        @([regex]::Matches($Text, '(?m)^      - alert: SentinelEDROperational[A-Za-z]+$')).Count -ne 4 -or
        $Text -notmatch "(?m)^        expr: \(time\(\) - sentineledr_operational_probe_timestamp_seconds\) > $StaleAfter$" -or
        $Text -notmatch "(?m)^          description: SentinelEDR operational metrics are older than $StaleAfter seconds\.$" -or
        $Text -notmatch "(?ms)SentinelEDROperationalWarning.*?        for: ${WarningFor}s.*?          severity: warning" -or
        $Text -notmatch "(?ms)SentinelEDROperationalCritical.*?        for: ${CriticalFor}s.*?          severity: critical" -or
        $Text -notmatch "(?ms)SentinelEDROperationalUnknown.*?        for: ${UnknownFor}s.*?          severity: $UnknownSeverity" -or
        $Text -notmatch "(?ms)SentinelEDROperationalMetricsStale.*?        for: ${StaleFor}s.*?          severity: $StaleSeverity" -or
        $Text -notmatch '(?m)^        expr: sentineledr_operational_status_code == 1$' -or
        $Text -notmatch '(?m)^        expr: sentineledr_operational_status_code == 2$' -or
        $Text -notmatch '(?m)^        expr: \(sentineledr_operational_probe_success == 0\) or \(sentineledr_operational_status_code == 3\) or \(sentineledr_operational_probe_timestamp_seconds > time\(\)\)$' -or
        $Text -match '(?i)absent\(|up\{|node_textfile|receiver|alertmanager|webhook|telegram|password|token|secret|job:' -or
        [Text.Encoding]::ASCII.GetByteCount($Text) -gt 65536) { Fail 'rules-shape' }
}

$engines = [Collections.Generic.List[string]]::new()
foreach ($name in @('pwsh','pwsh.exe','powershell.exe')) {
    $command = Get-Command $name -ErrorAction SilentlyContinue
    if ($null -ne $command -and -not $engines.Contains($command.Source)) { $engines.Add($command.Source) }
}
if ($engines.Count -lt 1) { Fail 'engine-missing' }

try {
    foreach ($engine in $engines) {
        $stdout = Invoke-Generator $engine
        if ($stdout.Code -ne 0) { Fail 'stdout-code' }
        Assert-Rules $stdout.Text

        $written = Invoke-Generator $engine $ruleFile
        if ($written.Code -ne 0 -or
            $written.Text -cne 'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULES_WRITTEN') { Fail 'file-write' }
        $bytes = [IO.File]::ReadAllBytes($ruleFile)
        if ($bytes -contains 13 -or @($bytes | Where-Object { $_ -gt 127 }).Count -ne 0 -or
            $bytes[$bytes.Length - 1] -ne 10) { Fail 'ascii-lf' }
        Assert-Rules ([Text.Encoding]::ASCII.GetString($bytes))

        $rewritten = Invoke-Generator $engine $ruleFile 900 30 15 45 60 'critical' 'warning'
        if ($rewritten.Code -ne 0) { Fail 'managed-rewrite' }
        Assert-Rules ([IO.File]::ReadAllText($ruleFile, [Text.Encoding]::ASCII)) `
            900 30 15 45 60 'critical' 'warning'

        [IO.File]::WriteAllText($foreignFile, "do-not-overwrite`n", [Text.Encoding]::ASCII)
        $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $foreignFile).Hash
        $result = Invoke-Generator $engine $foreignFile
        if ($result.Code -ne 4 -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $foreignFile).Hash -cne $before) {
            Fail 'foreign-preserved'
        }
        Remove-Item -LiteralPath $foreignFile -Force

        $result = Invoke-Generator $engine 'relative.rules.yml'
        if ($result.Code -ne 4 -or (Test-Path -LiteralPath 'relative.rules.yml')) { Fail 'relative' }
        $result = Invoke-Generator $engine $badExtension
        if ($result.Code -ne 4 -or (Test-Path -LiteralPath $badExtension)) { Fail 'extension' }

        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.Name -match '\.(tmp|bak)$') { Fail 'temporary-residue' }
        }
    }

    $raceOut1 = Join-Path $testRoot 'race-1.out'
    $raceOut2 = Join-Path $testRoot 'race-2.out'
    $raceErr1 = Join-Path $testRoot 'race-1.err'
    $raceErr2 = Join-Path $testRoot 'race-2.err'
    $raceArgs = @('-NoProfile','-File',$generator,
        '-StaleAfterSeconds','300','-WarningForSeconds','120','-CriticalForSeconds','60',
        '-UnknownForSeconds','180','-StaleForSeconds','120','-UnknownSeverity','warning',
        '-StaleSeverity','critical','-OutputFile',$ruleFile,'-LockTimeoutSeconds','10')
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
    if ($process1.ExitCode -ne 0 -or $process2.ExitCode -ne 0) { Fail 'concurrent-code' }
    Assert-Rules ([IO.File]::ReadAllText($ruleFile, [Text.Encoding]::ASCII))
    if (@(Get-ChildItem -LiteralPath $testRoot -Force | Where-Object {
                $_.Name -match '\.(tmp|bak)$'
            }).Count -ne 0) { Fail 'concurrent-residue' }

    Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULES_CONTRACT_TEST_OK'
} finally {
    if (Test-Path -LiteralPath $testRoot -PathType Container) {
        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.PSIsContainer) { Fail 'unexpected-test-directory' }
            Remove-Item -LiteralPath $artifact.FullName -Force
        }
        if (@(Get-ChildItem -LiteralPath $testRoot -Force).Count -eq 0) {
            Remove-Item -LiteralPath $testRoot -Force
        }
    }
}
