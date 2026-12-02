[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus rule test contract failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-rule-test-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
$ruleFile = Join-Path $testRoot 'sentineledr-operational.rules.yml'
$fixtureFile = Join-Path $testRoot 'sentineledr-operational.test.yml'
$yamlFixtureFile = Join-Path $testRoot 'sentineledr-operational.test.yaml'
$foreignFile = Join-Path $testRoot 'foreign.test.yml'
$invalidManagedFile = Join-Path $testRoot 'invalid-managed.test.yml'
$budgetRules = Join-Path $testRoot 'budget.rules.yml'
$budgetFile = Join-Path $testRoot 'budget.test.yml'
$generator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusRules.ps1'
$fixtureGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusRulesTest.ps1'

function Invoke-Rules([string]$Engine, [string]$Path = $ruleFile) {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine -NoProfile -File $generator `
            -StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 `
            -UnknownForSeconds 180 -StaleForSeconds 120 `
            -UnknownSeverity warning -StaleSeverity critical -OutputFile $Path 2>$null)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    if ($code -ne 0 -or ($output -join "`n") -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULES_WRITTEN') { Fail 'rules-generate' }
}

function Invoke-BudgetRules([string]$Engine) {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine -NoProfile -File $generator `
            -StaleAfterSeconds 300 -WarningForSeconds 604800 -CriticalForSeconds 60 `
            -UnknownForSeconds 180 -StaleForSeconds 120 `
            -UnknownSeverity warning -StaleSeverity critical -OutputFile $budgetRules 2>$null)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    if ($code -ne 0 -or ($output -join "`n") -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULES_WRITTEN') { Fail 'budget-rules-generate' }
}

function Invoke-Fixture(
    [string]$Engine,
    [string]$RulesPath = $ruleFile,
    [string]$OutputPath = '',
    [int]$StaleAfter = 300,
    [int]$WarningFor = 120,
    [int]$CriticalFor = 60,
    [int]$UnknownFor = 180,
    [int]$StaleFor = 120,
    [int]$EvaluationInterval = 60
) {
    $arguments = @('-NoProfile', '-File', $fixtureGenerator,
        '-RulesFile', $RulesPath,
        '-StaleAfterSeconds', $StaleAfter,
        '-WarningForSeconds', $WarningFor,
        '-CriticalForSeconds', $CriticalFor,
        '-UnknownForSeconds', $UnknownFor,
        '-StaleForSeconds', $StaleFor,
        '-UnknownSeverity', 'warning',
        '-StaleSeverity', 'critical',
        '-EvaluationIntervalSeconds', $EvaluationInterval)
    if (-not [string]::IsNullOrEmpty($OutputPath)) { $arguments += @('-OutputFile', $OutputPath) }
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine @arguments 2>$null)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    return [pscustomobject]@{ Code = $code; Text = ($output -join "`n") }
}

function Assert-Failure($Result, [string]$Category) {
    if ($Result.Code -ne 4 -or -not [string]::IsNullOrEmpty($Result.Text)) { Fail $Category }
}

function Assert-FixtureText([string]$Text) {
    $required = @(
        '# SentinelEDR operational Prometheus rule tests v1 - managed file',
        "  - 'sentineledr-operational.rules.yml'",
        'evaluation_interval: 60s',
        '  - name: warning pending firing recovery',
        '      - eval_time: 60s',
        '      - eval_time: 120s',
        '      - eval_time: 180s',
        '  - name: critical pending firing recovery',
        '      - eval_time: 0s',
        '  - name: unknown pending firing recovery',
        '      - eval_time: 240s',
        '  - name: stale pending firing recovery',
        '      - eval_time: 420s',
        '      - eval_time: 480s',
        '      - eval_time: 540s',
        '        alertname: SentinelEDROperationalWarning',
        '        alertname: SentinelEDROperationalCritical',
        '        alertname: SentinelEDROperationalUnknown',
        '        alertname: SentinelEDROperationalMetricsStale',
        '              severity: warning',
        '              severity: critical',
        '              description: SentinelEDR operational metrics are older than 300 seconds.'
    )
    foreach ($value in $required) {
        if (-not $Text.Contains($value)) { Fail "fixture-required-$value" }
    }
    foreach ($forbidden in @('instance:', 'job:', 'secret-sentinel', "`r")) {
        if ($Text.Contains($forbidden)) { Fail "fixture-forbidden-$forbidden" }
    }
    if ([Text.Encoding]::ASCII.GetByteCount($Text) -gt 65536 -or
        $Text -notmatch '^[\x09\x0a\x20-\x7e]+$') { Fail 'fixture-encoding' }
    foreach ($alert in @('SentinelEDROperationalWarning', 'SentinelEDROperationalCritical',
            'SentinelEDROperationalUnknown', 'SentinelEDROperationalMetricsStale')) {
        if ([Text.RegularExpressions.Regex]::Matches($Text,
                [Text.RegularExpressions.Regex]::Escape($alert)).Count -ne 3) {
            Fail "fixture-alert-count-$alert"
        }
    }
    if ([Text.RegularExpressions.Regex]::Matches($Text, 'exp_alerts: \[\]').Count -ne 8) {
        Fail 'fixture-empty-count'
    }
}

function Assert-ManagedFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Fail 'managed-missing' }
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -gt 65536 -or $bytes[$bytes.Length - 1] -ne 10 -or
        ($bytes.Length -gt 1 -and $bytes[$bytes.Length - 2] -eq 10)) { Fail 'managed-shape' }
    foreach ($byte in $bytes) {
        if ($byte -eq 13 -or $byte -gt 127 -or ($byte -lt 32 -and $byte -ne 10)) {
            Fail 'managed-encoding'
        }
    }
    Assert-FixtureText ([Text.Encoding]::ASCII.GetString($bytes))
}

$engines = [Collections.Generic.List[string]]::new()
foreach ($name in @('pwsh', 'pwsh.exe', 'powershell.exe')) {
    $command = Get-Command $name -ErrorAction SilentlyContinue
    if ($null -ne $command -and -not $engines.Contains($command.Source)) { $engines.Add($command.Source) }
}
if ($engines.Count -lt 1) { Fail 'engine-missing' }

try {
    foreach ($engine in $engines) {
        Invoke-Rules $engine
        $preview = Invoke-Fixture $engine
        if ($preview.Code -ne 0) { Fail 'preview-code' }
        Assert-FixtureText $preview.Text

        $written = Invoke-Fixture $engine $ruleFile $fixtureFile
        if ($written.Code -ne 0 -or $written.Text -cne
            'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULE_TEST_WRITTEN') { Fail 'write-code' }
        Assert-ManagedFile $fixtureFile

        $yamlWritten = Invoke-Fixture $engine $ruleFile $yamlFixtureFile
        if ($yamlWritten.Code -ne 0) { Fail 'yaml-extension' }
        Assert-ManagedFile $yamlFixtureFile

        [IO.File]::WriteAllText($foreignFile, "do-not-overwrite secret-sentinel`n",
            [Text.Encoding]::ASCII)
        $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $foreignFile).Hash
        Assert-Failure (Invoke-Fixture $engine $ruleFile $foreignFile) 'foreign-code'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $foreignFile).Hash -cne $before) {
            Fail 'foreign-mutated'
        }
        Remove-Item -LiteralPath $foreignFile -Force

        $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $fixtureFile).Hash
        Assert-Failure (Invoke-Fixture $engine $ruleFile $fixtureFile 301) 'policy-mismatch'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $fixtureFile).Hash -cne $before) {
            Fail 'policy-mismatch-mutated'
        }

        $ruleText = [IO.File]::ReadAllText($ruleFile, [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText($ruleFile, $ruleText.Replace(
                'expr: sentineledr_operational_status_code == 2',
                'expr: vector(1) # secret-sentinel'), [Text.Encoding]::ASCII)
        Assert-Failure (Invoke-Fixture $engine $ruleFile $fixtureFile) 'rules-drift'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $fixtureFile).Hash -cne $before) {
            Fail 'rules-drift-mutated'
        }
        Invoke-Rules $engine

        $invalidText = "# SentinelEDR operational Prometheus rule tests v1 - managed file`r`n" +
            "secret-sentinel`r`n"
        [IO.File]::WriteAllText($invalidManagedFile, $invalidText, [Text.Encoding]::ASCII)
        $invalidBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $invalidManagedFile).Hash
        Assert-Failure (Invoke-Fixture $engine $ruleFile $invalidManagedFile) 'invalid-managed'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $invalidManagedFile).Hash -cne $invalidBefore) {
            Fail 'invalid-managed-mutated'
        }
        Remove-Item -LiteralPath $invalidManagedFile -Force

        Invoke-BudgetRules $engine
        Assert-Failure (Invoke-Fixture $engine $budgetRules $budgetFile 300 604800 60 180 120 1) `
            'sample-budget'
        if (Test-Path -LiteralPath $budgetFile) { Fail 'sample-budget-created' }

        Assert-Failure (Invoke-Fixture $engine 'relative.rules.yml') 'relative-rules'
        Assert-Failure (Invoke-Fixture $engine $ruleFile 'relative.test.yml') 'relative-output'

        $otherOutput = Join-Path ([IO.Path]::GetTempPath()) `
            "sedr-prom-other-$([Guid]::NewGuid().ToString('N')).test.yml"
        Assert-Failure (Invoke-Fixture $engine $ruleFile $otherOutput) 'other-parent'
        if (Test-Path -LiteralPath $otherOutput) { Fail 'other-parent-created' }

        $unsafeRules = Join-Path $testRoot 'unsafe name.rules.yml'
        Invoke-Rules $engine $unsafeRules
        Assert-Failure (Invoke-Fixture $engine $unsafeRules) 'unsafe-rules-leaf'

        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.Name -match '\.(tmp|bak)$') { Fail 'temporary-residue' }
        }
    }

    Invoke-Rules $engines[0]
    $raceOut1 = Join-Path $testRoot 'race-1.out'
    $raceOut2 = Join-Path $testRoot 'race-2.out'
    $raceErr1 = Join-Path $testRoot 'race-1.err'
    $raceErr2 = Join-Path $testRoot 'race-2.err'
    $raceArgs = @('-NoProfile', '-File', $fixtureGenerator,
        '-RulesFile', $ruleFile,
        '-StaleAfterSeconds', '300', '-WarningForSeconds', '120',
        '-CriticalForSeconds', '60', '-UnknownForSeconds', '180',
        '-StaleForSeconds', '120', '-UnknownSeverity', 'warning',
        '-StaleSeverity', 'critical', '-EvaluationIntervalSeconds', '60',
        '-OutputFile', $fixtureFile, '-LockTimeoutSeconds', '10')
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
    if ($process1.ExitCode -ne 0 -or $process2.ExitCode -ne 0) {
        Fail "concurrent-code-$($process1.ExitCode)-$($process2.ExitCode)"
    }
    Assert-ManagedFile $fixtureFile
    if (@(Get-ChildItem -LiteralPath $testRoot -Force | Where-Object {
                $_.Name -match '\.(tmp|bak)$'
            }).Count -ne 0) { Fail 'concurrent-residue' }

    Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULE_TEST_CONTRACT_OK'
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
