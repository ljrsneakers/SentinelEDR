[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus rule test validation contract failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-test-validate-$([Guid]::NewGuid().ToString('N'))"
$otherRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-test-other-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
[void][IO.Directory]::CreateDirectory($otherRoot)
$ruleFile = Join-Path $testRoot 'sentineledr-operational.rules.yml'
$fixtureFile = Join-Path $testRoot 'sentineledr-operational.test.yml'
$yamlRuleFile = Join-Path $testRoot 'sentineledr-operational.rules.yaml'
$yamlFixtureFile = Join-Path $testRoot 'sentineledr-operational.test.yaml'
$oversizedFile = Join-Path $testRoot 'oversized.test.yml'
$foreignFile = Join-Path $testRoot 'foreign.test.yml'
$otherFixture = Join-Path $otherRoot 'sentineledr-operational.test.yml'
$rulesGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusRules.ps1'
$fixtureGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusRulesTest.ps1'
$validator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusRulesTest.ps1'

function Invoke-Native([scriptblock]$Action) {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Action)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    return [pscustomobject]@{ Code = $code; Text = ($output -join "`n") }
}

function Invoke-Generate([string]$Engine, [string]$RulesPath = $ruleFile,
    [string]$TestPath = $fixtureFile) {
    foreach ($path in @($TestPath, $RulesPath)) {
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Remove-Item -LiteralPath $path -Force
        }
    }
    $result = Invoke-Native {
        & $Engine -NoProfile -File $rulesGenerator `
            -StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 `
            -UnknownForSeconds 180 -StaleForSeconds 120 `
            -UnknownSeverity warning -StaleSeverity critical -OutputFile $RulesPath 2>$null
    }
    if ($result.Code -ne 0 -or $result.Text -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULES_WRITTEN') { Fail 'rules-generate' }
    $result = Invoke-Native {
        & $Engine -NoProfile -File $fixtureGenerator -RulesFile $RulesPath `
            -StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 `
            -UnknownForSeconds 180 -StaleForSeconds 120 `
            -UnknownSeverity warning -StaleSeverity critical `
            -EvaluationIntervalSeconds 60 -OutputFile $TestPath 2>$null
    }
    if ($result.Code -ne 0 -or $result.Text -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULE_TEST_WRITTEN') { Fail 'fixture-generate' }
}

function Invoke-Validate([string]$Engine, [string]$RulesPath = $ruleFile,
    [string]$TestPath = $fixtureFile, [int]$StaleAfter = 300,
    [int]$EvaluationInterval = 60, [string]$UnknownSeverity = 'warning') {
    return Invoke-Native {
        & $Engine -NoProfile -File $validator -RulesFile $RulesPath -TestFile $TestPath `
            -StaleAfterSeconds $StaleAfter -WarningForSeconds 120 -CriticalForSeconds 60 `
            -UnknownForSeconds 180 -StaleForSeconds 120 `
            -UnknownSeverity $UnknownSeverity -StaleSeverity critical `
            -EvaluationIntervalSeconds $EvaluationInterval 2>$null
    }
}

function Assert-Unknown($Result, [string]$Category) {
    if ($Result.Code -ne 3 -or $Result.Text -cne
        'SENTINELEDR PROMETHEUS RULE TEST UNKNOWN - managed rule test unavailable or invalid') {
        Fail $Category
    }
    if ($Result.Text -match 'secret-sentinel') { Fail "$Category-leak" }
}

function Assert-ReadOnly([string]$Engine, [string]$Category,
    [string]$RulesPath = $ruleFile, [string]$TestPath = $fixtureFile,
    [int]$StaleAfter = 300, [int]$EvaluationInterval = 60,
    [string]$UnknownSeverity = 'warning') {
    $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $TestPath).Hash
    $result = Invoke-Validate $Engine $RulesPath $TestPath $StaleAfter $EvaluationInterval $UnknownSeverity
    $after = (Get-FileHash -Algorithm SHA256 -LiteralPath $TestPath).Hash
    if ($before -cne $after) { Fail "$Category-mutated" }
    Assert-Unknown $result $Category
}

function Rewrite([scriptblock]$Transform) {
    $text = [IO.File]::ReadAllText($fixtureFile, [Text.Encoding]::ASCII)
    $updated = & $Transform $text
    if ($updated -ceq $text) { Fail 'rewrite-noop' }
    [IO.File]::WriteAllText($fixtureFile, $updated, [Text.Encoding]::ASCII)
}

function Remove-TestTree([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return }
    foreach ($artifact in @(Get-ChildItem -LiteralPath $Path -Force)) {
        if ($artifact.PSIsContainer) { Fail 'unexpected-test-directory' }
        Remove-Item -LiteralPath $artifact.FullName -Force
    }
    if (@(Get-ChildItem -LiteralPath $Path -Force).Count -eq 0) {
        Remove-Item -LiteralPath $Path -Force
    }
}

$engines = [Collections.Generic.List[string]]::new()
foreach ($name in @('pwsh', 'pwsh.exe', 'powershell.exe')) {
    $command = Get-Command $name -ErrorAction SilentlyContinue
    if ($null -ne $command -and -not $engines.Contains($command.Source)) { $engines.Add($command.Source) }
}
if ($engines.Count -lt 1) { Fail 'engine-missing' }

try {
    foreach ($engine in $engines) {
        Invoke-Generate $engine
        $ruleBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $ruleFile).Hash
        $fixtureBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $fixtureFile).Hash
        $valid = Invoke-Validate $engine
        if ($valid.Code -ne 0 -or $valid.Text -cne
            'SENTINELEDR PROMETHEUS RULE TEST OK - stale_after=300s; warning_for=120s; critical_for=60s; unknown_for=180s,warning; stale_for=120s,critical; evaluation_interval=60s' -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $ruleFile).Hash -cne $ruleBefore -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $fixtureFile).Hash -cne $fixtureBefore) {
            Fail 'valid'
        }

        Assert-ReadOnly $engine 'policy-mismatch' $ruleFile $fixtureFile 301
        Assert-ReadOnly $engine 'interval-mismatch' $ruleFile $fixtureFile 300 61
        Assert-ReadOnly $engine 'severity-mismatch' $ruleFile $fixtureFile 300 60 'critical'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace('eval_time: 60s', 'eval_time: 61s') }
        Assert-ReadOnly $engine 'eval-time'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace('eval_time: 420s', 'eval_time: 419s') }
        Assert-ReadOnly $engine 'stale-boundary'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace("values: '1 1 1 0'", "values: '1 1 0 0'") }
        Assert-ReadOnly $engine 'series-values'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace(
                "- 'sentineledr-operational.rules.yml'", "- 'secret-sentinel.rules.yml'") }
        Assert-ReadOnly $engine 'rules-basename'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace('severity: critical', 'severity: warning') }
        Assert-ReadOnly $engine 'severity'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace(
                'summary: SentinelEDR operational status is warning.',
                'summary: secret-sentinel') }
        Assert-ReadOnly $engine 'annotation'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace('tests:', "tests:`nsecret: secret-sentinel") }
        Assert-ReadOnly $engine 'extra-key'

        Invoke-Generate $engine
        Rewrite { param($text) "tests:`n" + $text }
        Assert-ReadOnly $engine 'duplicate-tests'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace(
                'name: warning pending firing recovery',
                'name: &secret warning pending firing recovery') }
        Assert-ReadOnly $engine 'anchor'

        Invoke-Generate $engine
        $text = [IO.File]::ReadAllText($fixtureFile, [Text.Encoding]::ASCII).Replace("`n", "`r`n")
        [IO.File]::WriteAllText($fixtureFile, $text, [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'crlf'

        Invoke-Generate $engine
        $text = [IO.File]::ReadAllText($fixtureFile, [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText($fixtureFile, $text.Replace('warning.', "warn$([char]0x00e9)."),
            [Text.UTF8Encoding]::new($false))
        Assert-ReadOnly $engine 'non-ascii'

        Invoke-Generate $engine
        [IO.File]::AppendAllText($fixtureFile, "`n", [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'extra-newline'

        Invoke-Generate $engine
        $ruleText = [IO.File]::ReadAllText($ruleFile, [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText($ruleFile, $ruleText.Replace(
                'expr: sentineledr_operational_status_code == 2',
                'expr: vector(1) # secret-sentinel'), [Text.Encoding]::ASCII)
        $ruleHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $ruleFile).Hash
        Assert-ReadOnly $engine 'rules-drift'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $ruleFile).Hash -cne $ruleHash) {
            Fail 'rules-drift-rules-mutated'
        }

        Invoke-Generate $engine $yamlRuleFile $yamlFixtureFile
        $validYaml = Invoke-Validate $engine $yamlRuleFile $yamlFixtureFile
        if ($validYaml.Code -ne 0) { Fail 'yaml-extension' }

        Invoke-Generate $engine
        [IO.File]::WriteAllText($oversizedFile, ('x' * 65537), [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'oversized' $ruleFile $oversizedFile

        [IO.File]::WriteAllText($foreignFile, "secret-sentinel`n", [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'foreign' $ruleFile $foreignFile

        [IO.File]::Copy($fixtureFile, $otherFixture, $true)
        Assert-ReadOnly $engine 'other-parent' $ruleFile $otherFixture
        Remove-Item -LiteralPath $otherFixture -Force

        Assert-Unknown (Invoke-Validate $engine 'relative.rules.yml' $fixtureFile) 'relative-rules'
        Assert-Unknown (Invoke-Validate $engine $ruleFile 'relative.test.yml') 'relative-test'

        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.Name -match '\.(tmp|bak)$') { Fail 'temporary-residue' }
        }
    }

    Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULE_TEST_VALIDATION_CONTRACT_OK'
} finally {
    Remove-TestTree $otherRoot
    Remove-TestTree $testRoot
}
