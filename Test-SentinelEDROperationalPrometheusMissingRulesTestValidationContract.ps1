[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus missing rule test validation contract failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-missing-test-validate-$([Guid]::NewGuid().ToString('N'))"
$otherRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-missing-test-validate-other-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
[void][IO.Directory]::CreateDirectory($otherRoot)
$inventoryFile = Join-Path $testRoot 'sentineledr-operational.inventory.yml'
$rulesFile = Join-Path $testRoot 'sentineledr-operational.missing.rules.yml'
$fixtureFile = Join-Path $testRoot 'sentineledr-operational.missing.test.yml'
$yamlFixtureFile = Join-Path $testRoot 'sentineledr-operational.missing.test.yaml'
$oversizedFile = Join-Path $testRoot 'oversized.missing.test.yml'
$foreignFile = Join-Path $testRoot 'foreign.missing.test.yml'
$badExtension = Join-Path $testRoot 'sentineledr-operational.test.yml'
$otherFile = Join-Path $otherRoot 'sentineledr-operational.missing.test.yml'
$inventoryGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusInventory.ps1'
$rulesGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusMissingRules.ps1'
$fixtureGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusMissingRulesTest.ps1'
$validator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusMissingRulesTest.ps1'
$instances = @('NODE-B.EXAMPLE.COM:9100', 'node-a.example.com.:9100',
    '127.1:09100', '[2001:0db8:0:0:0:0:0:1]:9100')

function Quote-Literal([string]$Value) {
    return "'$($Value.Replace("'", "''"))'"
}

function Get-ArrayLiteral([string[]]$Values) {
    $quoted = @($Values | ForEach-Object { Quote-Literal $_ })
    return "@($($quoted -join ','))"
}

function Invoke-Encoded([string]$Engine, [string]$CommandText) {
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($CommandText))
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine -NoProfile -OutputFormat Text -EncodedCommand $encoded 2>$null)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    return [pscustomobject]@{ Code = $code; Text = ($output -join "`n") }
}

function Invoke-Inventory([string]$Engine) {
    if (Test-Path -LiteralPath $inventoryFile -PathType Leaf) {
        Remove-Item -LiteralPath $inventoryFile -Force
    }
    $command = "& $(Quote-Literal $inventoryGenerator) -JobName sentineledr-operational " +
        "-ExpectedInstance $(Get-ArrayLiteral $instances) -Scheme http " +
        "-ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 -OutputFile $(Quote-Literal $inventoryFile)"
    $result = Invoke-Encoded $Engine $command
    if ($result.Code -ne 0 -or $result.Text -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_INVENTORY_WRITTEN') { Fail 'inventory-generate' }
}

function Invoke-Rules([string]$Engine) {
    if (Test-Path -LiteralPath $rulesFile -PathType Leaf) { Remove-Item -LiteralPath $rulesFile -Force }
    $command = "& $(Quote-Literal $rulesGenerator) -InventoryFile $(Quote-Literal $inventoryFile) " +
        "-JobName sentineledr-operational -ExpectedInstance $(Get-ArrayLiteral $instances) " +
        "-Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 " +
        "-MissingForSeconds 120 -MissingSeverity critical -OutputFile $(Quote-Literal $rulesFile)"
    $result = Invoke-Encoded $Engine $command
    if ($result.Code -ne 0 -or $result.Text -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULES_WRITTEN') { Fail 'rules-generate' }
}

function Invoke-Fixture([string]$Engine, [string]$Path = $fixtureFile) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) { Remove-Item -LiteralPath $Path -Force }
    $command = "& $(Quote-Literal $fixtureGenerator) -InventoryFile $(Quote-Literal $inventoryFile) " +
        "-MissingRulesFile $(Quote-Literal $rulesFile) -JobName sentineledr-operational " +
        "-ExpectedInstance $(Get-ArrayLiteral $instances) -Scheme http " +
        "-ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 -MissingForSeconds 120 " +
        "-MissingSeverity critical -EvaluationIntervalSeconds 60 -OutputFile $(Quote-Literal $Path)"
    $result = Invoke-Encoded $Engine $command
    if ($result.Code -ne 0 -or $result.Text -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULE_TEST_WRITTEN') {
        Fail 'fixture-generate'
    }
}

function Invoke-Validate([string]$Engine, [string]$InventoryPath = $inventoryFile,
    [string]$RulesPath = $rulesFile, [string]$TestPath = $fixtureFile,
    [string[]]$Expected = $instances, [string]$Job = 'sentineledr-operational',
    [string]$TargetScheme = 'http', [int]$Interval = 60, [int]$Timeout = 10,
    [int]$MissingFor = 120, [string]$Severity = 'critical', [int]$EvaluationInterval = 60) {
    $command = "& $(Quote-Literal $validator) -InventoryFile $(Quote-Literal $InventoryPath) " +
        "-MissingRulesFile $(Quote-Literal $RulesPath) -TestFile $(Quote-Literal $TestPath) " +
        "-JobName $(Quote-Literal $Job) -ExpectedInstance $(Get-ArrayLiteral $Expected) " +
        "-Scheme $(Quote-Literal $TargetScheme) -ScrapeIntervalSeconds $Interval " +
        "-ScrapeTimeoutSeconds $Timeout -MissingForSeconds $MissingFor " +
        "-MissingSeverity $(Quote-Literal $Severity) -EvaluationIntervalSeconds $EvaluationInterval"
    return Invoke-Encoded $Engine $command
}

function Get-Hashes([string]$InventoryPath = $inventoryFile, [string]$RulesPath = $rulesFile,
    [string]$TestPath = $fixtureFile) {
    return @(
        (Get-FileHash -Algorithm SHA256 -LiteralPath $InventoryPath).Hash,
        (Get-FileHash -Algorithm SHA256 -LiteralPath $RulesPath).Hash,
        (Get-FileHash -Algorithm SHA256 -LiteralPath $TestPath).Hash
    )
}

function Assert-Unknown($Result, [string]$Category) {
    if (($Result.Code -ne 1 -and $Result.Code -ne 3) -or $Result.Text -cne
        'SENTINELEDR PROMETHEUS MISSING RULE TEST UNKNOWN - managed missing rule test unavailable or invalid') {
        Fail $Category
    }
    if ($Result.Text -match 'secret-sentinel') { Fail "$Category-leak" }
}

function Assert-ReadOnly([string]$Engine, [string]$Category,
    [string]$InventoryPath = $inventoryFile, [string]$RulesPath = $rulesFile,
    [string]$TestPath = $fixtureFile, [string[]]$Expected = $instances,
    [string]$Job = 'sentineledr-operational', [string]$TargetScheme = 'http',
    [int]$Interval = 60, [int]$Timeout = 10, [int]$MissingFor = 120,
    [string]$Severity = 'critical', [int]$EvaluationInterval = 60) {
    $before = @(Get-Hashes $InventoryPath $RulesPath $TestPath)
    $result = Invoke-Validate $Engine $InventoryPath $RulesPath $TestPath $Expected $Job `
        $TargetScheme $Interval $Timeout $MissingFor $Severity $EvaluationInterval
    $after = @(Get-Hashes $InventoryPath $RulesPath $TestPath)
    for ($index = 0; $index -lt $before.Count; $index++) {
        if ($before[$index] -cne $after[$index]) { Fail "$Category-mutated" }
    }
    Assert-Unknown $result $Category
}

function Rewrite-Fixture([scriptblock]$Transform) {
    $text = [IO.File]::ReadAllText($fixtureFile, [Text.Encoding]::ASCII)
    $updated = & $Transform $text
    if ($updated -ceq $text) { Fail 'rewrite-noop' }
    [IO.File]::WriteAllText($fixtureFile, $updated, [Text.Encoding]::ASCII)
}

function Assert-DirectFailureCode([string]$Engine) {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine -NoProfile -File $validator `
            -InventoryFile 'relative.inventory.yml' -MissingRulesFile 'relative.missing.rules.yml' `
            -TestFile 'relative.missing.test.yml' -JobName sentineledr `
            -ExpectedInstance 'node.example.com:9100' -Scheme http `
            -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 `
            -MissingForSeconds 120 -MissingSeverity critical `
            -EvaluationIntervalSeconds 60 2>$null)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    if ($code -ne 3 -or ($output -join "`n") -cne
        'SENTINELEDR PROMETHEUS MISSING RULE TEST UNKNOWN - managed missing rule test unavailable or invalid') {
        Fail 'direct-failure-code'
    }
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
    if ($null -ne $command -and -not $engines.Contains($command.Source)) {
        $engines.Add($command.Source)
    }
}
if ($engines.Count -lt 1) { Fail 'engine-missing' }

try {
    foreach ($engine in $engines) {
        Assert-DirectFailureCode $engine
        Invoke-Inventory $engine
        Invoke-Rules $engine
        Invoke-Fixture $engine

        $before = @(Get-Hashes)
        $valid = Invoke-Validate $engine
        $after = @(Get-Hashes)
        $expectedOK = 'SENTINELEDR PROMETHEUS MISSING RULE TEST OK - ' +
            'job=sentineledr-operational; scheme=http; interval=60s; timeout=10s; ' +
            'instances=4; missing_for=120s; severity=critical; evaluation_interval=60s'
        if ($valid.Code -ne 0 -or $valid.Text -cne $expectedOK) { Fail 'valid' }
        for ($index = 0; $index -lt $before.Count; $index++) {
            if ($before[$index] -cne $after[$index]) { Fail 'valid-mutated' }
        }

        $alternate = @('[2001:db8::1]:9100', '127.0.0.1:9100',
            'node-b.example.com.:9100', 'NODE-A.EXAMPLE.COM:9100')
        $canonical = Invoke-Validate $engine $inventoryFile $rulesFile $fixtureFile $alternate
        if ($canonical.Code -ne 0 -or $canonical.Text -cne $expectedOK) { Fail 'canonical-input' }

        Assert-ReadOnly $engine 'job-mismatch' $inventoryFile $rulesFile $fixtureFile `
            $instances 'sentineledr-other'
        Assert-ReadOnly $engine 'scheme-mismatch' $inventoryFile $rulesFile $fixtureFile `
            $instances 'sentineledr-operational' 'https'
        Assert-ReadOnly $engine 'interval-mismatch' $inventoryFile $rulesFile $fixtureFile `
            $instances 'sentineledr-operational' 'http' 61
        Assert-ReadOnly $engine 'timeout-mismatch' $inventoryFile $rulesFile $fixtureFile `
            $instances 'sentineledr-operational' 'http' 60 11
        Assert-ReadOnly $engine 'instance-delete' $inventoryFile $rulesFile $fixtureFile `
            @($instances[0..2])
        Assert-ReadOnly $engine 'missing-for-mismatch' $inventoryFile $rulesFile $fixtureFile `
            $instances 'sentineledr-operational' 'http' 60 10 121
        Assert-ReadOnly $engine 'severity-mismatch' $inventoryFile $rulesFile $fixtureFile `
            $instances 'sentineledr-operational' 'http' 60 10 120 'warning'
        Assert-ReadOnly $engine 'evaluation-mismatch' $inventoryFile $rulesFile $fixtureFile `
            $instances 'sentineledr-operational' 'http' 60 10 120 'critical' 61

        $mutations = @(
            @{ Name = 'rules-basename'; Edit = { param($text) $text.Replace(
                        "- 'sentineledr-operational.missing.rules.yml'", "- 'secret-sentinel.missing.rules.yml'") } },
            @{ Name = 'evaluation-interval'; Edit = { param($text) $text.Replace(
                        'evaluation_interval: 60s', 'evaluation_interval: 61s') } },
            @{ Name = 'test-name'; Edit = { param($text) $text.Replace(
                        'name: all expected targets missing pending firing recovery', 'name: secret-sentinel') } },
            @{ Name = 'series-instance'; Edit = { param($text) $text.Replace(
                        'instance="127.0.0.1:9100"', 'instance="127.0.0.2:9100"') } },
            @{ Name = 'series-values'; Edit = { param($text) $text.Replace(
                        "values: '_ _ _ 1'", "values: '_ _ 1 1'") } },
            @{ Name = 'pre-fire-time'; Edit = { param($text) $text.Replace(
                        '      - eval_time: 60s', '      - eval_time: 61s') } },
            @{ Name = 'fire-time'; Edit = { param($text) $text.Replace(
                        '      - eval_time: 120s', '      - eval_time: 121s') } },
            @{ Name = 'recovery-time'; Edit = { param($text) $text.Replace(
                        '      - eval_time: 180s', '      - eval_time: 181s') } },
            @{ Name = 'alert-label'; Edit = { param($text) $text.Replace(
                        "              instance: '127.0.0.1:9100'",
                        "              instance: '127.0.0.2:9100'") } },
            @{ Name = 'identity-label'; Edit = { param($text) $text.Replace(
                        "              sentineledr_expected_instance: '127.0.0.1:9100'",
                        "              sentineledr_expected_instance: '127.0.0.2:9100'") } },
            @{ Name = 'severity'; Edit = { param($text) $text.Replace(
                        '              severity: critical', '              severity: warning') } },
            @{ Name = 'annotation'; Edit = { param($text) $text.Replace(
                        '              summary: SentinelEDR operational scrape target is missing.',
                        '              summary: secret-sentinel') } },
            @{ Name = 'duplicate-key'; Edit = { param($text) $text.Replace(
                        'tests:', "tests:`ntests: &secret-sentinel") } }
        )
        foreach ($mutation in $mutations) {
            Invoke-Fixture $engine
            Rewrite-Fixture $mutation.Edit
            Assert-ReadOnly $engine $mutation.Name
        }

        Invoke-Fixture $engine
        $text = [IO.File]::ReadAllText($fixtureFile, [Text.Encoding]::ASCII).Replace("`n", "`r`n")
        [IO.File]::WriteAllText($fixtureFile, $text, [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'crlf'

        Invoke-Fixture $engine
        $text = [IO.File]::ReadAllText($fixtureFile, [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText($fixtureFile,
            $text.Replace('managed file', "manag$([char]0x00e9)d file"),
            [Text.UTF8Encoding]::new($false))
        Assert-ReadOnly $engine 'non-ascii'

        Invoke-Fixture $engine
        [IO.File]::AppendAllText($fixtureFile, "`n", [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'extra-newline'

        Invoke-Fixture $engine $yamlFixtureFile
        $validYaml = Invoke-Validate $engine $inventoryFile $rulesFile $yamlFixtureFile
        if ($validYaml.Code -ne 0) { Fail 'yaml-extension' }

        [IO.File]::WriteAllText($oversizedFile, ('x' * 65537), [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'oversized' $inventoryFile $rulesFile $oversizedFile

        [IO.File]::WriteAllText($foreignFile, "secret-sentinel`n", [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'foreign' $inventoryFile $rulesFile $foreignFile

        Invoke-Fixture $engine
        [IO.File]::Copy($fixtureFile, $badExtension, $true)
        Assert-ReadOnly $engine 'bad-extension' $inventoryFile $rulesFile $badExtension
        [IO.File]::Copy($fixtureFile, $otherFile, $true)
        $otherBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $otherFile).Hash
        Assert-Unknown (Invoke-Validate $engine $inventoryFile $rulesFile $otherFile) 'other-parent'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $otherFile).Hash -cne $otherBefore) {
            Fail 'other-parent-mutated'
        }
        Assert-Unknown (Invoke-Validate $engine $inventoryFile $rulesFile `
                'relative.missing.test.yml') 'relative-test'

        Invoke-Fixture $engine
        [IO.File]::AppendAllText($rulesFile, "secret: secret-sentinel`n", [Text.Encoding]::ASCII)
        $before = @(Get-Hashes)
        Assert-Unknown (Invoke-Validate $engine) 'rules-drift'
        $after = @(Get-Hashes)
        for ($index = 0; $index -lt $before.Count; $index++) {
            if ($before[$index] -cne $after[$index]) { Fail 'rules-drift-mutated' }
        }
        Invoke-Rules $engine

        Invoke-Fixture $engine
        [IO.File]::AppendAllText($inventoryFile, "secret: secret-sentinel`n", [Text.Encoding]::ASCII)
        $before = @(Get-Hashes)
        Assert-Unknown (Invoke-Validate $engine) 'inventory-drift'
        $after = @(Get-Hashes)
        for ($index = 0; $index -lt $before.Count; $index++) {
            if ($before[$index] -cne $after[$index]) { Fail 'inventory-drift-mutated' }
        }

        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.Name -match '\.(tmp|bak)$') { Fail 'temporary-residue' }
        }
    }

    Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULE_TEST_VALIDATION_CONTRACT_OK'
} finally {
    Remove-TestTree $otherRoot
    Remove-TestTree $testRoot
}
