[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus missing rule test contract failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-missing-test-$([Guid]::NewGuid().ToString('N'))"
$otherRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-missing-test-other-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
[void][IO.Directory]::CreateDirectory($otherRoot)
$inventoryFile = Join-Path $testRoot 'sentineledr-operational.inventory.yml'
$rulesFile = Join-Path $testRoot 'sentineledr-operational.missing.rules.yml'
$fixtureFile = Join-Path $testRoot 'sentineledr-operational.missing.test.yml'
$yamlFixtureFile = Join-Path $testRoot 'sentineledr-operational.missing.test.yaml'
$foreignFile = Join-Path $testRoot 'foreign.missing.test.yml'
$invalidManagedFile = Join-Path $testRoot 'invalid-managed.missing.test.yml'
$badExtension = Join-Path $testRoot 'sentineledr-operational.test.yml'
$otherFile = Join-Path $otherRoot 'sentineledr-operational.missing.test.yml'
$budgetFile = Join-Path $testRoot 'budget.missing.test.yml'
$unsafeRulesFile = Join-Path $testRoot 'unsafe secret.missing.rules.yml'
$inventoryGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusInventory.ps1'
$rulesGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusMissingRules.ps1'
$fixtureGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusMissingRulesTest.ps1'
$instances = @('NODE-B.EXAMPLE.COM:9100', 'node-a.example.com.:9100',
    '127.1:09100', '[2001:0db8:0:0:0:0:0:1]:9100')
$canonicalInstances = @('127.0.0.1:9100', '[2001:db8::1]:9100',
    'node-a.example.com:9100', 'node-b.example.com:9100')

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

function Invoke-Rules([string]$Engine, [int]$MissingFor = 120) {
    if (Test-Path -LiteralPath $rulesFile -PathType Leaf) { Remove-Item -LiteralPath $rulesFile -Force }
    $command = "& $(Quote-Literal $rulesGenerator) -InventoryFile $(Quote-Literal $inventoryFile) " +
        "-JobName sentineledr-operational -ExpectedInstance $(Get-ArrayLiteral $instances) " +
        "-Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 " +
        "-MissingForSeconds $MissingFor -MissingSeverity critical -OutputFile $(Quote-Literal $rulesFile)"
    $result = Invoke-Encoded $Engine $command
    if ($result.Code -ne 0 -or $result.Text -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULES_WRITTEN') { Fail 'rules-generate' }
}

function Invoke-Fixture([string]$Engine, [string[]]$Expected = $instances,
    [string]$RulesPath = $rulesFile, [string]$OutputPath = '', [string]$Job = 'sentineledr-operational',
    [string]$TargetScheme = 'http', [int]$Interval = 60, [int]$Timeout = 10,
    [int]$MissingFor = 120, [string]$Severity = 'critical', [int]$EvaluationInterval = 60,
    [string]$InventoryPath = $inventoryFile) {
    $command = "& $(Quote-Literal $fixtureGenerator) -InventoryFile $(Quote-Literal $InventoryPath) " +
        "-MissingRulesFile $(Quote-Literal $RulesPath) -JobName $(Quote-Literal $Job) " +
        "-ExpectedInstance $(Get-ArrayLiteral $Expected) -Scheme $(Quote-Literal $TargetScheme) " +
        "-ScrapeIntervalSeconds $Interval -ScrapeTimeoutSeconds $Timeout " +
        "-MissingForSeconds $MissingFor -MissingSeverity $(Quote-Literal $Severity) " +
        "-EvaluationIntervalSeconds $EvaluationInterval"
    if (-not [string]::IsNullOrEmpty($OutputPath)) {
        $command += " -OutputFile $(Quote-Literal $OutputPath)"
    }
    return Invoke-Encoded $Engine $command
}

function Assert-Failure($Result, [string]$Category) {
    if (($Result.Code -ne 1 -and $Result.Code -ne 4) -or
        -not [string]::IsNullOrEmpty($Result.Text)) { Fail $Category }
}

function Assert-FixtureText([string]$Text, [int]$EvaluationInterval = 60,
    [string]$Values = '_ _ _ 1', [int]$PreFire = 60, [int]$Fire = 120,
    [int]$Recovery = 180) {
    $required = @(
        '# SentinelEDR operational Prometheus per-instance missing rule tests v1 - managed file',
        "  - 'sentineledr-operational.missing.rules.yml'",
        "evaluation_interval: ${EvaluationInterval}s",
        '  - name: all expected targets missing pending firing recovery',
        "    interval: ${EvaluationInterval}s",
        "      - eval_time: ${PreFire}s",
        "      - eval_time: ${Fire}s",
        "      - eval_time: ${Recovery}s",
        '        alertname: SentinelEDROperationalTargetMissing',
        '              severity: critical',
        "              sentineledr_job: 'sentineledr-operational'",
        '              summary: SentinelEDR operational scrape target is missing.',
        '              description: An exact expected SentinelEDR operational scrape target has no up series.'
    )
    foreach ($value in $required) {
        if (-not $Text.Contains($value)) { Fail "required-$value" }
    }
    if ([regex]::Matches($Text, "(?m)^        values: '$([regex]::Escape($Values))'$").Count -ne 4 -or
        [regex]::Matches($Text, '(?m)^          - exp_labels:$').Count -ne 4 -or
        [regex]::Matches($Text, '(?m)^        exp_alerts: \[\]$').Count -ne 2 -or
        [regex]::Matches($Text, '(?m)^        alertname: SentinelEDROperationalTargetMissing$').Count -ne 3 -or
        [regex]::Matches($Text, '(?m)^              severity: critical$').Count -ne 4) {
        Fail 'fixture-counts'
    }
    foreach ($instance in $canonicalInstances) {
        $series = "      - series: 'up{job=`"sentineledr-operational`",instance=`"$instance`"}'"
        $instanceLabel = "              instance: '$instance'"
        $expectedLabel = "              sentineledr_expected_instance: '$instance'"
        if ([regex]::Matches($Text, [regex]::Escape($series)).Count -ne 1 -or
            [regex]::Matches($Text, [regex]::Escape($instanceLabel)).Count -ne 1 -or
            [regex]::Matches($Text, [regex]::Escape($expectedLabel)).Count -ne 1) {
            Fail "instance-$instance"
        }
    }
    if ($Text.Contains($testRoot) -or $Text.Contains($otherRoot) -or
        $Text.Contains('secret-sentinel') -or $Text -match "`r" -or
        $Text -notmatch '^[\x09\x0a\x20-\x7e]+$' -or
        [Text.Encoding]::ASCII.GetByteCount($Text) -gt 65536) { Fail 'safe-output' }
}

function Assert-ManagedFile([string]$Path, [int]$EvaluationInterval = 60,
    [string]$Values = '_ _ _ 1', [int]$PreFire = 60, [int]$Fire = 120,
    [int]$Recovery = 180) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -gt 65536 -or $bytes[$bytes.Length - 1] -ne 10 -or
        ($bytes.Length -gt 1 -and $bytes[$bytes.Length - 2] -eq 10)) { Fail 'managed-shape' }
    Assert-FixtureText ([Text.Encoding]::ASCII.GetString($bytes)) $EvaluationInterval $Values `
        $PreFire $Fire $Recovery
}

function Assert-NoMutation([string[]]$Before, [string]$Category) {
    $after = @(
        (Get-FileHash -Algorithm SHA256 -LiteralPath $inventoryFile).Hash,
        (Get-FileHash -Algorithm SHA256 -LiteralPath $rulesFile).Hash,
        (Get-FileHash -Algorithm SHA256 -LiteralPath $fixtureFile).Hash
    )
    for ($index = 0; $index -lt $Before.Count; $index++) {
        if ($Before[$index] -cne $after[$index]) { Fail "$Category-mutated" }
    }
}

function Get-ManagedHashes {
    return @(
        (Get-FileHash -Algorithm SHA256 -LiteralPath $inventoryFile).Hash,
        (Get-FileHash -Algorithm SHA256 -LiteralPath $rulesFile).Hash,
        (Get-FileHash -Algorithm SHA256 -LiteralPath $fixtureFile).Hash
    )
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
        Invoke-Inventory $engine
        Invoke-Rules $engine
        $preview = Invoke-Fixture $engine
        if ($preview.Code -ne 0) { Fail 'preview-code' }
        Assert-FixtureText $preview.Text
        if ($engine -ceq $engines[0]) {
            $python = Get-Command python.exe -ErrorAction SilentlyContinue
            if ($null -ne $python) {
                $yamlCheck = 'import sys,yaml; d=yaml.safe_load(sys.stdin.read()); ' +
                    'assert d["rule_files"] == ["sentineledr-operational.missing.rules.yml"]; ' +
                    'assert d["evaluation_interval"] == "60s"; assert len(d["tests"]) == 1; ' +
                    't=d["tests"][0]; assert len(t["input_series"]) == 4; ' +
                    'assert len(t["alert_rule_test"]) == 3; ' +
                    'assert len(t["alert_rule_test"][1]["exp_alerts"]) == 4; print("YAML_OK")'
                $parsed = @($preview.Text | & $python.Source -c $yamlCheck 2>$null)
                if ($LASTEXITCODE -ne 0 -or ($parsed -join "`n") -cne 'YAML_OK') {
                    Fail 'pyyaml-structure'
                }
            }
        }

        $alternate = @('[2001:db8::1]:9100', '127.0.0.1:9100',
            'node-b.example.com.:9100', 'NODE-A.EXAMPLE.COM:9100')
        $alternatePreview = Invoke-Fixture $engine $alternate
        if ($alternatePreview.Code -ne 0 -or $alternatePreview.Text -cne $preview.Text) {
            Fail 'canonical-input'
        }

        $written = Invoke-Fixture $engine $instances $rulesFile $fixtureFile
        if ($written.Code -ne 0 -or $written.Text -cne
            'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULE_TEST_WRITTEN') { Fail 'write-code' }
        Assert-ManagedFile $fixtureFile

        $rewritten = Invoke-Fixture $engine $instances $rulesFile $fixtureFile `
            'sentineledr-operational' 'http' 60 10 120 'critical' 30
        if ($rewritten.Code -ne 0) { Fail 'managed-rewrite' }
        Assert-ManagedFile $fixtureFile 30 '_ _ _ _ _ 1' 90 120 150

        $yamlWritten = Invoke-Fixture $engine $instances $rulesFile $yamlFixtureFile
        if ($yamlWritten.Code -ne 0) { Fail 'yaml-extension' }
        Assert-ManagedFile $yamlFixtureFile

        $before = @(Get-ManagedHashes)
        Assert-Failure (Invoke-Fixture $engine $instances $rulesFile $fixtureFile `
                'sentineledr-other') 'job-mismatch'
        Assert-NoMutation $before 'job-mismatch'
        Assert-Failure (Invoke-Fixture $engine $instances $rulesFile $fixtureFile `
                'sentineledr-operational' 'http' 60 10 121) 'missing-for-mismatch'
        Assert-NoMutation $before 'missing-for-mismatch'
        Assert-Failure (Invoke-Fixture $engine @($instances[0..2]) $rulesFile $fixtureFile) `
            'instance-delete'
        Assert-NoMutation $before 'instance-delete'

        [IO.File]::AppendAllText($inventoryFile, "secret: secret-sentinel`n", [Text.Encoding]::ASCII)
        $inventoryBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $inventoryFile).Hash
        $rulesBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $rulesFile).Hash
        $fixtureBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $fixtureFile).Hash
        Assert-Failure (Invoke-Fixture $engine $instances $rulesFile $fixtureFile) 'inventory-drift'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $inventoryFile).Hash -cne $inventoryBefore -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $rulesFile).Hash -cne $rulesBefore -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $fixtureFile).Hash -cne $fixtureBefore) {
            Fail 'inventory-drift-mutated'
        }
        Invoke-Inventory $engine
        Invoke-Rules $engine

        [IO.File]::AppendAllText($rulesFile, "secret: secret-sentinel`n", [Text.Encoding]::ASCII)
        $rulesBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $rulesFile).Hash
        $fixtureBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $fixtureFile).Hash
        Assert-Failure (Invoke-Fixture $engine $instances $rulesFile $fixtureFile) 'rules-drift'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $rulesFile).Hash -cne $rulesBefore -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $fixtureFile).Hash -cne $fixtureBefore) {
            Fail 'rules-drift-mutated'
        }
        Invoke-Rules $engine

        [IO.File]::WriteAllText($foreignFile, "secret-sentinel`n", [Text.Encoding]::ASCII)
        $foreignBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $foreignFile).Hash
        Assert-Failure (Invoke-Fixture $engine $instances $rulesFile $foreignFile) 'foreign'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $foreignFile).Hash -cne $foreignBefore) {
            Fail 'foreign-mutated'
        }

        $invalidText = '# SentinelEDR operational Prometheus per-instance missing rule tests v1 - managed file' +
            "`r`nsecret-sentinel`r`n"
        [IO.File]::WriteAllText($invalidManagedFile, $invalidText, [Text.Encoding]::ASCII)
        $invalidBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $invalidManagedFile).Hash
        Assert-Failure (Invoke-Fixture $engine $instances $rulesFile $invalidManagedFile) `
            'invalid-managed'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $invalidManagedFile).Hash -cne $invalidBefore) {
            Fail 'invalid-managed-mutated'
        }

        [IO.File]::Copy($rulesFile, $unsafeRulesFile, $true)
        Assert-Failure (Invoke-Fixture $engine $instances $unsafeRulesFile) 'unsafe-rules-basename'
        Assert-Failure (Invoke-Fixture $engine $instances $rulesFile 'relative.missing.test.yml') `
            'relative-output'
        Assert-Failure (Invoke-Fixture $engine $instances $rulesFile $badExtension) 'bad-extension'
        Assert-Failure (Invoke-Fixture $engine $instances $rulesFile $otherFile) 'other-parent'

        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.Name -match '\.(tmp|bak)$') { Fail 'temporary-residue' }
        }
    }

    Invoke-Inventory $engines[0]
    Invoke-Rules $engines[0] 604800
    Assert-Failure (Invoke-Fixture $engines[0] $instances $rulesFile $budgetFile `
            'sentineledr-operational' 'http' 60 10 604800 'critical' 1) 'sample-budget'
    if (Test-Path -LiteralPath $budgetFile) { Fail 'sample-budget-created' }

    Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULE_TEST_CONTRACT_OK'
} finally {
    Remove-TestTree $otherRoot
    Remove-TestTree $testRoot
}
