[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus deployment plan validation contract failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-plan-validation-$([Guid]::NewGuid().ToString('N'))"
$otherRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-plan-validation-other-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
[void][IO.Directory]::CreateDirectory($otherRoot)
$inventoryFile = Join-Path $testRoot 'sentineledr-operational.inventory.yml'
$scrapeFile = Join-Path $testRoot 'sentineledr-operational.scrape.yml'
$rulesFile = Join-Path $testRoot 'sentineledr-operational.rules.yml'
$rulesTestFile = Join-Path $testRoot 'sentineledr-operational.test.yml'
$missingRulesFile = Join-Path $testRoot 'sentineledr-operational.missing.rules.yml'
$missingTestFile = Join-Path $testRoot 'sentineledr-operational.missing.test.yml'
$manifestFile = Join-Path $testRoot 'sentineledr-operational.deployment.manifest.yml'
$planFile = Join-Path $testRoot 'sentineledr-operational.deployment.plan.yml'
$yamlPlanFile = Join-Path $testRoot 'sentineledr-operational.deployment.plan.yaml'
$otherPlanFile = Join-Path $otherRoot 'sentineledr-operational.deployment.plan.yml'
$badPlanFile = Join-Path $testRoot 'sentineledr-operational.plan.yml'
$rulesGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusRules.ps1'
$rulesTestGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusRulesTest.ps1'
$inventoryGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusInventory.ps1'
$scrapeGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusScrapeConfig.ps1'
$missingRulesGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusMissingRules.ps1'
$missingTestGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusMissingRulesTest.ps1'
$manifestGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusDeploymentManifest.ps1'
$planGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusDeploymentPlan.ps1'
$validator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusDeploymentPlan.ps1'
$instances = @('NODE-B.EXAMPLE.COM:9100', 'node-a.example.com.:9100',
    '127.1:09100', '[2001:0db8:0:0:0:0:0:1]:9100')
$expectedOK = 'SENTINELEDR PROMETHEUS DEPLOYMENT PLAN OK - ' +
    'job=sentineledr-operational; scheme=http; instances=4; artifacts=6; gates=9; completed=0; ' +
    'stale_after=300s; warning_for=120s; critical_for=60s; unknown_for=180s,warning; ' +
    'stale_for=120s,critical; rules_evaluation_interval=60s; scrape_interval=60s; ' +
    'scrape_timeout=10s; missing_for=120s,critical; missing_evaluation_interval=60s'
$expectedUnknown = 'SENTINELEDR PROMETHEUS DEPLOYMENT PLAN UNKNOWN - ' +
    'managed deployment plan unavailable or invalid'

function Quote-Literal([string]$Value) {
    return "'$($Value.Replace("'", "''"))'"
}

function Get-ArrayLiteral([string[]]$Values) {
    return "@($((@($Values | ForEach-Object { Quote-Literal $_ })) -join ','))"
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

function Invoke-Write([string]$Engine, [string]$Command, [string]$Expected,
    [string]$Category) {
    $result = Invoke-Encoded $Engine $Command
    if ($result.Code -ne 0 -or $result.Text -cne $Expected) { Fail $Category }
}

function Remove-ManagedFiles {
    foreach ($path in @($inventoryFile, $scrapeFile, $rulesFile, $rulesTestFile,
            $missingRulesFile, $missingTestFile, $manifestFile, $planFile, $yamlPlanFile)) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force }
    }
}

function New-AllSources([string]$Engine) {
    Remove-ManagedFiles
    Invoke-Write $Engine (
        "& $(Quote-Literal $rulesGenerator) -StaleAfterSeconds 300 " +
        '-WarningForSeconds 120 -CriticalForSeconds 60 -UnknownForSeconds 180 ' +
        '-StaleForSeconds 120 -UnknownSeverity warning -StaleSeverity critical ' +
        "-OutputFile $(Quote-Literal $rulesFile)") `
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULES_WRITTEN' 'rules-generate'
    Invoke-Write $Engine (
        "& $(Quote-Literal $rulesTestGenerator) -RulesFile $(Quote-Literal $rulesFile) " +
        '-StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 ' +
        '-UnknownForSeconds 180 -StaleForSeconds 120 -UnknownSeverity warning ' +
        '-StaleSeverity critical -EvaluationIntervalSeconds 60 ' +
        "-OutputFile $(Quote-Literal $rulesTestFile)") `
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULE_TEST_WRITTEN' 'rules-test-generate'
    Invoke-Write $Engine (
        "& $(Quote-Literal $inventoryGenerator) -JobName sentineledr-operational " +
        "-ExpectedInstance $(Get-ArrayLiteral $instances) -Scheme http " +
        '-ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 ' +
        "-OutputFile $(Quote-Literal $inventoryFile)") `
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_INVENTORY_WRITTEN' 'inventory-generate'
    Invoke-Write $Engine (
        "& $(Quote-Literal $scrapeGenerator) -InventoryFile $(Quote-Literal $inventoryFile) " +
        '-JobName sentineledr-operational ' +
        "-ExpectedInstance $(Get-ArrayLiteral $instances) -Scheme http " +
        '-ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 ' +
        "-OutputFile $(Quote-Literal $scrapeFile)") `
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_SCRAPE_CONFIG_WRITTEN' 'scrape-generate'
    Invoke-Write $Engine (
        "& $(Quote-Literal $missingRulesGenerator) -InventoryFile $(Quote-Literal $inventoryFile) " +
        '-JobName sentineledr-operational ' +
        "-ExpectedInstance $(Get-ArrayLiteral $instances) -Scheme http " +
        '-ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 ' +
        '-MissingForSeconds 120 -MissingSeverity critical ' +
        "-OutputFile $(Quote-Literal $missingRulesFile)") `
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULES_WRITTEN' 'missing-rules-generate'
    Invoke-Write $Engine (
        "& $(Quote-Literal $missingTestGenerator) -InventoryFile $(Quote-Literal $inventoryFile) " +
        "-MissingRulesFile $(Quote-Literal $missingRulesFile) " +
        '-JobName sentineledr-operational ' +
        "-ExpectedInstance $(Get-ArrayLiteral $instances) -Scheme http " +
        '-ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 ' +
        '-MissingForSeconds 120 -MissingSeverity critical -EvaluationIntervalSeconds 60 ' +
        "-OutputFile $(Quote-Literal $missingTestFile)") `
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULE_TEST_WRITTEN' 'missing-test-generate'
    Invoke-Write $Engine ((Get-ManifestCommand) + " -OutputFile $(Quote-Literal $manifestFile)") `
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_DEPLOYMENT_MANIFEST_WRITTEN' 'manifest-generate'
    Invoke-Write $Engine ((Get-PlanGeneratorCommand) + " -OutputFile $(Quote-Literal $planFile)") `
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_DEPLOYMENT_PLAN_WRITTEN' 'plan-generate'
}

function Get-ManifestCommand {
    return "& $(Quote-Literal $manifestGenerator) " +
        "-InventoryFile $(Quote-Literal $inventoryFile) -ScrapeConfigFile $(Quote-Literal $scrapeFile) " +
        "-RulesFile $(Quote-Literal $rulesFile) -RulesTestFile $(Quote-Literal $rulesTestFile) " +
        "-MissingRulesFile $(Quote-Literal $missingRulesFile) " +
        "-MissingRulesTestFile $(Quote-Literal $missingTestFile) " +
        '-StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 ' +
        '-UnknownForSeconds 180 -StaleForSeconds 120 -UnknownSeverity warning ' +
        '-StaleSeverity critical -RulesEvaluationIntervalSeconds 60 ' +
        "-JobName sentineledr-operational -ExpectedInstance $(Get-ArrayLiteral $instances) " +
        '-Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 ' +
        '-MissingForSeconds 120 -MissingSeverity critical -MissingEvaluationIntervalSeconds 60'
}

function Get-PlanGeneratorCommand {
    return "& $(Quote-Literal $planGenerator) -ManifestFile $(Quote-Literal $manifestFile) " +
        "-InventoryFile $(Quote-Literal $inventoryFile) -ScrapeConfigFile $(Quote-Literal $scrapeFile) " +
        "-RulesFile $(Quote-Literal $rulesFile) -RulesTestFile $(Quote-Literal $rulesTestFile) " +
        "-MissingRulesFile $(Quote-Literal $missingRulesFile) " +
        "-MissingRulesTestFile $(Quote-Literal $missingTestFile) " +
        '-StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 ' +
        '-UnknownForSeconds 180 -StaleForSeconds 120 -UnknownSeverity warning ' +
        '-StaleSeverity critical -RulesEvaluationIntervalSeconds 60 ' +
        "-JobName sentineledr-operational -ExpectedInstance $(Get-ArrayLiteral $instances) " +
        '-Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 ' +
        '-MissingForSeconds 120 -MissingSeverity critical -MissingEvaluationIntervalSeconds 60'
}

function Get-ValidationCommand(
    [string]$PlanPath = $planFile,
    [string]$ManifestPath = $manifestFile,
    [string]$ScrapePath = $scrapeFile,
    [string]$RulesPath = $rulesFile,
    [int]$StaleAfter = 300,
    [int]$ScrapeInterval = 60,
    [string]$MissingLevel = 'critical') {
    return "& $(Quote-Literal $validator) -PlanFile $(Quote-Literal $PlanPath) " +
        "-ManifestFile $(Quote-Literal $ManifestPath) " +
        "-InventoryFile $(Quote-Literal $inventoryFile) -ScrapeConfigFile $(Quote-Literal $ScrapePath) " +
        "-RulesFile $(Quote-Literal $RulesPath) -RulesTestFile $(Quote-Literal $rulesTestFile) " +
        "-MissingRulesFile $(Quote-Literal $missingRulesFile) " +
        "-MissingRulesTestFile $(Quote-Literal $missingTestFile) " +
        "-StaleAfterSeconds $StaleAfter -WarningForSeconds 120 -CriticalForSeconds 60 " +
        '-UnknownForSeconds 180 -StaleForSeconds 120 -UnknownSeverity warning ' +
        '-StaleSeverity critical -RulesEvaluationIntervalSeconds 60 ' +
        "-JobName sentineledr-operational -ExpectedInstance $(Get-ArrayLiteral $instances) " +
        "-Scheme http -ScrapeIntervalSeconds $ScrapeInterval -ScrapeTimeoutSeconds 10 " +
        "-MissingForSeconds 120 -MissingSeverity $MissingLevel " +
        '-MissingEvaluationIntervalSeconds 60'
}

function Get-ManagedPaths {
    return @($inventoryFile, $scrapeFile, $rulesFile, $rulesTestFile,
        $missingRulesFile, $missingTestFile, $manifestFile, $planFile)
}

function Get-ManagedFacts {
    $facts = [Collections.Generic.List[string]]::new()
    foreach ($path in @(Get-ManagedPaths)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Fail 'managed-file-missing' }
        $info = Get-Item -LiteralPath $path -Force
        $facts.Add("$($info.Length):$($info.LastWriteTimeUtc.Ticks):$((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash)")
    }
    return $facts.ToArray()
}

function Assert-SameFacts([string[]]$Before, [string[]]$After, [string]$Category) {
    if ($Before.Count -ne $After.Count) { Fail "$Category-count" }
    for ($index = 0; $index -lt $Before.Count; $index++) {
        if ($Before[$index] -cne $After[$index]) { Fail "$Category-mutated-$index" }
    }
}

function Assert-Validation([string]$Engine, [string]$Command, [int]$ExpectedCode,
    [string]$ExpectedText, [string]$Category) {
    $before = @(Get-ManagedFacts)
    $result = Invoke-Encoded $Engine $Command
    $after = @(Get-ManagedFacts)
    Assert-SameFacts $before $after $Category
    if (($ExpectedCode -eq 3 -and $result.Code -ne 1 -and $result.Code -ne 3) -or
        ($ExpectedCode -ne 3 -and $result.Code -ne $ExpectedCode)) {
        Fail "$Category-code-$($result.Code)"
    }
    if ($result.Text -cne $ExpectedText) { Fail "$Category-text" }
}

function Test-PlanMutation([string]$Engine, [string]$Category, [string]$Old,
    [string]$New) {
    $original = [IO.File]::ReadAllBytes($planFile)
    try {
        $text = [Text.Encoding]::ASCII.GetString($original)
        $mutated = $text.Replace($Old, $New)
        if ($mutated -ceq $text) { Fail "$Category-setup" }
        [IO.File]::WriteAllText($planFile, $mutated, [Text.Encoding]::ASCII)
        Assert-Validation $Engine (Get-ValidationCommand) 3 $expectedUnknown $Category
    } finally { [IO.File]::WriteAllBytes($planFile, $original) }
}

function Test-SourceDrift([string]$Engine, [string]$Path, [string]$Category) {
    $original = [IO.File]::ReadAllBytes($Path)
    try {
        $text = [Text.Encoding]::ASCII.GetString($original)
        [IO.File]::WriteAllText($Path, ($text + "# secret-sentinel`n"), [Text.Encoding]::ASCII)
        Assert-Validation $Engine (Get-ValidationCommand) 3 $expectedUnknown $Category
    } finally { [IO.File]::WriteAllBytes($Path, $original) }
}

function Assert-DirectFailureCode([string]$Engine) {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine -NoProfile -File $validator `
            -PlanFile relative.deployment.plan.yml -ManifestFile relative.deployment.manifest.yml `
            -InventoryFile relative.inventory.yml -ScrapeConfigFile relative.scrape.yml `
            -RulesFile relative.rules.yml -RulesTestFile relative.test.yml `
            -MissingRulesFile relative.missing.rules.yml `
            -MissingRulesTestFile relative.missing.test.yml `
            -StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 `
            -UnknownForSeconds 180 -StaleForSeconds 120 -UnknownSeverity warning `
            -StaleSeverity critical -RulesEvaluationIntervalSeconds 60 `
            -JobName sentineledr -ExpectedInstance node.example.com:9100 `
            -Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 `
            -MissingForSeconds 120 -MissingSeverity critical `
            -MissingEvaluationIntervalSeconds 60 2>$null)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    if ($code -ne 3 -or ($output -join "`n") -cne $expectedUnknown) { Fail 'direct-failure-code' }
}

function Remove-TestTree([string]$Path, [string]$Prefix) {
    $fullPath = [IO.Path]::GetFullPath($Path)
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    if (-not $fullPath.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -or
        -not ([IO.Path]::GetFileName($fullPath)).StartsWith($Prefix,
            [StringComparison]::Ordinal)) { Fail 'cleanup-boundary' }
    if (Test-Path -LiteralPath $fullPath -PathType Container) {
        Remove-Item -LiteralPath $fullPath -Recurse -Force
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
foreach ($required in @($rulesGenerator, $rulesTestGenerator, $inventoryGenerator,
        $scrapeGenerator, $missingRulesGenerator, $missingTestGenerator,
        $manifestGenerator, $planGenerator, $validator)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) { Fail 'script-missing' }
}

try {
    $validatorText = [IO.File]::ReadAllText($validator)
    foreach ($requiredText in @('Assert-BytesEqual $plan.Data $expected',
            'Assert-SameSnapshots $before $after', '$generatorTimeoutSeconds = 3300',
            "Exit-Check 'UNKNOWN' 'managed deployment plan unavailable or invalid' 3")) {
        if (-not $validatorText.Contains($requiredText, [StringComparison]::Ordinal)) {
            Fail 'source-boundary-missing'
        }
    }
    if ($validatorText -cmatch '(?m)^\s*\[string\]\$OutputFile\b' -or
        $validatorText -match '(?i)promtool|alertmanager|invoke-webrequest|invoke-restmethod|docker\s+compose|/-/reload') {
        Fail 'source-boundary-expanded'
    }

    New-AllSources $engines[0]
    for ($engineIndex = 0; $engineIndex -lt $engines.Count; $engineIndex++) {
        $engine = $engines[$engineIndex]
        Assert-DirectFailureCode $engine
        $selectedPlan = if ($engineIndex -eq 0) { $planFile } else { $yamlPlanFile }
        if ($selectedPlan -ceq $yamlPlanFile) { [IO.File]::Copy($planFile, $yamlPlanFile, $true) }
        $beforeSelected = (Get-FileHash -Algorithm SHA256 -LiteralPath $selectedPlan).Hash
        $result = Invoke-Encoded $engine (Get-ValidationCommand -PlanPath $selectedPlan)
        if ($result.Code -ne 0 -or $result.Text -cne $expectedOK -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $selectedPlan).Hash -cne $beforeSelected) {
            Fail 'valid'
        }

        Assert-Validation $engine (Get-ValidationCommand -StaleAfter 301) 3 $expectedUnknown `
            'generic-policy-mismatch'
        if ($engineIndex -eq 0) {
            Assert-Validation $engine (Get-ValidationCommand -ScrapeInterval 61) 3 $expectedUnknown `
                'scrape-policy-mismatch'
            Assert-Validation $engine (Get-ValidationCommand -MissingLevel warning) 3 $expectedUnknown `
                'missing-policy-mismatch'

            Test-PlanMutation $engine 'sentinel-mutation' 'offline human deployment plan v1' `
                'offline human deployment plan v2'
            Test-PlanMutation $engine 'authorization-mutation' 'deployment_authorized: false' `
                'deployment_authorized: true '
            Test-PlanMutation $engine 'source-mutation' '  sha256: ' '  sha257: '
            Test-PlanMutation $engine 'gate-count-mutation' 'gates_total: 9' 'gates_total: 8'
            Test-PlanMutation $engine 'gate-state-mutation' '    state: not-performed' `
                '    state: performed    '
            Test-SourceDrift $engine $manifestFile 'manifest-drift'
            Test-SourceDrift $engine $rulesFile 'rules-drift'

            Assert-Validation $engine (Get-ValidationCommand -PlanPath 'relative.deployment.plan.yml') `
                3 $expectedUnknown 'relative-plan'
            Assert-Validation $engine (Get-ValidationCommand -PlanPath $badPlanFile) `
                3 $expectedUnknown 'bad-plan-extension'
            [IO.File]::Copy($planFile, $otherPlanFile, $true)
            Assert-Validation $engine (Get-ValidationCommand -PlanPath $otherPlanFile) `
                3 $expectedUnknown 'other-plan-parent'
            Assert-Validation $engine (Get-ValidationCommand -ManifestPath $planFile) `
                3 $expectedUnknown 'duplicate-input'

            $original = [IO.File]::ReadAllBytes($planFile)
            try {
                $text = [Text.Encoding]::ASCII.GetString($original).Replace("`n", "`r`n")
                [IO.File]::WriteAllText($planFile, $text, [Text.Encoding]::ASCII)
                Assert-Validation $engine (Get-ValidationCommand) 3 $expectedUnknown 'crlf-plan'
                [IO.File]::WriteAllBytes($planFile, $original + [byte[]]@(10))
                Assert-Validation $engine (Get-ValidationCommand) 3 $expectedUnknown 'extra-lf-plan'
                $oversized = [byte[]]::new(65537)
                for ($index = 0; $index -lt $oversized.Length - 1; $index++) { $oversized[$index] = 65 }
                $oversized[$oversized.Length - 1] = 10
                [IO.File]::WriteAllBytes($planFile, $oversized)
                Assert-Validation $engine (Get-ValidationCommand) 3 $expectedUnknown 'oversized-plan'
            } finally { [IO.File]::WriteAllBytes($planFile, $original) }
        }
    }
    Write-Output 'SENTINELEDR PROMETHEUS DEPLOYMENT PLAN VALIDATION CONTRACT OK'
} finally {
    Remove-TestTree $testRoot 'sedr-prom-plan-validation-'
    Remove-TestTree $otherRoot 'sedr-prom-plan-validation-other-'
}
