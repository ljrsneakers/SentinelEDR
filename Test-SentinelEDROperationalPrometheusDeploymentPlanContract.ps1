[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus deployment plan contract failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-plan-$([Guid]::NewGuid().ToString('N'))"
$otherRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-plan-other-$([Guid]::NewGuid().ToString('N'))"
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
$foreignPlanFile = Join-Path $testRoot 'foreign.deployment.plan.yml'
$badPlanFile = Join-Path $testRoot 'sentineledr-operational.plan.yml'
$otherPlanFile = Join-Path $otherRoot 'sentineledr-operational.deployment.plan.yml'
$badScrapeFile = Join-Path $testRoot 'sentineledr-operational.scrape.txt'
$rulesGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusRules.ps1'
$rulesTestGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusRulesTest.ps1'
$inventoryGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusInventory.ps1'
$scrapeGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusScrapeConfig.ps1'
$missingRulesGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusMissingRules.ps1'
$missingTestGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusMissingRulesTest.ps1'
$manifestGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusDeploymentManifest.ps1'
$planGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusDeploymentPlan.ps1'
$instances = @('NODE-B.EXAMPLE.COM:9100', 'node-a.example.com.:9100',
    '127.1:09100', '[2001:0db8:0:0:0:0:0:1]:9100')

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
}

function Get-ManifestCommand {
    return "& $(Quote-Literal $manifestGenerator) " +
        "-InventoryFile $(Quote-Literal $inventoryFile) " +
        "-ScrapeConfigFile $(Quote-Literal $scrapeFile) " +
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

function Get-PlanCommand(
    [string]$OutputPath = '',
    [string]$ManifestPath = $manifestFile,
    [string]$InventoryPath = $inventoryFile,
    [string]$ScrapePath = $scrapeFile,
    [string]$RulesPath = $rulesFile,
    [int]$StaleAfter = 300,
    [int]$ScrapeInterval = 60,
    [string]$MissingLevel = 'critical') {
    $command = "& $(Quote-Literal $planGenerator) " +
        "-ManifestFile $(Quote-Literal $ManifestPath) " +
        "-InventoryFile $(Quote-Literal $InventoryPath) " +
        "-ScrapeConfigFile $(Quote-Literal $ScrapePath) " +
        "-RulesFile $(Quote-Literal $RulesPath) " +
        "-RulesTestFile $(Quote-Literal $rulesTestFile) " +
        "-MissingRulesFile $(Quote-Literal $missingRulesFile) " +
        "-MissingRulesTestFile $(Quote-Literal $missingTestFile) " +
        "-StaleAfterSeconds $StaleAfter -WarningForSeconds 120 -CriticalForSeconds 60 " +
        '-UnknownForSeconds 180 -StaleForSeconds 120 -UnknownSeverity warning ' +
        '-StaleSeverity critical -RulesEvaluationIntervalSeconds 60 ' +
        "-JobName sentineledr-operational -ExpectedInstance $(Get-ArrayLiteral $instances) " +
        "-Scheme http -ScrapeIntervalSeconds $ScrapeInterval -ScrapeTimeoutSeconds 10 " +
        "-MissingForSeconds 120 -MissingSeverity $MissingLevel " +
        '-MissingEvaluationIntervalSeconds 60'
    if (-not [string]::IsNullOrEmpty($OutputPath)) {
        $command += " -OutputFile $(Quote-Literal $OutputPath)"
    }
    return $command
}

function Get-SourcePaths {
    return @($inventoryFile, $scrapeFile, $rulesFile, $rulesTestFile,
        $missingRulesFile, $missingTestFile, $manifestFile)
}

function Get-AllHashes([string]$OutputPath = $planFile) {
    $hashes = [Collections.Generic.List[string]]::new()
    foreach ($path in @(Get-SourcePaths)) {
        $hashes.Add((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash)
    }
    if (Test-Path -LiteralPath $OutputPath -PathType Leaf) {
        $hashes.Add((Get-FileHash -Algorithm SHA256 -LiteralPath $OutputPath).Hash)
    }
    return $hashes.ToArray()
}

function Assert-Failure($Result, [string]$Category) {
    if (($Result.Code -ne 1 -and $Result.Code -ne 4) -or
        -not [string]::IsNullOrEmpty($Result.Text)) { Fail $Category }
}

function Assert-NoMutationFailure([string]$Engine, [string]$Command,
    [string]$Category, [string]$OutputPath = $planFile) {
    $before = @(Get-AllHashes $OutputPath)
    Assert-Failure (Invoke-Encoded $Engine $Command) $Category
    $after = @(Get-AllHashes $OutputPath)
    if ($before.Count -ne $after.Count) { Fail "$Category-count" }
    for ($index = 0; $index -lt $before.Count; $index++) {
        if ($before[$index] -cne $after[$index]) { Fail "$Category-mutated" }
    }
}

function Assert-Plan([string]$Text) {
    $manifestInfo = Get-Item -LiteralPath $manifestFile -Force
    $manifestHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $manifestFile).Hash.ToLowerInvariant()
    $expected = @(
        '# SentinelEDR operational Prometheus offline human deployment plan v1 - managed file',
        '# Human-gated handoff only; this file does not authorize or apply a deployment.',
        '# Paths, commands, credentials, operator identities, timestamps, and runtime results are omitted.',
        'schema: sentineledr-operational-prometheus-offline-deployment-plan/v1',
        'plan_stage: pre-deployment',
        'execution_mode: human-only',
        'deployment_authorized: false',
        'runtime_applied: false',
        'approval_record_present: false',
        'source_manifest:',
        "  file: '$([IO.Path]::GetFileName($manifestFile))'",
        "  bytes: $($manifestInfo.Length)",
        "  sha256: $manifestHash",
        'gates_total: 9',
        'gates_completed: 0',
        'gates:',
        '  - id: manifest_revalidation', '    state: not-performed',
        '  - id: trusted_promtool_verification', '    state: not-performed',
        '  - id: offline_rules_validation', '    state: not-performed',
        '  - id: backup_and_rollback_readiness', '    state: not-performed',
        '  - id: explicit_human_approval', '    state: not-performed',
        '  - id: manual_config_merge', '    state: not-performed',
        '  - id: manual_reload', '    state: not-performed',
        '  - id: post_deploy_runtime_verification', '    state: not-performed',
        '  - id: rollback_if_needed', '    state: not-performed'
    ) -join "`n"
    if ($Text -cne $expected) { Fail 'plan-exact' }
    if ($Text.Contains($testRoot, [StringComparison]::OrdinalIgnoreCase) -or
        $Text -match 'secret-sentinel|127\.0\.0\.1|2001:db8|node-a\.example|node-b\.example' -or
        $Text -match '(?im)^\s*(actor|approved_by|timestamp|signature|service|command|endpoint|credential|token|password):' -or
        $Text -match '(?i)prometheus\.ya?ml|/-/reload|systemctl|docker\s+compose|invoke-webrequest|curl\s') {
        Fail 'plan-sensitive-or-runtime'
    }
    if ($Text -match "`r" -or $Text -notmatch '^[\x09\x0a\x20-\x7e]+$' -or
        [Text.Encoding]::ASCII.GetByteCount($Text) -gt 65536) { Fail 'plan-encoding' }
}

function Assert-ManagedPlan([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Fail 'plan-missing' }
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -gt 65536 -or $bytes[$bytes.Length - 1] -ne 10 -or
        ($bytes.Length -gt 1 -and $bytes[$bytes.Length - 2] -eq 10)) { Fail 'plan-shape' }
    Assert-Plan ([Text.Encoding]::ASCII.GetString($bytes).TrimEnd("`n"))
}

function Test-SourceDrift([string]$Engine, [string]$Path, [string]$Category) {
    $original = [IO.File]::ReadAllBytes($Path)
    try {
        [IO.File]::WriteAllText($Path,
            ([Text.Encoding]::ASCII.GetString($original) + "# secret-sentinel`n"),
            [Text.Encoding]::ASCII)
        Assert-NoMutationFailure $Engine (Get-PlanCommand -OutputPath $planFile) $Category
    } finally { [IO.File]::WriteAllBytes($Path, $original) }
}

function Assert-DirectFailureCode([string]$Engine) {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine -NoProfile -File $planGenerator `
            -ManifestFile relative.deployment.manifest.yml `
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
    if ($code -ne 4 -or $output.Count -ne 0) { Fail 'direct-failure-code' }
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
$python = Get-Command python -ErrorAction SilentlyContinue
if ($null -eq $python) { Fail 'python-missing' }
$firstPreview = ''
$yamlChecked = $false

try {
    for ($engineIndex = 0; $engineIndex -lt $engines.Count; $engineIndex++) {
        $engine = $engines[$engineIndex]
        Assert-DirectFailureCode $engine
        New-AllSources $engine

        $preview = Invoke-Encoded $engine (Get-PlanCommand)
        if ($preview.Code -ne 0) { Fail 'preview-code' }
        Assert-Plan $preview.Text
        if ($engineIndex -eq 0) { $firstPreview = $preview.Text }
        elseif ($preview.Text -cne $firstPreview) { Fail 'cross-engine-deterministic' }

        $outputPath = if ($engineIndex -eq 0) { $planFile } else { $yamlPlanFile }
        $written = Invoke-Encoded $engine (Get-PlanCommand -OutputPath $outputPath)
        if ($written.Code -ne 0 -or $written.Text -cne
            'SENTINELEDR_OPERATIONAL_PROMETHEUS_DEPLOYMENT_PLAN_WRITTEN') { Fail 'write' }
        Assert-ManagedPlan $outputPath

        if (-not $yamlChecked) {
            $pythonCode = @'
import pathlib
import sys
import yaml

document = yaml.safe_load(pathlib.Path(sys.argv[1]).read_text(encoding="ascii"))
assert document["schema"] == "sentineledr-operational-prometheus-offline-deployment-plan/v1"
assert document["plan_stage"] == "pre-deployment"
assert document["execution_mode"] == "human-only"
assert document["deployment_authorized"] is False
assert document["runtime_applied"] is False
assert document["approval_record_present"] is False
assert document["gates_total"] == 9
assert document["gates_completed"] == 0
assert all(gate["state"] == "not-performed" for gate in document["gates"])
assert len(document["gates"]) == 9
'@
            $pythonOutput = @(& $python.Source -c $pythonCode $outputPath 2>$null)
            if ($LASTEXITCODE -ne 0 -or $pythonOutput.Count -ne 0) { Fail 'pyyaml' }
            $yamlChecked = $true
        }

        Assert-NoMutationFailure $engine (Get-PlanCommand -OutputPath $outputPath -StaleAfter 301) `
            'generic-policy-mismatch' $outputPath
        if ($engineIndex -eq 0) {
            Assert-NoMutationFailure $engine (Get-PlanCommand -OutputPath $planFile -ScrapeInterval 61) `
                'scrape-policy-mismatch'
            Assert-NoMutationFailure $engine (Get-PlanCommand -OutputPath $planFile -MissingLevel warning) `
                'missing-policy-mismatch'
            Test-SourceDrift $engine $manifestFile 'manifest-drift'
            Test-SourceDrift $engine $rulesFile 'rules-drift'

            [IO.File]::Copy($scrapeFile, $badScrapeFile, $true)
            Assert-NoMutationFailure $engine (Get-PlanCommand -OutputPath $planFile `
                    -ScrapePath $badScrapeFile) 'bad-source-extension'
            Assert-NoMutationFailure $engine (Get-PlanCommand -OutputPath $planFile `
                    -ScrapePath $inventoryFile) 'duplicate-source-path'
            Assert-NoMutationFailure $engine (Get-PlanCommand -OutputPath 'relative.deployment.plan.yml') `
                'relative-output'
            Assert-NoMutationFailure $engine (Get-PlanCommand -OutputPath $badPlanFile) `
                'bad-output-extension'
            Assert-NoMutationFailure $engine (Get-PlanCommand -OutputPath $otherPlanFile) `
                'other-output-parent'

            [IO.File]::WriteAllText($foreignPlanFile, "do-not-overwrite secret-sentinel`n",
                [Text.Encoding]::ASCII)
            $foreignBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $foreignPlanFile).Hash
            Assert-Failure (Invoke-Encoded $engine (Get-PlanCommand -OutputPath $foreignPlanFile)) `
                'foreign-output'
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath $foreignPlanFile).Hash -cne $foreignBefore) {
                Fail 'foreign-output-mutated'
            }

            $planBytes = [IO.File]::ReadAllBytes($planFile)
            try {
                $crlf = ([Text.Encoding]::ASCII.GetString($planBytes)).Replace("`n", "`r`n")
                [IO.File]::WriteAllText($planFile, $crlf, [Text.Encoding]::ASCII)
                $crlfBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $planFile).Hash
                Assert-Failure (Invoke-Encoded $engine (Get-PlanCommand -OutputPath $planFile)) `
                    'crlf-managed-output'
                if ((Get-FileHash -Algorithm SHA256 -LiteralPath $planFile).Hash -cne $crlfBefore) {
                    Fail 'crlf-managed-output-mutated'
                }
            } finally { [IO.File]::WriteAllBytes($planFile, $planBytes) }

            $jobs = [Collections.Generic.List[object]]::new()
            try {
                $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes(
                        (Get-PlanCommand -OutputPath $planFile)))
                for ($index = 0; $index -lt 2; $index++) {
                    $jobs.Add((Start-Job -ScriptBlock {
                                param($PowerShellEngine, $EncodedCommand)
                                & $PowerShellEngine -NoProfile -OutputFormat Text `
                                    -EncodedCommand $EncodedCommand 2>$null
                                exit $LASTEXITCODE
                            } -ArgumentList $engine, $encoded))
                }
                $completed = Wait-Job -Job $jobs.ToArray() -Timeout 1500
                if (@($completed).Count -ne 2) { Fail 'concurrency-timeout' }
                foreach ($job in $jobs) {
                    $jobOutput = @((Receive-Job -Job $job -ErrorAction SilentlyContinue 2>$null))
                    if ($job.State -ne 'Completed' -or ($jobOutput -join "`n") -cne
                        'SENTINELEDR_OPERATIONAL_PROMETHEUS_DEPLOYMENT_PLAN_WRITTEN') {
                        Fail 'concurrency-result'
                    }
                }
                Assert-ManagedPlan $planFile
            } finally {
                foreach ($job in $jobs) {
                    if ($job.State -eq 'Running' -or $job.State -eq 'NotStarted') {
                        Stop-Job -Job $job -ErrorAction SilentlyContinue
                    }
                    Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
    Write-Output 'SENTINELEDR PROMETHEUS DEPLOYMENT PLAN CONTRACT OK'
} finally {
    Remove-TestTree $testRoot 'sedr-prom-plan-'
    Remove-TestTree $otherRoot 'sedr-prom-plan-other-'
}
