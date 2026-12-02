[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus deployment manifest contract failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-deployment-$([Guid]::NewGuid().ToString('N'))"
$otherRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-deployment-other-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
[void][IO.Directory]::CreateDirectory($otherRoot)
$inventoryFile = Join-Path $testRoot 'sentineledr-operational.inventory.yml'
$scrapeFile = Join-Path $testRoot 'sentineledr-operational.scrape.yml'
$rulesFile = Join-Path $testRoot 'sentineledr-operational.rules.yml'
$rulesTestFile = Join-Path $testRoot 'sentineledr-operational.test.yml'
$missingRulesFile = Join-Path $testRoot 'sentineledr-operational.missing.rules.yml'
$missingTestFile = Join-Path $testRoot 'sentineledr-operational.missing.test.yml'
$manifestFile = Join-Path $testRoot 'sentineledr-operational.deployment.manifest.yml'
$yamlManifestFile = Join-Path $testRoot 'sentineledr-operational.deployment.manifest.yaml'
$foreignFile = Join-Path $testRoot 'foreign.deployment.manifest.yml'
$invalidManagedFile = Join-Path $testRoot 'invalid.deployment.manifest.yml'
$badOutputExtension = Join-Path $testRoot 'sentineledr-operational.manifest.yml'
$otherOutputFile = Join-Path $otherRoot 'sentineledr-operational.deployment.manifest.yml'
$otherScrapeFile = Join-Path $otherRoot 'sentineledr-operational.scrape.yml'
$badScrapeFile = Join-Path $testRoot 'sentineledr-operational.scrape.txt'
$rulesGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusRules.ps1'
$rulesTestGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusRulesTest.ps1'
$inventoryGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusInventory.ps1'
$scrapeGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusScrapeConfig.ps1'
$missingRulesGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusMissingRules.ps1'
$missingTestGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusMissingRulesTest.ps1'
$manifestGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusDeploymentManifest.ps1'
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

function Invoke-Write([string]$Engine, [string]$Command, [string]$Expected,
    [string]$Category) {
    $result = Invoke-Encoded $Engine $Command
    if ($result.Code -ne 0 -or $result.Text -cne $Expected) { Fail $Category }
}

function Remove-ManagedInputs {
    foreach ($path in @($inventoryFile, $scrapeFile, $rulesFile, $rulesTestFile,
            $missingRulesFile, $missingTestFile, $manifestFile, $yamlManifestFile)) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force }
    }
}

function New-AllArtifacts([string]$Engine) {
    Remove-ManagedInputs
    Invoke-Write $Engine (
        "& $(Quote-Literal $rulesGenerator) -StaleAfterSeconds 300 " +
        "-WarningForSeconds 120 -CriticalForSeconds 60 -UnknownForSeconds 180 " +
        "-StaleForSeconds 120 -UnknownSeverity warning -StaleSeverity critical " +
        "-OutputFile $(Quote-Literal $rulesFile)") `
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULES_WRITTEN' 'rules-generate'
    Invoke-Write $Engine (
        "& $(Quote-Literal $rulesTestGenerator) -RulesFile $(Quote-Literal $rulesFile) " +
        "-StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 " +
        "-UnknownForSeconds 180 -StaleForSeconds 120 -UnknownSeverity warning " +
        "-StaleSeverity critical -EvaluationIntervalSeconds 60 " +
        "-OutputFile $(Quote-Literal $rulesTestFile)") `
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULE_TEST_WRITTEN' 'rules-test-generate'
    Invoke-Write $Engine (
        "& $(Quote-Literal $inventoryGenerator) -JobName sentineledr-operational " +
        "-ExpectedInstance $(Get-ArrayLiteral $instances) -Scheme http " +
        "-ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 " +
        "-OutputFile $(Quote-Literal $inventoryFile)") `
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_INVENTORY_WRITTEN' 'inventory-generate'
    Invoke-Write $Engine (
        "& $(Quote-Literal $scrapeGenerator) -InventoryFile $(Quote-Literal $inventoryFile) " +
        "-JobName sentineledr-operational -ExpectedInstance $(Get-ArrayLiteral $instances) " +
        "-Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 " +
        "-OutputFile $(Quote-Literal $scrapeFile)") `
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_SCRAPE_CONFIG_WRITTEN' 'scrape-generate'
    Invoke-Write $Engine (
        "& $(Quote-Literal $missingRulesGenerator) -InventoryFile $(Quote-Literal $inventoryFile) " +
        "-JobName sentineledr-operational -ExpectedInstance $(Get-ArrayLiteral $instances) " +
        "-Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 " +
        "-MissingForSeconds 120 -MissingSeverity critical " +
        "-OutputFile $(Quote-Literal $missingRulesFile)") `
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULES_WRITTEN' 'missing-rules-generate'
    Invoke-Write $Engine (
        "& $(Quote-Literal $missingTestGenerator) -InventoryFile $(Quote-Literal $inventoryFile) " +
        "-MissingRulesFile $(Quote-Literal $missingRulesFile) " +
        "-JobName sentineledr-operational -ExpectedInstance $(Get-ArrayLiteral $instances) " +
        "-Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 " +
        "-MissingForSeconds 120 -MissingSeverity critical -EvaluationIntervalSeconds 60 " +
        "-OutputFile $(Quote-Literal $missingTestFile)") `
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULE_TEST_WRITTEN' 'missing-test-generate'
}

function Get-ManifestCommand(
    [string]$OutputPath = '',
    [string]$InventoryPath = $inventoryFile,
    [string]$ScrapePath = $scrapeFile,
    [string]$RulesPath = $rulesFile,
    [string]$RulesTestPath = $rulesTestFile,
    [string]$MissingRulesPath = $missingRulesFile,
    [string]$MissingTestPath = $missingTestFile,
    [int]$StaleAfter = 300,
    [int]$WarningFor = 120,
    [int]$CriticalFor = 60,
    [int]$UnknownFor = 180,
    [int]$StaleFor = 120,
    [string]$UnknownLevel = 'warning',
    [string]$StaleLevel = 'critical',
    [int]$RulesEvaluation = 60,
    [string]$Job = 'sentineledr-operational',
    [string[]]$Expected = $instances,
    [string]$TargetScheme = 'http',
    [int]$ScrapeInterval = 60,
    [int]$ScrapeTimeout = 10,
    [int]$MissingFor = 120,
    [string]$MissingLevel = 'critical',
    [int]$MissingEvaluation = 60) {
    $command = "& $(Quote-Literal $manifestGenerator) " +
        "-InventoryFile $(Quote-Literal $InventoryPath) " +
        "-ScrapeConfigFile $(Quote-Literal $ScrapePath) " +
        "-RulesFile $(Quote-Literal $RulesPath) -RulesTestFile $(Quote-Literal $RulesTestPath) " +
        "-MissingRulesFile $(Quote-Literal $MissingRulesPath) " +
        "-MissingRulesTestFile $(Quote-Literal $MissingTestPath) " +
        "-StaleAfterSeconds $StaleAfter -WarningForSeconds $WarningFor " +
        "-CriticalForSeconds $CriticalFor -UnknownForSeconds $UnknownFor " +
        "-StaleForSeconds $StaleFor -UnknownSeverity $(Quote-Literal $UnknownLevel) " +
        "-StaleSeverity $(Quote-Literal $StaleLevel) " +
        "-RulesEvaluationIntervalSeconds $RulesEvaluation " +
        "-JobName $(Quote-Literal $Job) -ExpectedInstance $(Get-ArrayLiteral $Expected) " +
        "-Scheme $(Quote-Literal $TargetScheme) -ScrapeIntervalSeconds $ScrapeInterval " +
        "-ScrapeTimeoutSeconds $ScrapeTimeout -MissingForSeconds $MissingFor " +
        "-MissingSeverity $(Quote-Literal $MissingLevel) " +
        "-MissingEvaluationIntervalSeconds $MissingEvaluation"
    if (-not [string]::IsNullOrEmpty($OutputPath)) {
        $command += " -OutputFile $(Quote-Literal $OutputPath)"
    }
    return $command
}

function Invoke-Manifest([string]$Engine, [string]$Command) {
    return Invoke-Encoded $Engine $Command
}

function Assert-Failure($Result, [string]$Category) {
    if (($Result.Code -ne 1 -and $Result.Code -ne 4) -or
        -not [string]::IsNullOrEmpty($Result.Text)) { Fail $Category }
}

function Get-InputPaths {
    return @($inventoryFile, $scrapeFile, $rulesFile, $rulesTestFile,
        $missingRulesFile, $missingTestFile)
}

function Get-AllHashes([string]$OutputPath = $manifestFile) {
    $hashes = [Collections.Generic.List[string]]::new()
    foreach ($path in @(Get-InputPaths)) {
        $hashes.Add((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash)
    }
    if (Test-Path -LiteralPath $OutputPath -PathType Leaf) {
        $hashes.Add((Get-FileHash -Algorithm SHA256 -LiteralPath $OutputPath).Hash)
    }
    return $hashes.ToArray()
}

function Assert-NoMutationFailure([string]$Engine, [string]$Command,
    [string]$Category, [string]$OutputPath = $manifestFile) {
    $before = @(Get-AllHashes $OutputPath)
    Assert-Failure (Invoke-Manifest $Engine $Command) $Category
    $after = @(Get-AllHashes $OutputPath)
    if ($before.Count -ne $after.Count) { Fail "$Category-file-count" }
    for ($index = 0; $index -lt $before.Count; $index++) {
        if ($before[$index] -cne $after[$index]) { Fail "$Category-mutated" }
    }
}

function Assert-Manifest([string]$Text) {
    $expectedPrefix = @(
        '# SentinelEDR operational Prometheus offline deployment manifest v1 - managed file',
        '# Offline candidate only; this file does not authorize or apply a deployment.',
        '# Absolute paths, target identities, credentials, timestamps, and runtime actions are omitted.',
        'schema: sentineledr-operational-prometheus-offline-deployment/v1',
        'deployment_authorized: false',
        'runtime_applied: false',
        'policy:',
        "  job_name: 'sentineledr-operational'",
        '  instance_count: 4',
        '  scheme: http',
        '  metrics_path: /metrics',
        '  scrape_interval: 60s',
        '  scrape_timeout: 10s',
        '  stale_after: 300s',
        '  warning_for: 120s',
        '  critical_for: 60s',
        '  unknown_for: 180s',
        '  unknown_severity: warning',
        '  stale_for: 120s',
        '  stale_severity: critical',
        '  rules_evaluation_interval: 60s',
        '  missing_for: 120s',
        '  missing_severity: critical',
        '  missing_evaluation_interval: 60s',
        'artifacts:'
    ) -join "`n"
    if (-not $Text.StartsWith($expectedPrefix + "`n", [StringComparison]::Ordinal)) {
        Fail 'manifest-prefix'
    }
    $roles = @('inventory', 'scrape_config', 'rules', 'rules_test',
        'missing_rules', 'missing_rules_test')
    $purposes = @('authority', 'deployable-candidate', 'deployable-candidate',
        'validation-only', 'deployable-candidate', 'validation-only')
    $paths = @(Get-InputPaths)
    $lines = @($Text -split "`n")
    $roleLines = @($lines | Where-Object { $_ -cmatch '^  - role: ([a-z_]+)$' })
    if ($roleLines.Count -ne 6) { Fail 'role-count' }
    for ($index = 0; $index -lt 6; $index++) {
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $paths[$index]).Hash.ToLowerInvariant()
        $length = (Get-Item -LiteralPath $paths[$index]).Length
        $leaf = [IO.Path]::GetFileName($paths[$index])
        $block = @(
            "  - role: $($roles[$index])",
            "    purpose: $($purposes[$index])",
            "    file: '$leaf'",
            "    bytes: $length",
            "    sha256: $hash"
        ) -join "`n"
        if (-not $Text.Contains($block, [StringComparison]::Ordinal)) {
            Fail "artifact-$($roles[$index])"
        }
    }
    if ($Text.Contains($testRoot, [StringComparison]::OrdinalIgnoreCase) -or
        $Text -match 'secret-sentinel|127\.0\.0\.1|2001:db8|node-a\.example|node-b\.example' -or
        $Text -match '(?im)^\s*(authorization|basic_auth|oauth2|tls_config|proxy_url|password|token|credentials):' -or
        $Text -match '(?i)(?:^|[/''"])[^/''"\r\n]*\.prom(?:$|[''"\s])|prometheus\.ya?ml|/-/reload') {
        Fail 'manifest-sensitive-or-runtime'
    }
    if ($Text -match "`r" -or $Text -notmatch '^[\x09\x0a\x20-\x7e]+$' -or
        [Text.Encoding]::ASCII.GetByteCount($Text) -gt 65536) { Fail 'manifest-encoding' }
}

function Assert-ManagedManifest([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Fail 'manifest-missing' }
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -gt 65536 -or $bytes[$bytes.Length - 1] -ne 10 -or
        ($bytes.Length -gt 1 -and $bytes[$bytes.Length - 2] -eq 10)) { Fail 'manifest-shape' }
    Assert-Manifest ([Text.Encoding]::ASCII.GetString($bytes))
}

function Test-ArtifactDrift([string]$Engine, [string]$Path, [string]$Category) {
    $original = [IO.File]::ReadAllBytes($Path)
    try {
        [IO.File]::WriteAllText($Path,
            ([Text.Encoding]::ASCII.GetString($original) + "secret-sentinel`n"),
            [Text.Encoding]::ASCII)
        Assert-NoMutationFailure $Engine (Get-ManifestCommand -OutputPath $manifestFile) $Category
    } finally {
        [IO.File]::WriteAllBytes($Path, $original)
    }
}

function Assert-DirectFailureCode([string]$Engine) {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine -NoProfile -File $manifestGenerator `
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
    if (-not (Test-Path -LiteralPath $fullPath -PathType Container)) { return }
    foreach ($artifact in @(Get-ChildItem -LiteralPath $fullPath -Force)) {
        if ($artifact.PSIsContainer) { Fail 'unexpected-test-directory' }
        Remove-Item -LiteralPath $artifact.FullName -Force
    }
    if (@(Get-ChildItem -LiteralPath $fullPath -Force).Count -eq 0) {
        Remove-Item -LiteralPath $fullPath -Force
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
$yamlChecked = $false

try {
    for ($engineIndex = 0; $engineIndex -lt $engines.Count; $engineIndex++) {
        $engine = $engines[$engineIndex]
        Assert-DirectFailureCode $engine
        New-AllArtifacts $engine

        $preview = Invoke-Manifest $engine (Get-ManifestCommand)
        if ($preview.Code -ne 0) { Fail 'preview-code' }
        Assert-Manifest $preview.Text

        $repeat = Invoke-Manifest $engine (Get-ManifestCommand)
        if ($repeat.Code -ne 0 -or $repeat.Text -cne $preview.Text) { Fail 'deterministic' }

        $written = Invoke-Manifest $engine (Get-ManifestCommand -OutputPath $manifestFile)
        if ($written.Code -ne 0 -or $written.Text -cne
            'SENTINELEDR_OPERATIONAL_PROMETHEUS_DEPLOYMENT_MANIFEST_WRITTEN') { Fail 'write' }
        Assert-ManagedManifest $manifestFile

        $rewritten = Invoke-Manifest $engine (Get-ManifestCommand -OutputPath $manifestFile)
        if ($rewritten.Code -ne 0) { Fail 'rewrite' }
        Assert-ManagedManifest $manifestFile

        $yamlWritten = Invoke-Manifest $engine (Get-ManifestCommand -OutputPath $yamlManifestFile)
        if ($yamlWritten.Code -ne 0) { Fail 'yaml-write' }
        Assert-ManagedManifest $yamlManifestFile

        if (-not $yamlChecked) {
            $pythonCode = @'
import pathlib
import sys
import yaml

document = yaml.safe_load(pathlib.Path(sys.argv[1]).read_text(encoding="ascii"))
assert document["schema"] == "sentineledr-operational-prometheus-offline-deployment/v1"
assert document["deployment_authorized"] is False
assert document["runtime_applied"] is False
assert document["policy"]["instance_count"] == 4
assert [item["role"] for item in document["artifacts"]] == [
    "inventory", "scrape_config", "rules", "rules_test",
    "missing_rules", "missing_rules_test",
]
assert len({item["sha256"] for item in document["artifacts"]}) == 6
'@
            $pythonOutput = @(& $python.Source -c $pythonCode $manifestFile 2>$null)
            if ($LASTEXITCODE -ne 0 -or $pythonOutput.Count -ne 0) { Fail 'pyyaml' }
            $yamlChecked = $true
        }

        Assert-NoMutationFailure $engine (Get-ManifestCommand -OutputPath $manifestFile -StaleAfter 301) `
            'generic-policy-mismatch'
        Assert-NoMutationFailure $engine (Get-ManifestCommand -OutputPath $manifestFile -MissingLevel warning) `
            'missing-policy-mismatch'
        Assert-NoMutationFailure $engine (Get-ManifestCommand -OutputPath $manifestFile -ScrapeInterval 61) `
            'scrape-policy-mismatch'
        Assert-NoMutationFailure $engine (Get-ManifestCommand -OutputPath $manifestFile `
                -ScrapePath $inventoryFile) 'duplicate-role-path'

        if ($engineIndex -eq 0) {
            foreach ($path in @(Get-InputPaths)) {
                Test-ArtifactDrift $engine $path ("drift-" + [IO.Path]::GetFileName($path))
            }
            [IO.File]::Copy($scrapeFile, $badScrapeFile, $true)
            Assert-NoMutationFailure $engine (Get-ManifestCommand -OutputPath $manifestFile `
                    -ScrapePath $badScrapeFile) 'bad-input-extension'
            [IO.File]::Copy($scrapeFile, $otherScrapeFile, $true)
            Assert-NoMutationFailure $engine (Get-ManifestCommand -OutputPath $manifestFile `
                    -ScrapePath $otherScrapeFile) 'other-input-parent'
            Assert-NoMutationFailure $engine (Get-ManifestCommand -OutputPath 'relative.deployment.manifest.yml') `
                'relative-output' $manifestFile
            Assert-NoMutationFailure $engine (Get-ManifestCommand -OutputPath $badOutputExtension) `
                'bad-output-extension' $manifestFile
            Assert-NoMutationFailure $engine (Get-ManifestCommand -OutputPath $otherOutputFile) `
                'other-output-parent' $manifestFile

            [IO.File]::WriteAllText($foreignFile, "do-not-overwrite secret-sentinel`n",
                [Text.Encoding]::ASCII)
            $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $foreignFile).Hash
            Assert-Failure (Invoke-Manifest $engine (Get-ManifestCommand -OutputPath $foreignFile)) `
                'foreign-output'
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath $foreignFile).Hash -cne $before) {
                Fail 'foreign-output-mutated'
            }

            [IO.File]::WriteAllText($invalidManagedFile,
                "# SentinelEDR operational Prometheus offline deployment manifest v1 - managed file`r`nsecret-sentinel`r`n",
                [Text.Encoding]::ASCII)
            $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $invalidManagedFile).Hash
            Assert-Failure (Invoke-Manifest $engine (Get-ManifestCommand -OutputPath $invalidManagedFile)) `
                'invalid-managed-output'
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath $invalidManagedFile).Hash -cne $before) {
                Fail 'invalid-managed-output-mutated'
            }
        }

        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.Name -match '\.(tmp|bak)$') { Fail 'temporary-residue' }
        }
    }

    $raceOut1 = Join-Path $testRoot 'race-1.out'
    $raceOut2 = Join-Path $testRoot 'race-2.out'
    $raceErr1 = Join-Path $testRoot 'race-1.err'
    $raceErr2 = Join-Path $testRoot 'race-2.err'
    $raceCommand = Get-ManifestCommand -OutputPath $manifestFile
    $encodedRace = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($raceCommand))
    $raceArgs = @('-NoProfile', '-OutputFormat', 'Text', '-EncodedCommand', $encodedRace)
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
    Assert-ManagedManifest $manifestFile
    if (@(Get-ChildItem -LiteralPath $testRoot -Force | Where-Object {
                $_.Name -match '\.(tmp|bak)$'
            }).Count -ne 0) { Fail 'concurrent-residue' }

    Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_DEPLOYMENT_MANIFEST_CONTRACT_OK'
} finally {
    Remove-TestTree $testRoot 'sedr-prom-deployment-'
    Remove-TestTree $otherRoot 'sedr-prom-deployment-other-'
}
