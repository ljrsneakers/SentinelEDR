[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus scrape config contract failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-scrape-$([Guid]::NewGuid().ToString('N'))"
$otherRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-scrape-other-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
[void][IO.Directory]::CreateDirectory($otherRoot)
$inventoryFile = Join-Path $testRoot 'sentineledr-operational.inventory.yml'
$configFile = Join-Path $testRoot 'sentineledr-operational.scrape.yml'
$yamlConfigFile = Join-Path $testRoot 'sentineledr-operational.scrape.yaml'
$foreignFile = Join-Path $testRoot 'foreign.scrape.yml'
$invalidManagedFile = Join-Path $testRoot 'invalid.scrape.yml'
$badExtension = Join-Path $testRoot 'sentineledr-operational.yml'
$otherFile = Join-Path $otherRoot 'sentineledr-operational.scrape.yml'
$inventoryGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusInventory.ps1'
$configGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusScrapeConfig.ps1'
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

function Get-InventoryCommand([string[]]$Expected, [string]$Job,
    [string]$TargetScheme, [int]$Interval, [int]$Timeout, [string]$Path) {
    return "& $(Quote-Literal $inventoryGenerator) -JobName $(Quote-Literal $Job) " +
        "-ExpectedInstance $(Get-ArrayLiteral $Expected) -Scheme $(Quote-Literal $TargetScheme) " +
        "-ScrapeIntervalSeconds $Interval -ScrapeTimeoutSeconds $Timeout " +
        "-OutputFile $(Quote-Literal $Path)"
}

function Invoke-Inventory([string]$Engine, [string[]]$Expected = $instances,
    [string]$Job = 'sentineledr-operational', [string]$TargetScheme = 'http',
    [int]$Interval = 60, [int]$Timeout = 10, [string]$Path = $inventoryFile) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) { Remove-Item -LiteralPath $Path -Force }
    $result = Invoke-Encoded $Engine (Get-InventoryCommand $Expected $Job $TargetScheme `
            $Interval $Timeout $Path)
    if ($result.Code -ne 0 -or $result.Text -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_INVENTORY_WRITTEN') { Fail 'inventory-generate' }
}

function Get-ConfigCommand([string[]]$Expected, [string]$Job,
    [string]$TargetScheme, [int]$Interval, [int]$Timeout, [string]$Path = '') {
    $command = "& $(Quote-Literal $configGenerator) -InventoryFile $(Quote-Literal $inventoryFile) " +
        "-JobName $(Quote-Literal $Job) -ExpectedInstance $(Get-ArrayLiteral $Expected) " +
        "-Scheme $(Quote-Literal $TargetScheme) -ScrapeIntervalSeconds $Interval " +
        "-ScrapeTimeoutSeconds $Timeout"
    if (-not [string]::IsNullOrEmpty($Path)) {
        $command += " -OutputFile $(Quote-Literal $Path)"
    }
    return $command
}

function Invoke-Config([string]$Engine, [string]$Path = '', [string[]]$Expected = $instances,
    [string]$Job = 'sentineledr-operational', [string]$TargetScheme = 'http',
    [int]$Interval = 60, [int]$Timeout = 10) {
    return Invoke-Encoded $Engine (Get-ConfigCommand $Expected $Job $TargetScheme `
            $Interval $Timeout $Path)
}

function Assert-Failure($Result, [string]$Category) {
    if (($Result.Code -ne 1 -and $Result.Code -ne 4) -or
        -not [string]::IsNullOrEmpty($Result.Text)) { Fail $Category }
}

function Assert-DirectFailureCode([string]$Engine) {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine -NoProfile -File $configGenerator `
            -InventoryFile 'relative.inventory.yml' -JobName sentineledr `
            -ExpectedInstance 'node.example.com:9100' -Scheme http `
            -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 2>$null)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    if ($code -ne 4 -or $output.Count -ne 0) { Fail 'direct-failure-code' }
}

function Assert-Config([string]$Text, [string[]]$ExpectedCanonical = @(
        '127.0.0.1:9100', '[2001:db8::1]:9100',
        'node-a.example.com:9100', 'node-b.example.com:9100'),
    [string]$TargetScheme = 'http', [int]$Interval = 60, [int]$Timeout = 10) {
    $inventoryHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $inventoryFile).Hash.ToLowerInvariant()
    $expectedPrefix = @(
        '# SentinelEDR operational Prometheus scrape config v1 - managed file',
        "# inventory_sha256: $inventoryHash",
        '# Candidate only; this file has not been merged into or loaded by Prometheus.',
        '# Authentication, TLS material, labels, relabeling, and URL parameters are intentionally absent.',
        'scrape_configs:',
        "  - job_name: 'sentineledr-operational'",
        '    honor_labels: false',
        "    scheme: $TargetScheme",
        '    metrics_path: /metrics',
        "    scrape_interval: ${Interval}s",
        "    scrape_timeout: ${Timeout}s",
        '    static_configs:',
        '      - targets:'
    ) -join "`n"
    if (-not $Text.StartsWith($expectedPrefix + "`n", [StringComparison]::Ordinal)) {
        Fail 'config-prefix'
    }
    $targetLines = @($Text -split "`n" | Where-Object { $_ -cmatch "^          - '([^']+)'$" })
    if ($targetLines.Count -ne $ExpectedCanonical.Count) { Fail 'target-count' }
    for ($index = 0; $index -lt $ExpectedCanonical.Count; $index++) {
        if ($targetLines[$index] -cne "          - '$($ExpectedCanonical[$index])'") {
            Fail 'target-order'
        }
    }
    foreach ($key in @('scrape_configs:', 'job_name:', 'honor_labels:', 'scheme:',
            'metrics_path:', 'scrape_interval:', 'scrape_timeout:', 'static_configs:', 'targets:')) {
        if (@($Text -split "`n" | Where-Object {
                    $_ -match "^\s*(?:-\s+)?$([regex]::Escape($key))"
                }).Count -ne 1) {
            Fail "key-count-$key"
        }
    }
    if ($Text -match '(?m)^\s*(relabel_configs|metric_relabel_configs|labels|params|basic_auth|authorization|oauth2|tls_config|proxy_url|http_headers|rule_files|alerting|remote_write):' -or
        $Text -match 'secret-sentinel|https?://|\?') { Fail 'forbidden-field' }
    if ($Text -match "`r" -or $Text -notmatch '^[\x09\x0a\x20-\x7e]+$' -or
        [Text.Encoding]::ASCII.GetByteCount($Text) -gt 65536) { Fail 'config-encoding' }
}

function Assert-ManagedFile([string]$Path, [string[]]$ExpectedCanonical = @(
        '127.0.0.1:9100', '[2001:db8::1]:9100',
        'node-a.example.com:9100', 'node-b.example.com:9100'),
    [string]$TargetScheme = 'http', [int]$Interval = 60, [int]$Timeout = 10) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Fail 'managed-missing' }
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -gt 65536 -or $bytes[$bytes.Length - 1] -ne 10 -or
        ($bytes.Length -gt 1 -and $bytes[$bytes.Length - 2] -eq 10)) { Fail 'managed-shape' }
    foreach ($byte in $bytes) {
        if ($byte -eq 13 -or $byte -gt 127 -or ($byte -lt 32 -and $byte -ne 10)) {
            Fail 'managed-encoding'
        }
    }
    Assert-Config ([Text.Encoding]::ASCII.GetString($bytes)) $ExpectedCanonical `
        $TargetScheme $Interval $Timeout
}

function Assert-NoMutationFailure([string]$Engine, [string[]]$Expected,
    [string]$Job, [string]$TargetScheme, [int]$Interval, [int]$Timeout,
    [string]$Category) {
    $inventoryBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $inventoryFile).Hash
    $configBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $configFile).Hash
    Assert-Failure (Invoke-Config $Engine $configFile $Expected $Job $TargetScheme `
            $Interval $Timeout) $Category
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $inventoryFile).Hash -cne $inventoryBefore -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $configFile).Hash -cne $configBefore) {
        Fail "$Category-mutated"
    }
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
    foreach ($engine in $engines) {
        Assert-DirectFailureCode $engine
        Invoke-Inventory $engine
        $preview = Invoke-Config $engine
        if ($preview.Code -ne 0) { Fail 'preview-code' }
        Assert-Config $preview.Text

        $reversed = Invoke-Config $engine '' @($instances[3], $instances[2], $instances[1], $instances[0])
        if ($reversed.Code -ne 0 -or $reversed.Text -cne $preview.Text) {
            Fail 'deterministic-input-order'
        }

        $written = Invoke-Config $engine $configFile
        if ($written.Code -ne 0 -or $written.Text -cne
            'SENTINELEDR_OPERATIONAL_PROMETHEUS_SCRAPE_CONFIG_WRITTEN') { Fail 'write-code' }
        Assert-ManagedFile $configFile
        if (-not $yamlChecked) {
            $pythonCode = @'
import pathlib
import sys
import yaml

document = yaml.safe_load(pathlib.Path(sys.argv[1]).read_text(encoding="ascii"))
expected = {
    "scrape_configs": [{
        "job_name": "sentineledr-operational",
        "honor_labels": False,
        "scheme": "http",
        "metrics_path": "/metrics",
        "scrape_interval": "60s",
        "scrape_timeout": "10s",
        "static_configs": [{"targets": [
            "127.0.0.1:9100",
            "[2001:db8::1]:9100",
            "node-a.example.com:9100",
            "node-b.example.com:9100",
        ]}],
    }],
}
assert document == expected
'@
            $pythonOutput = @(& $python.Source -c $pythonCode $configFile 2>$null)
            if ($LASTEXITCODE -ne 0 -or $pythonOutput.Count -ne 0) { Fail 'pyyaml-shape' }
            $yamlChecked = $true
        }

        $rewritten = Invoke-Config $engine $configFile
        if ($rewritten.Code -ne 0) { Fail 'managed-rewrite' }
        Assert-ManagedFile $configFile

        $yamlWritten = Invoke-Config $engine $yamlConfigFile
        if ($yamlWritten.Code -ne 0) { Fail 'yaml-write' }
        Assert-ManagedFile $yamlConfigFile

        Assert-NoMutationFailure $engine $instances 'wrong-job' 'http' 60 10 'job-mismatch'
        Assert-NoMutationFailure $engine $instances 'sentineledr-operational' 'https' 60 10 'scheme-mismatch'
        Assert-NoMutationFailure $engine $instances 'sentineledr-operational' 'http' 120 10 'interval-mismatch'
        Assert-NoMutationFailure $engine $instances 'sentineledr-operational' 'http' 60 15 'timeout-mismatch'
        Assert-NoMutationFailure $engine @('node-a.example.com:9100') `
            'sentineledr-operational' 'http' 60 10 'instance-mismatch'
        Assert-NoMutationFailure $engine @('NODE.EXAMPLE.COM:9100', 'node.example.com.:9100') `
            'sentineledr-operational' 'http' 60 10 'canonical-duplicate'

        $inventoryOriginal = [IO.File]::ReadAllBytes($inventoryFile)
        [IO.File]::WriteAllText($inventoryFile,
            ([Text.Encoding]::ASCII.GetString($inventoryOriginal) + "secret-sentinel`n"),
            [Text.Encoding]::ASCII)
        $configBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $configFile).Hash
        Assert-Failure (Invoke-Config $engine $configFile) 'inventory-drift'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $configFile).Hash -cne $configBefore) {
            Fail 'inventory-drift-mutated'
        }
        [IO.File]::WriteAllBytes($inventoryFile, $inventoryOriginal)

        [IO.File]::WriteAllText($foreignFile, "do-not-overwrite secret-sentinel`n",
            [Text.Encoding]::ASCII)
        $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $foreignFile).Hash
        Assert-Failure (Invoke-Config $engine $foreignFile) 'foreign-output'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $foreignFile).Hash -cne $before) {
            Fail 'foreign-mutated'
        }
        Remove-Item -LiteralPath $foreignFile -Force

        [IO.File]::WriteAllText($invalidManagedFile,
            "# SentinelEDR operational Prometheus scrape config v1 - managed file`r`nsecret-sentinel`r`n",
            [Text.Encoding]::ASCII)
        $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $invalidManagedFile).Hash
        Assert-Failure (Invoke-Config $engine $invalidManagedFile) 'invalid-managed'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $invalidManagedFile).Hash -cne $before) {
            Fail 'invalid-managed-mutated'
        }
        Remove-Item -LiteralPath $invalidManagedFile -Force

        Assert-Failure (Invoke-Config $engine 'relative.scrape.yml') 'relative-output'
        Assert-Failure (Invoke-Config $engine $badExtension) 'bad-extension'
        Assert-Failure (Invoke-Config $engine $otherFile) 'other-parent'
        if (Test-Path -LiteralPath $otherFile) { Fail 'other-parent-created' }

        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.Name -match '\.(tmp|bak)$') { Fail 'temporary-residue' }
        }
    }

    $manyInstances = @(1..256 | ForEach-Object { "node-$($_.ToString('000')).example.com:9100" })
    Invoke-Inventory $engines[0] $manyInstances
    $manyPreview = Invoke-Config $engines[0] '' $manyInstances
    if ($manyPreview.Code -ne 0) { Fail 'capacity-preview' }
    $canonicalMany = @(1..256 | ForEach-Object { "node-$($_.ToString('000')).example.com:9100" })
    Assert-Config $manyPreview.Text $canonicalMany

    Invoke-Inventory $engines[0]
    $raceOut1 = Join-Path $testRoot 'race-1.out'
    $raceOut2 = Join-Path $testRoot 'race-2.out'
    $raceErr1 = Join-Path $testRoot 'race-1.err'
    $raceErr2 = Join-Path $testRoot 'race-2.err'
    $raceCommand = Get-ConfigCommand $instances 'sentineledr-operational' 'http' 60 10 $configFile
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
    Assert-ManagedFile $configFile
    if (@(Get-ChildItem -LiteralPath $testRoot -Force | Where-Object {
                $_.Name -match '\.(tmp|bak)$'
            }).Count -ne 0) { Fail 'concurrent-residue' }

    Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_SCRAPE_CONFIG_CONTRACT_OK'
} finally {
    Remove-TestTree $testRoot 'sedr-prom-scrape-'
    Remove-TestTree $otherRoot 'sedr-prom-scrape-other-'
}
