[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus scrape config validation contract failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-scrape-validate-$([Guid]::NewGuid().ToString('N'))"
$otherRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-scrape-validate-other-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
[void][IO.Directory]::CreateDirectory($otherRoot)
$inventoryFile = Join-Path $testRoot 'sentineledr-operational.inventory.yml'
$configFile = Join-Path $testRoot 'sentineledr-operational.scrape.yml'
$yamlConfigFile = Join-Path $testRoot 'sentineledr-operational.scrape.yaml'
$oversizedFile = Join-Path $testRoot 'oversized.scrape.yml'
$foreignFile = Join-Path $testRoot 'foreign.scrape.yml'
$badExtension = Join-Path $testRoot 'sentineledr-operational.yml'
$otherFile = Join-Path $otherRoot 'sentineledr-operational.scrape.yml'
$inventoryGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusInventory.ps1'
$configGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusScrapeConfig.ps1'
$validator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusScrapeConfig.ps1'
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
        "-ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 " +
        "-OutputFile $(Quote-Literal $inventoryFile)"
    $result = Invoke-Encoded $Engine $command
    if ($result.Code -ne 0 -or $result.Text -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_INVENTORY_WRITTEN') { Fail 'inventory-generate' }
}

function Invoke-Config([string]$Engine, [string]$Path = $configFile) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) { Remove-Item -LiteralPath $Path -Force }
    $command = "& $(Quote-Literal $configGenerator) -InventoryFile $(Quote-Literal $inventoryFile) " +
        "-JobName sentineledr-operational -ExpectedInstance $(Get-ArrayLiteral $instances) " +
        "-Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 " +
        "-OutputFile $(Quote-Literal $Path)"
    $result = Invoke-Encoded $Engine $command
    if ($result.Code -ne 0 -or $result.Text -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_SCRAPE_CONFIG_WRITTEN') { Fail 'config-generate' }
}

function Invoke-Validate([string]$Engine, [string]$ConfigPath = $configFile,
    [string[]]$Expected = $instances, [string]$Job = 'sentineledr-operational',
    [string]$TargetScheme = 'http', [int]$Interval = 60, [int]$Timeout = 10,
    [string]$InventoryPath = $inventoryFile) {
    $command = "& $(Quote-Literal $validator) -ScrapeConfigFile $(Quote-Literal $ConfigPath) " +
        "-InventoryFile $(Quote-Literal $InventoryPath) -JobName $(Quote-Literal $Job) " +
        "-ExpectedInstance $(Get-ArrayLiteral $Expected) -Scheme $(Quote-Literal $TargetScheme) " +
        "-ScrapeIntervalSeconds $Interval -ScrapeTimeoutSeconds $Timeout"
    return Invoke-Encoded $Engine $command
}

function Get-Hashes([string]$ConfigPath = $configFile,
    [string]$InventoryPath = $inventoryFile) {
    return @(
        (Get-FileHash -Algorithm SHA256 -LiteralPath $InventoryPath).Hash,
        (Get-FileHash -Algorithm SHA256 -LiteralPath $ConfigPath).Hash
    )
}

function Assert-Unknown($Result, [string]$Category) {
    if (($Result.Code -ne 1 -and $Result.Code -ne 3) -or $Result.Text -cne
        'SENTINELEDR PROMETHEUS SCRAPE CONFIG UNKNOWN - managed scrape config unavailable or invalid') {
        Fail $Category
    }
    if ($Result.Text -match 'secret-sentinel') { Fail "$Category-leak" }
}

function Assert-ReadOnly([string]$Engine, [string]$Category,
    [string]$ConfigPath = $configFile, [string[]]$Expected = $instances,
    [string]$Job = 'sentineledr-operational', [string]$TargetScheme = 'http',
    [int]$Interval = 60, [int]$Timeout = 10,
    [string]$InventoryPath = $inventoryFile) {
    $before = @(Get-Hashes $ConfigPath $InventoryPath)
    $result = Invoke-Validate $Engine $ConfigPath $Expected $Job $TargetScheme `
        $Interval $Timeout $InventoryPath
    $after = @(Get-Hashes $ConfigPath $InventoryPath)
    if ($before[0] -cne $after[0] -or $before[1] -cne $after[1]) {
        Fail "$Category-mutated"
    }
    Assert-Unknown $result $Category
}

function Rewrite-Config([scriptblock]$Transform) {
    $text = [IO.File]::ReadAllText($configFile, [Text.Encoding]::ASCII)
    $updated = & $Transform $text
    if ($updated -ceq $text) { Fail 'rewrite-noop' }
    [IO.File]::WriteAllText($configFile, $updated, [Text.Encoding]::ASCII)
}

function Assert-DirectFailureCode([string]$Engine) {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine -NoProfile -File $validator `
            -ScrapeConfigFile 'relative.scrape.yml' `
            -InventoryFile 'relative.inventory.yml' -JobName sentineledr `
            -ExpectedInstance 'node.example.com:9100' -Scheme http `
            -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 2>$null)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    if ($code -ne 3 -or ($output -join "`n") -cne
        'SENTINELEDR PROMETHEUS SCRAPE CONFIG UNKNOWN - managed scrape config unavailable or invalid') {
        Fail 'direct-failure-code'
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

try {
    foreach ($engine in $engines) {
        Assert-DirectFailureCode $engine
        Invoke-Inventory $engine
        Invoke-Config $engine

        $before = @(Get-Hashes)
        $valid = Invoke-Validate $engine
        $after = @(Get-Hashes)
        $expectedOK = 'SENTINELEDR PROMETHEUS SCRAPE CONFIG OK - ' +
            'job=sentineledr-operational; scheme=http; interval=60s; timeout=10s; instances=4'
        if ($valid.Code -ne 0 -or $valid.Text -cne $expectedOK -or
            $before[0] -cne $after[0] -or $before[1] -cne $after[1]) { Fail 'valid' }

        $alternate = @('[2001:db8::1]:9100', '127.0.0.1:9100',
            'node-b.example.com.:9100', 'NODE-A.EXAMPLE.COM:9100')
        $canonical = Invoke-Validate $engine $configFile $alternate
        if ($canonical.Code -ne 0 -or $canonical.Text -cne $expectedOK) { Fail 'canonical-input' }

        Assert-ReadOnly $engine 'job-mismatch' $configFile $instances 'sentineledr-other'
        Assert-ReadOnly $engine 'scheme-mismatch' $configFile $instances `
            'sentineledr-operational' 'https'
        Assert-ReadOnly $engine 'interval-mismatch' $configFile $instances `
            'sentineledr-operational' 'http' 61
        Assert-ReadOnly $engine 'timeout-mismatch' $configFile $instances `
            'sentineledr-operational' 'http' 60 11
        Assert-ReadOnly $engine 'instance-delete' $configFile @($instances[0..2])
        Assert-ReadOnly $engine 'canonical-duplicate' $configFile `
            @('NODE.EXAMPLE.COM:9100', 'node.example.com.:9100')

        $mutations = @(
            @{ Name = 'sentinel'; Edit = { param($text) $text.Replace(
                        'scrape config v1 - managed file', 'scrape config v2 - secret-sentinel') } },
            @{ Name = 'inventory-hash'; Edit = { param($text) $text.Replace(
                        '# inventory_sha256:', '# inventory_sha256: secret-sentinel') } },
            @{ Name = 'candidate-comment'; Edit = { param($text) $text.Replace(
                        'Candidate only;', 'secret-sentinel;') } },
            @{ Name = 'scrape-configs'; Edit = { param($text) $text.Replace(
                        'scrape_configs:', 'scrape_configs: &secret-sentinel') } },
            @{ Name = 'job-name'; Edit = { param($text) $text.Replace(
                        "job_name: 'sentineledr-operational'", "job_name: 'secret-sentinel'") } },
            @{ Name = 'honor-labels'; Edit = { param($text) $text.Replace(
                        'honor_labels: false', 'honor_labels: true') } },
            @{ Name = 'scheme'; Edit = { param($text) $text.Replace(
                        'scheme: http', 'scheme: https') } },
            @{ Name = 'metrics-path'; Edit = { param($text) $text.Replace(
                        'metrics_path: /metrics', 'metrics_path: /secret-sentinel') } },
            @{ Name = 'interval'; Edit = { param($text) $text.Replace(
                        'scrape_interval: 60s', 'scrape_interval: 61s') } },
            @{ Name = 'timeout'; Edit = { param($text) $text.Replace(
                        'scrape_timeout: 10s', 'scrape_timeout: 11s') } },
            @{ Name = 'static-configs'; Edit = { param($text) $text.Replace(
                        'static_configs:', 'file_sd_configs:') } },
            @{ Name = 'target-edit'; Edit = { param($text) $text.Replace(
                        "'127.0.0.1:9100'", "'127.0.0.2:9100'") } },
            @{ Name = 'target-delete'; Edit = { param($text) $text.Replace(
                        "          - '127.0.0.1:9100'`n", '') } },
            @{ Name = 'target-duplicate'; Edit = { param($text) $text.Replace(
                        "          - '127.0.0.1:9100'", "          - '127.0.0.1:9100'`n          - '127.0.0.1:9100'") } },
            @{ Name = 'target-order'; Edit = { param($text) $text.Replace(
                        "          - '127.0.0.1:9100'`n          - '[2001:db8::1]:9100'",
                        "          - '[2001:db8::1]:9100'`n          - '127.0.0.1:9100'") } },
            @{ Name = 'second-static-config'; Edit = { param($text) $text.Replace(
                        "          - 'node-b.example.com:9100'",
                        "          - 'node-b.example.com:9100'`n      - targets:`n          - 'secret-sentinel:9100'") } },
            @{ Name = 'second-job'; Edit = { param($text) $text.Replace(
                        "          - 'node-b.example.com:9100'",
                        "          - 'node-b.example.com:9100'`n  - job_name: 'secret-sentinel'") } },
            @{ Name = 'labels'; Edit = { param($text) $text.Replace(
                        '    static_configs:', "    labels:`n      secret: secret-sentinel`n    static_configs:") } },
            @{ Name = 'relabel'; Edit = { param($text) $text.Replace(
                        '    static_configs:', "    relabel_configs: &secret-sentinel []`n    static_configs:") } },
            @{ Name = 'params'; Edit = { param($text) $text.Replace(
                        '    static_configs:', "    params:`n      token: [secret-sentinel]`n    static_configs:") } },
            @{ Name = 'authorization'; Edit = { param($text) $text.Replace(
                        '    static_configs:', "    authorization:`n      credentials: secret-sentinel`n    static_configs:") } },
            @{ Name = 'duplicate-key'; Edit = { param($text) $text.Replace(
                        '    scheme: http', "    scheme: http`n    scheme: secret-sentinel") } },
            @{ Name = 'alias'; Edit = { param($text) $text.Replace(
                        '    static_configs:', "    secret: &secret-sentinel []`n    static_configs: *secret-sentinel") } }
        )
        foreach ($mutation in $mutations) {
            Invoke-Config $engine
            Rewrite-Config $mutation.Edit
            Assert-ReadOnly $engine $mutation.Name
        }

        Invoke-Config $engine
        $text = [IO.File]::ReadAllText($configFile, [Text.Encoding]::ASCII).Replace("`n", "`r`n")
        [IO.File]::WriteAllText($configFile, $text, [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'crlf'

        Invoke-Config $engine
        $text = [IO.File]::ReadAllText($configFile, [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText($configFile,
            $text.Replace('managed file', "manag$([char]0x00e9)d file"),
            [Text.UTF8Encoding]::new($false))
        Assert-ReadOnly $engine 'non-ascii'

        Invoke-Config $engine
        [IO.File]::AppendAllText($configFile, "`n", [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'extra-newline'

        Invoke-Config $engine $yamlConfigFile
        $validYaml = Invoke-Validate $engine $yamlConfigFile
        if ($validYaml.Code -ne 0 -or $validYaml.Text -cne $expectedOK) { Fail 'yaml-extension' }

        [IO.File]::WriteAllText($oversizedFile, ('x' * 65537), [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'oversized' $oversizedFile

        [IO.File]::WriteAllText($foreignFile, "secret-sentinel`n", [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'foreign' $foreignFile

        Invoke-Config $engine
        [IO.File]::Copy($configFile, $badExtension, $true)
        Assert-ReadOnly $engine 'bad-extension' $badExtension
        [IO.File]::Copy($configFile, $otherFile, $true)
        Assert-ReadOnly $engine 'other-parent' $otherFile

        Invoke-Config $engine
        $inventoryOriginal = [IO.File]::ReadAllBytes($inventoryFile)
        [IO.File]::WriteAllText($inventoryFile,
            ([Text.Encoding]::ASCII.GetString($inventoryOriginal) + "secret-sentinel`n"),
            [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'inventory-drift'
        [IO.File]::WriteAllBytes($inventoryFile, $inventoryOriginal)

        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.Name -match '\.(tmp|bak)$') { Fail 'temporary-residue' }
        }
    }

    Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_SCRAPE_CONFIG_VALIDATION_CONTRACT_OK'
} finally {
    Remove-TestTree $testRoot 'sedr-prom-scrape-validate-'
    Remove-TestTree $otherRoot 'sedr-prom-scrape-validate-other-'
}
