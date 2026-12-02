[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus inventory validation contract failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-inventory-validate-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
$inventoryFile = Join-Path $testRoot 'sentineledr-operational.inventory.yml'
$yamlInventoryFile = Join-Path $testRoot 'sentineledr-operational.inventory.yaml'
$oversizedFile = Join-Path $testRoot 'oversized.inventory.yml'
$foreignFile = Join-Path $testRoot 'foreign.inventory.yml'
$badExtension = Join-Path $testRoot 'sentineledr-operational.yml'
$generator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusInventory.ps1'
$validator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusInventory.ps1'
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

function Invoke-Generate([string]$Engine, [string]$Path = $inventoryFile) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) { Remove-Item -LiteralPath $Path -Force }
    $command = "& $(Quote-Literal $generator) -JobName sentineledr-operational " +
        "-ExpectedInstance $(Get-ArrayLiteral $instances) -Scheme http " +
        "-ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 -OutputFile $(Quote-Literal $Path)"
    $result = Invoke-Encoded $Engine $command
    if ($result.Code -ne 0 -or $result.Text -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_INVENTORY_WRITTEN') { Fail 'generate' }
}

function Invoke-Validate([string]$Engine, [string]$Path = $inventoryFile,
    [string[]]$Expected = $instances, [string]$Job = 'sentineledr-operational',
    [string]$TargetScheme = 'http', [int]$Interval = 60, [int]$Timeout = 10) {
    $command = "& $(Quote-Literal $validator) -InventoryFile $(Quote-Literal $Path) " +
        "-JobName $(Quote-Literal $Job) -ExpectedInstance $(Get-ArrayLiteral $Expected) " +
        "-Scheme $(Quote-Literal $TargetScheme) -ScrapeIntervalSeconds $Interval " +
        "-ScrapeTimeoutSeconds $Timeout"
    return Invoke-Encoded $Engine $command
}

function Assert-Unknown($Result, [string]$Category) {
    if (($Result.Code -ne 1 -and $Result.Code -ne 3) -or $Result.Text -cne
        'SENTINELEDR PROMETHEUS INVENTORY UNKNOWN - managed inventory unavailable or invalid') {
        Fail $Category
    }
    if ($Result.Text -match 'secret-sentinel') { Fail "$Category-leak" }
}

function Assert-ReadOnly([string]$Engine, [string]$Category,
    [string]$Path = $inventoryFile, [string[]]$Expected = $instances,
    [string]$Job = 'sentineledr-operational', [string]$TargetScheme = 'http',
    [int]$Interval = 60, [int]$Timeout = 10) {
    $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash
    $result = Invoke-Validate $Engine $Path $Expected $Job $TargetScheme $Interval $Timeout
    $after = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash
    if ($before -cne $after) { Fail "$Category-mutated" }
    Assert-Unknown $result $Category
}

function Assert-DirectFailureCode([string]$Engine) {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine -NoProfile -File $validator -InventoryFile 'relative.inventory.yml' `
            -JobName sentineledr -ExpectedInstance 'node.example.com:9100' -Scheme http `
            -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 2>$null)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    if ($code -ne 3 -or ($output -join "`n") -cne
        'SENTINELEDR PROMETHEUS INVENTORY UNKNOWN - managed inventory unavailable or invalid') {
        Fail 'direct-failure-code'
    }
}

function Rewrite([scriptblock]$Transform) {
    $text = [IO.File]::ReadAllText($inventoryFile, [Text.Encoding]::ASCII)
    $updated = & $Transform $text
    if ($updated -ceq $text) { Fail 'rewrite-noop' }
    [IO.File]::WriteAllText($inventoryFile, $updated, [Text.Encoding]::ASCII)
}

$engines = [Collections.Generic.List[string]]::new()
foreach ($name in @('pwsh', 'pwsh.exe', 'powershell.exe')) {
    $command = Get-Command $name -ErrorAction SilentlyContinue
    if ($null -ne $command -and -not $engines.Contains($command.Source)) { $engines.Add($command.Source) }
}
if ($engines.Count -lt 1) { Fail 'engine-missing' }

try {
    foreach ($engine in $engines) {
        Assert-DirectFailureCode $engine
        Invoke-Generate $engine
        $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $inventoryFile).Hash
        $valid = Invoke-Validate $engine
        $after = (Get-FileHash -Algorithm SHA256 -LiteralPath $inventoryFile).Hash
        if ($valid.Code -ne 0 -or $before -cne $after -or $valid.Text -cne
            'SENTINELEDR PROMETHEUS INVENTORY OK - job=sentineledr-operational; scheme=http; interval=60s; timeout=10s; instances=4') {
            Fail 'valid'
        }

        $alternate = @('[2001:db8::1]:9100', '127.0.0.1:9100',
            'node-b.example.com.:9100', 'NODE-A.EXAMPLE.COM:9100')
        $validAlternate = Invoke-Validate $engine $inventoryFile $alternate
        if ($validAlternate.Code -ne 0) { Fail 'canonical-input' }

        Assert-ReadOnly $engine 'job-mismatch' $inventoryFile $instances 'sentineledr-other'
        Assert-ReadOnly $engine 'scheme-mismatch' $inventoryFile $instances `
            'sentineledr-operational' 'https'
        Assert-ReadOnly $engine 'interval-mismatch' $inventoryFile $instances `
            'sentineledr-operational' 'http' 61
        Assert-ReadOnly $engine 'timeout-mismatch' $inventoryFile $instances `
            'sentineledr-operational' 'http' 60 11
        Assert-ReadOnly $engine 'instance-delete' $inventoryFile @($instances[0..2])
        Assert-ReadOnly $engine 'instance-add' $inventoryFile @($instances + 'node-c.example.com:9100')
        Assert-ReadOnly $engine 'instance-change' $inventoryFile `
            @($instances[0..2] + '[2001:db8::2]:9100')
        Assert-ReadOnly $engine 'instance-duplicate' $inventoryFile `
            @($instances + 'node-b.example.com.:9100')

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace('metrics_path: /metrics', 'metrics_path: /metrics2') }
        Assert-ReadOnly $engine 'metrics-path'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace(
                "  - '127.0.0.1:9100'`n  - '[2001:db8::1]:9100'",
                "  - '[2001:db8::1]:9100'`n  - '127.0.0.1:9100'") }
        Assert-ReadOnly $engine 'instance-order'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace(
                "  - 'node-b.example.com:9100'",
                "  - 'node-b.example.com:9100'`n  - 'node-b.example.com:9100'") }
        Assert-ReadOnly $engine 'instance-line-duplicate'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace("  - 'node-a.example.com:9100'`n", '') }
        Assert-ReadOnly $engine 'instance-line-delete'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace(
                "  - 'node-b.example.com:9100'",
                "  - 'node-b.example.com:9100'`n  - 'secret-sentinel.example.com:9100'") }
        Assert-ReadOnly $engine 'instance-line-add'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace(
                'schema: sentineledr-operational-target-inventory/v1',
                'schema: secret-sentinel/v1') }
        Assert-ReadOnly $engine 'schema'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace('scrape_interval: 60s', 'scrape_interval: 61s') }
        Assert-ReadOnly $engine 'file-interval'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace(
                'expected_instances:', "expected_instances:`nsecret: secret-sentinel") }
        Assert-ReadOnly $engine 'extra-key'

        Invoke-Generate $engine
        Rewrite { param($text) "schema: secret-sentinel`n" + $text }
        Assert-ReadOnly $engine 'duplicate-key'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace(
                'job_name: sentineledr-operational',
                'job_name: &secret sentineledr-operational') }
        Assert-ReadOnly $engine 'anchor'

        Invoke-Generate $engine
        $text = [IO.File]::ReadAllText($inventoryFile, [Text.Encoding]::ASCII).Replace("`n", "`r`n")
        [IO.File]::WriteAllText($inventoryFile, $text, [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'crlf'

        Invoke-Generate $engine
        $text = [IO.File]::ReadAllText($inventoryFile, [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText($inventoryFile, $text.Replace('targets.', "targ$([char]0x00e9)ts."),
            [Text.UTF8Encoding]::new($false))
        Assert-ReadOnly $engine 'non-ascii'

        Invoke-Generate $engine
        [IO.File]::AppendAllText($inventoryFile, "`n", [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'extra-newline'

        Invoke-Generate $engine $yamlInventoryFile
        $validYaml = Invoke-Validate $engine $yamlInventoryFile
        if ($validYaml.Code -ne 0) { Fail 'yaml-extension' }

        [IO.File]::WriteAllText($oversizedFile, ('x' * 65537), [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'oversized' $oversizedFile

        [IO.File]::WriteAllText($foreignFile, "secret-sentinel`n", [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'foreign' $foreignFile

        Assert-Unknown (Invoke-Validate $engine 'relative.inventory.yml') 'relative'
        [IO.File]::Copy($yamlInventoryFile, $badExtension, $true)
        Assert-ReadOnly $engine 'extension' $badExtension

        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.Name -match '\.(tmp|bak)$') { Fail 'temporary-residue' }
        }
    }

    Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_INVENTORY_VALIDATION_CONTRACT_OK'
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
