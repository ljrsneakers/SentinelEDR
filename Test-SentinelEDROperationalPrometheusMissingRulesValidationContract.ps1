[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus missing rules validation contract failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-missing-validate-$([Guid]::NewGuid().ToString('N'))"
$otherRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-missing-validate-other-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
[void][IO.Directory]::CreateDirectory($otherRoot)
$inventoryFile = Join-Path $testRoot 'sentineledr-operational.inventory.yml'
$rulesFile = Join-Path $testRoot 'sentineledr-operational.missing.rules.yml'
$yamlRulesFile = Join-Path $testRoot 'sentineledr-operational.missing.rules.yaml'
$oversizedFile = Join-Path $testRoot 'oversized.missing.rules.yml'
$badExtension = Join-Path $testRoot 'sentineledr-operational.rules.yml'
$otherFile = Join-Path $otherRoot 'sentineledr-operational.missing.rules.yml'
$inventoryGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusInventory.ps1'
$rulesGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusMissingRules.ps1'
$validator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusMissingRules.ps1'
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

function Invoke-Rules([string]$Engine, [string]$Path = $rulesFile) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) { Remove-Item -LiteralPath $Path -Force }
    $command = "& $(Quote-Literal $rulesGenerator) -InventoryFile $(Quote-Literal $inventoryFile) " +
        "-JobName sentineledr-operational -ExpectedInstance $(Get-ArrayLiteral $instances) " +
        "-Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 " +
        "-MissingForSeconds 120 -MissingSeverity critical -OutputFile $(Quote-Literal $Path)"
    $result = Invoke-Encoded $Engine $command
    if ($result.Code -ne 0 -or $result.Text -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULES_WRITTEN') { Fail 'rules-generate' }
}

function Invoke-Validate([string]$Engine, [string]$RulePath = $rulesFile,
    [string[]]$Expected = $instances, [string]$Job = 'sentineledr-operational',
    [string]$TargetScheme = 'http', [int]$Interval = 60, [int]$Timeout = 10,
    [int]$MissingFor = 120, [string]$Severity = 'critical',
    [string]$InventoryPath = $inventoryFile) {
    $command = "& $(Quote-Literal $validator) -MissingRulesFile $(Quote-Literal $RulePath) " +
        "-InventoryFile $(Quote-Literal $InventoryPath) -JobName $(Quote-Literal $Job) " +
        "-ExpectedInstance $(Get-ArrayLiteral $Expected) -Scheme $(Quote-Literal $TargetScheme) " +
        "-ScrapeIntervalSeconds $Interval -ScrapeTimeoutSeconds $Timeout " +
        "-MissingForSeconds $MissingFor -MissingSeverity $(Quote-Literal $Severity)"
    return Invoke-Encoded $Engine $command
}

function Get-Hashes([string]$RulePath = $rulesFile) {
    return @(
        (Get-FileHash -Algorithm SHA256 -LiteralPath $inventoryFile).Hash,
        (Get-FileHash -Algorithm SHA256 -LiteralPath $RulePath).Hash
    )
}

function Assert-Unknown($Result, [string]$Category) {
    if (($Result.Code -ne 1 -and $Result.Code -ne 3) -or $Result.Text -cne
        'SENTINELEDR PROMETHEUS MISSING RULES UNKNOWN - managed missing rules unavailable or invalid') {
        Fail $Category
    }
    if ($Result.Text -match 'secret-sentinel') { Fail "$Category-leak" }
}

function Assert-ReadOnly([string]$Engine, [string]$Category,
    [string]$RulePath = $rulesFile, [string[]]$Expected = $instances,
    [string]$Job = 'sentineledr-operational', [string]$TargetScheme = 'http',
    [int]$Interval = 60, [int]$Timeout = 10, [int]$MissingFor = 120,
    [string]$Severity = 'critical') {
    $before = @(Get-Hashes $RulePath)
    $result = Invoke-Validate $Engine $RulePath $Expected $Job $TargetScheme $Interval `
        $Timeout $MissingFor $Severity
    $after = @(Get-Hashes $RulePath)
    if ($before[0] -cne $after[0] -or $before[1] -cne $after[1]) {
        Fail "$Category-mutated"
    }
    Assert-Unknown $result $Category
}

function Rewrite-Rules([scriptblock]$Transform) {
    $text = [IO.File]::ReadAllText($rulesFile, [Text.Encoding]::ASCII)
    $updated = & $Transform $text
    if ($updated -ceq $text) { Fail 'rewrite-noop' }
    [IO.File]::WriteAllText($rulesFile, $updated, [Text.Encoding]::ASCII)
}

function Assert-DirectFailureCode([string]$Engine) {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine -NoProfile -File $validator `
            -MissingRulesFile 'relative.missing.rules.yml' `
            -InventoryFile 'relative.inventory.yml' -JobName sentineledr `
            -ExpectedInstance 'node.example.com:9100' -Scheme http `
            -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 `
            -MissingForSeconds 120 -MissingSeverity critical 2>$null)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    if ($code -ne 3 -or ($output -join "`n") -cne
        'SENTINELEDR PROMETHEUS MISSING RULES UNKNOWN - managed missing rules unavailable or invalid') {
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

        $before = @(Get-Hashes)
        $valid = Invoke-Validate $engine
        $after = @(Get-Hashes)
        $expectedOK = 'SENTINELEDR PROMETHEUS MISSING RULES OK - ' +
            'job=sentineledr-operational; scheme=http; interval=60s; timeout=10s; ' +
            'instances=4; missing_for=120s; severity=critical'
        if ($valid.Code -ne 0 -or $valid.Text -cne $expectedOK -or
            $before[0] -cne $after[0] -or $before[1] -cne $after[1]) { Fail 'valid' }

        $alternate = @('[2001:db8::1]:9100', '127.0.0.1:9100',
            'node-b.example.com.:9100', 'NODE-A.EXAMPLE.COM:9100')
        $canonical = Invoke-Validate $engine $rulesFile $alternate
        if ($canonical.Code -ne 0 -or $canonical.Text -cne $expectedOK) { Fail 'canonical-input' }

        Assert-ReadOnly $engine 'job-mismatch' $rulesFile $instances 'sentineledr-other'
        Assert-ReadOnly $engine 'scheme-mismatch' $rulesFile $instances `
            'sentineledr-operational' 'https'
        Assert-ReadOnly $engine 'interval-mismatch' $rulesFile $instances `
            'sentineledr-operational' 'http' 61
        Assert-ReadOnly $engine 'timeout-mismatch' $rulesFile $instances `
            'sentineledr-operational' 'http' 60 11
        Assert-ReadOnly $engine 'instance-delete' $rulesFile @($instances[0..2])
        Assert-ReadOnly $engine 'missing-for-mismatch' $rulesFile $instances `
            'sentineledr-operational' 'http' 60 10 121
        Assert-ReadOnly $engine 'severity-mismatch' $rulesFile $instances `
            'sentineledr-operational' 'http' 60 10 120 'warning'

        $mutations = @(
            @{ Name = 'inventory-hash'; Edit = {
                    param($text) $text.Replace('# inventory_sha256:', '# inventory_sha256: secret-sentinel')
                } },
            @{ Name = 'global-absent'; Edit = {
                    param($text) $text.Replace(
                        'absent(up{job="sentineledr-operational",instance="127.0.0.1:9100"})',
                        'absent(up{job="sentineledr-operational"})')
                } },
            @{ Name = 'regex-selector'; Edit = {
                    param($text) $text.Replace('instance="127.0.0.1:9100"',
                        'instance=~"127.0.0.1:9100"')
                } },
            @{ Name = 'or-expression'; Edit = {
                    param($text) $text.Replace(
                        'absent(up{job="sentineledr-operational",instance="127.0.0.1:9100"})',
                        'absent(up{job="sentineledr-operational",instance="127.0.0.1:9100"}) or vector(1)')
                } },
            @{ Name = 'up-zero'; Edit = {
                    param($text) $text.Replace(
                        'absent(up{job="sentineledr-operational",instance="127.0.0.1:9100"})',
                        'up{job="sentineledr-operational",instance="127.0.0.1:9100"} == 0')
                } },
            @{ Name = 'for'; Edit = { param($text) $text.Replace('        for: 120s', '        for: 121s') } },
            @{ Name = 'labels'; Edit = { param($text) $text.Replace(
                        '          severity: critical', '          severity: warning') } },
            @{ Name = 'annotations'; Edit = { param($text) $text.Replace(
                        '          summary: SentinelEDR operational scrape target is missing.',
                        '          summary: secret-sentinel') } },
            @{ Name = 'duplicate-key'; Edit = { param($text) $text.Replace(
                        'groups:', "groups:`ngroups: &secret-sentinel") } },
            @{ Name = 'rule-order'; Edit = { param($text) $text.Replace(
                        'instance="127.0.0.1:9100"', 'instance="[2001:db8::1]:9100"') } }
        )
        foreach ($mutation in $mutations) {
            Invoke-Rules $engine
            Rewrite-Rules $mutation.Edit
            Assert-ReadOnly $engine $mutation.Name
        }

        Invoke-Rules $engine
        $text = [IO.File]::ReadAllText($rulesFile, [Text.Encoding]::ASCII).Replace("`n", "`r`n")
        [IO.File]::WriteAllText($rulesFile, $text, [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'crlf'

        Invoke-Rules $engine
        $text = [IO.File]::ReadAllText($rulesFile, [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText($rulesFile, $text.Replace('managed file', "manag$([char]0x00e9)d file"),
            [Text.UTF8Encoding]::new($false))
        Assert-ReadOnly $engine 'non-ascii'

        Invoke-Rules $engine
        [IO.File]::AppendAllText($rulesFile, "`n", [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'extra-newline'

        Invoke-Rules $engine $yamlRulesFile
        $validYaml = Invoke-Validate $engine $yamlRulesFile
        if ($validYaml.Code -ne 0) { Fail 'yaml-extension' }

        [IO.File]::WriteAllText($oversizedFile, ('x' * 65537), [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'oversized' $oversizedFile

        Invoke-Rules $engine
        [IO.File]::Copy($rulesFile, $badExtension, $true)
        Assert-ReadOnly $engine 'bad-extension' $badExtension
        [IO.File]::Copy($rulesFile, $otherFile, $true)
        $otherBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $otherFile).Hash
        Assert-Unknown (Invoke-Validate $engine $otherFile) 'other-parent'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $otherFile).Hash -cne $otherBefore) {
            Fail 'other-parent-mutated'
        }
        Assert-Unknown (Invoke-Validate $engine 'relative.missing.rules.yml') 'relative'

        Invoke-Rules $engine
        [IO.File]::AppendAllText($inventoryFile, "secret: secret-sentinel`n", [Text.Encoding]::ASCII)
        $before = @(Get-Hashes)
        Assert-Unknown (Invoke-Validate $engine) 'inventory-drift'
        $after = @(Get-Hashes)
        if ($before[0] -cne $after[0] -or $before[1] -cne $after[1]) {
            Fail 'inventory-drift-mutated'
        }

        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.Name -match '\.(tmp|bak)$') { Fail 'temporary-residue' }
        }
    }

    Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULES_VALIDATION_CONTRACT_OK'
} finally {
    Remove-TestTree $otherRoot
    Remove-TestTree $testRoot
}
