[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus missing rules contract failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-missing-$([Guid]::NewGuid().ToString('N'))"
$otherRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-missing-other-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
[void][IO.Directory]::CreateDirectory($otherRoot)
$inventoryFile = Join-Path $testRoot 'sentineledr-operational.inventory.yml'
$rulesFile = Join-Path $testRoot 'sentineledr-operational.missing.rules.yml'
$yamlRulesFile = Join-Path $testRoot 'sentineledr-operational.missing.rules.yaml'
$foreignFile = Join-Path $testRoot 'foreign.missing.rules.yml'
$invalidManagedFile = Join-Path $testRoot 'invalid-managed.missing.rules.yml'
$badExtension = Join-Path $testRoot 'sentineledr-operational.rules.yml'
$otherFile = Join-Path $otherRoot 'sentineledr-operational.missing.rules.yml'
$bigInventoryFile = Join-Path $testRoot 'large.inventory.yml'
$bigRulesFile = Join-Path $testRoot 'large.missing.rules.yml'
$inventoryGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusInventory.ps1'
$rulesGenerator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusMissingRules.ps1'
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

function Get-InventoryCommand([string[]]$Expected, [string]$Path) {
    return "& $(Quote-Literal $inventoryGenerator) -JobName sentineledr-operational " +
        "-ExpectedInstance $(Get-ArrayLiteral $Expected) -Scheme http " +
        "-ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 -OutputFile $(Quote-Literal $Path)"
}

function Invoke-Inventory([string]$Engine, [string[]]$Expected = $instances,
    [string]$Path = $inventoryFile) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) { Remove-Item -LiteralPath $Path -Force }
    $result = Invoke-Encoded $Engine (Get-InventoryCommand $Expected $Path)
    if ($result.Code -ne 0 -or $result.Text -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_INVENTORY_WRITTEN') { Fail 'inventory-generate' }
}

function Get-RulesCommand([string[]]$Expected = $instances, [string]$InventoryPath = $inventoryFile,
    [string]$OutputPath = '', [int]$MissingFor = 120, [string]$Severity = 'critical') {
    $command = "& $(Quote-Literal $rulesGenerator) -InventoryFile $(Quote-Literal $InventoryPath) " +
        "-JobName sentineledr-operational -ExpectedInstance $(Get-ArrayLiteral $Expected) " +
        "-Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 " +
        "-MissingForSeconds $MissingFor -MissingSeverity $(Quote-Literal $Severity)"
    if (-not [string]::IsNullOrEmpty($OutputPath)) {
        $command += " -OutputFile $(Quote-Literal $OutputPath)"
    }
    return $command
}

function Invoke-Rules([string]$Engine, [string[]]$Expected = $instances,
    [string]$InventoryPath = $inventoryFile, [string]$OutputPath = '',
    [int]$MissingFor = 120, [string]$Severity = 'critical') {
    return Invoke-Encoded $Engine (Get-RulesCommand $Expected $InventoryPath $OutputPath `
            $MissingFor $Severity)
}

function Assert-Failure($Result, [string]$Category) {
    if (($Result.Code -ne 1 -and $Result.Code -ne 4) -or
        -not [string]::IsNullOrEmpty($Result.Text)) { Fail $Category }
}

function Assert-Rules([string]$Text, [int]$MissingFor = 120,
    [string]$Severity = 'critical') {
    $inventoryHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $inventoryFile).Hash.ToLowerInvariant()
    if (-not $Text.StartsWith(
            "# SentinelEDR operational Prometheus per-instance missing rules v1 - managed file`n" +
            "# inventory_sha256: $inventoryHash`n", [StringComparison]::Ordinal)) {
        Fail 'inventory-hash'
    }
    foreach ($instance in $canonicalInstances) {
        $expr = "        expr: absent(up{job=`"sentineledr-operational`",instance=`"$instance`"})"
        $label = "          sentineledr_expected_instance: '$instance'"
        if ([regex]::Matches($Text, [regex]::Escape($expr)).Count -ne 1 -or
            [regex]::Matches($Text, [regex]::Escape($label)).Count -ne 1) {
            Fail "instance-rule-$instance"
        }
    }
    $ruleCount = [regex]::Matches($Text, '(?m)^      - alert: SentinelEDROperationalTargetMissing$').Count
    $exprLines = @($Text -split "`n" | Where-Object { $_.StartsWith('        expr: ') })
    if ($ruleCount -ne 4 -or $exprLines.Count -ne 4 -or
        [regex]::Matches($Text, "(?m)^        for: ${MissingFor}s$").Count -ne 4 -or
        [regex]::Matches($Text, "(?m)^          severity: $Severity$").Count -ne 4 -or
        [regex]::Matches($Text, '(?m)^          sentineledr_job: ''sentineledr-operational''$').Count -ne 4 -or
        [regex]::Matches($Text, '(?m)^          summary: SentinelEDR operational scrape target is missing\.$').Count -ne 4) {
        Fail 'rule-counts'
    }
    foreach ($line in $exprLines) {
        if ($line -cnotmatch '^        expr: absent\(up\{job="sentineledr-operational",instance="[^"}]+"\}\)$') {
            Fail 'expression-shape'
        }
        foreach ($forbidden in @('=~', '!~', ' or ', '== 0')) {
            if ($line.Contains($forbidden)) { Fail "forbidden-expr-$forbidden" }
        }
    }
    foreach ($forbidden in @('scrape_configs:', 'static_configs:', 'rule_files:',
            'alertmanager', 'reload')) {
        if ($Text.Contains($forbidden)) { Fail "forbidden-$forbidden" }
    }
    $positions = @($canonicalInstances | ForEach-Object { $Text.IndexOf($_, [StringComparison]::Ordinal) })
    for ($index = 1; $index -lt $positions.Count; $index++) {
        if ($positions[$index] -le $positions[$index - 1]) { Fail 'instance-order' }
    }
    if ($Text -match "`r" -or $Text -notmatch '^[\x09\x0a\x20-\x7e]+$' -or
        [Text.Encoding]::ASCII.GetByteCount($Text) -gt 65536) { Fail 'encoding' }
}

function Assert-ManagedFile([string]$Path, [int]$MissingFor = 120,
    [string]$Severity = 'critical') {
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -gt 65536 -or $bytes[$bytes.Length - 1] -ne 10 -or
        ($bytes.Length -gt 1 -and $bytes[$bytes.Length - 2] -eq 10)) { Fail 'managed-shape' }
    Assert-Rules ([Text.Encoding]::ASCII.GetString($bytes)) $MissingFor $Severity
}

function Assert-DirectFailureCode([string]$Engine) {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine -NoProfile -File $rulesGenerator `
            -InventoryFile 'relative.inventory.yml' -JobName sentineledr `
            -ExpectedInstance 'node.example.com:9100' -Scheme http `
            -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 `
            -MissingForSeconds 120 -MissingSeverity critical 2>$null)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    if ($code -ne 4 -or $output.Count -ne 0) { Fail 'direct-failure-code' }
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
        Assert-DirectFailureCode $engine
        Invoke-Inventory $engine
        $preview = Invoke-Rules $engine
        if ($preview.Code -ne 0) { Fail 'preview-code' }
        Assert-Rules $preview.Text

        $alternate = @('[2001:db8::1]:9100', '127.0.0.1:9100',
            'node-b.example.com.:9100', 'NODE-A.EXAMPLE.COM:9100')
        $alternatePreview = Invoke-Rules $engine $alternate
        if ($alternatePreview.Code -ne 0 -or $alternatePreview.Text -cne $preview.Text) {
            Fail 'canonical-input'
        }

        $written = Invoke-Rules $engine $instances $inventoryFile $rulesFile
        if ($written.Code -ne 0 -or $written.Text -cne
            'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULES_WRITTEN') { Fail 'write-code' }
        Assert-ManagedFile $rulesFile

        $rewritten = Invoke-Rules $engine $instances $inventoryFile $rulesFile 300 'warning'
        if ($rewritten.Code -ne 0) { Fail 'managed-rewrite' }
        Assert-ManagedFile $rulesFile 300 'warning'

        $yamlWritten = Invoke-Rules $engine $instances $inventoryFile $yamlRulesFile
        if ($yamlWritten.Code -ne 0) { Fail 'yaml-extension' }
        Assert-ManagedFile $yamlRulesFile

        $rulesBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $rulesFile).Hash
        Assert-Failure (Invoke-Rules $engine @($instances[0..2]) $inventoryFile $rulesFile) `
            'inventory-parameter-mismatch'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $rulesFile).Hash -cne $rulesBefore) {
            Fail 'inventory-parameter-mutated'
        }

        [IO.File]::AppendAllText($inventoryFile, "secret: secret-sentinel`n", [Text.Encoding]::ASCII)
        $inventoryBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $inventoryFile).Hash
        Assert-Failure (Invoke-Rules $engine $instances $inventoryFile $rulesFile) 'inventory-drift'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $inventoryFile).Hash -cne $inventoryBefore -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $rulesFile).Hash -cne $rulesBefore) {
            Fail 'inventory-drift-mutated'
        }
        Invoke-Inventory $engine

        Assert-Failure (Invoke-Rules $engine @($instances + 'node-b.example.com.:9100')) `
            'duplicate-instance'

        [IO.File]::WriteAllText($foreignFile, "do-not-overwrite secret-sentinel`n",
            [Text.Encoding]::ASCII)
        $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $foreignFile).Hash
        Assert-Failure (Invoke-Rules $engine $instances $inventoryFile $foreignFile) 'foreign'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $foreignFile).Hash -cne $before) {
            Fail 'foreign-mutated'
        }
        Remove-Item -LiteralPath $foreignFile -Force

        $invalidText = "# SentinelEDR operational Prometheus per-instance missing rules v1 - managed file`r`n" +
            "secret-sentinel`r`n"
        [IO.File]::WriteAllText($invalidManagedFile, $invalidText, [Text.Encoding]::ASCII)
        $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $invalidManagedFile).Hash
        Assert-Failure (Invoke-Rules $engine $instances $inventoryFile $invalidManagedFile) `
            'invalid-managed'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $invalidManagedFile).Hash -cne $before) {
            Fail 'invalid-managed-mutated'
        }
        Remove-Item -LiteralPath $invalidManagedFile -Force

        Assert-Failure (Invoke-Rules $engine $instances $inventoryFile 'relative.missing.rules.yml') `
            'relative-output'
        Assert-Failure (Invoke-Rules $engine $instances $inventoryFile $badExtension) 'extension'
        Assert-Failure (Invoke-Rules $engine $instances $inventoryFile $otherFile) 'other-parent'

        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.Name -match '\.(tmp|bak)$') { Fail 'temporary-residue' }
        }
    }

    $bigInstances = @(1..254 | ForEach-Object { "10.0.0.$($_):9100" }) +
        @('10.0.1.1:9100', '10.0.1.2:9100')
    Invoke-Inventory $engines[0] $bigInstances $bigInventoryFile
    Assert-Failure (Invoke-Rules $engines[0] $bigInstances $bigInventoryFile $bigRulesFile) `
        'rule-budget'
    if (Test-Path -LiteralPath $bigRulesFile) { Fail 'rule-budget-created' }

    Invoke-Inventory $engines[0]
    $raceOut1 = Join-Path $testRoot 'race-1.out'
    $raceOut2 = Join-Path $testRoot 'race-2.out'
    $raceErr1 = Join-Path $testRoot 'race-1.err'
    $raceErr2 = Join-Path $testRoot 'race-2.err'
    $raceCommand = Get-RulesCommand $instances $inventoryFile $rulesFile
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
    Assert-ManagedFile $rulesFile
    if (@(Get-ChildItem -LiteralPath $testRoot -Force | Where-Object {
                $_.Name -match '\.(tmp|bak)$'
            }).Count -ne 0) { Fail 'concurrent-residue' }

    Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_MISSING_RULES_CONTRACT_OK'
} finally {
    Remove-TestTree $otherRoot
    Remove-TestTree $testRoot
}
