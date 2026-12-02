[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus inventory contract failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-inventory-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
$inventoryFile = Join-Path $testRoot 'sentineledr-operational.inventory.yml'
$yamlInventoryFile = Join-Path $testRoot 'sentineledr-operational.inventory.yaml'
$foreignFile = Join-Path $testRoot 'foreign.inventory.yml'
$invalidManagedFile = Join-Path $testRoot 'invalid-managed.inventory.yml'
$oversizedFile = Join-Path $testRoot 'oversized.inventory.yml'
$badExtension = Join-Path $testRoot 'sentineledr-operational.yml'
$generator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusInventory.ps1'

function Quote-Literal([string]$Value) {
    return "'$($Value.Replace("'", "''"))'"
}

function Get-CommandText([string]$Job, [string[]]$Instances, [string]$TargetScheme,
    [int]$Interval, [int]$Timeout, [string]$OutputPath = '') {
    $quotedInstances = @($Instances | ForEach-Object { Quote-Literal $_ })
    $command = "& $(Quote-Literal $generator) -JobName $(Quote-Literal $Job) " +
        "-ExpectedInstance @($($quotedInstances -join ',')) " +
        "-Scheme $(Quote-Literal $TargetScheme) -ScrapeIntervalSeconds $Interval " +
        "-ScrapeTimeoutSeconds $Timeout"
    if (-not [string]::IsNullOrEmpty($OutputPath)) {
        $command += " -OutputFile $(Quote-Literal $OutputPath)"
    }
    return $command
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

function Invoke-Generator([string]$Engine, [string[]]$Instances,
    [string]$OutputPath = '', [string]$Job = 'sentineledr-operational',
    [string]$TargetScheme = 'http', [int]$Interval = 60, [int]$Timeout = 10) {
    return Invoke-Encoded $Engine (Get-CommandText $Job $Instances $TargetScheme `
            $Interval $Timeout $OutputPath)
}

function Assert-Failure($Result, [string]$Category) {
    if (($Result.Code -ne 1 -and $Result.Code -ne 4) -or
        -not [string]::IsNullOrEmpty($Result.Text)) { Fail $Category }
}

function Assert-DirectFailureCode([string]$Engine) {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Engine -NoProfile -File $generator -JobName sentineledr `
            -ExpectedInstance 'bad..name:9100' -Scheme http `
            -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 2>$null)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    if ($code -ne 4 -or $output.Count -ne 0) { Fail 'direct-failure-code' }
}

function Assert-Inventory([string]$Text, [string]$TargetScheme = 'http',
    [int]$Interval = 60, [int]$Timeout = 10) {
    $expectedPrefix = @(
        '# SentinelEDR operational Prometheus target inventory v1 - managed file',
        '# Declaration only; this file does not configure or probe Prometheus targets.',
        '# Authentication, TLS material, labels, relabeling, and URL parameters are not accepted.',
        'schema: sentineledr-operational-target-inventory/v1',
        'job_name: sentineledr-operational',
        "scheme: $TargetScheme",
        'metrics_path: /metrics',
        "scrape_interval: ${Interval}s",
        "scrape_timeout: ${Timeout}s",
        'expected_instances:',
        "  - '127.0.0.1:9100'",
        "  - '[2001:db8::1]:9100'",
        "  - 'node-a.example.com:9100'",
        "  - 'node-b.example.com:9100'"
    ) -join "`n"
    if (-not $Text.StartsWith($expectedPrefix, [StringComparison]::Ordinal)) {
        Fail 'inventory-content'
    }
    if ($Text -match '(?m)^\s*(scrape_configs|static_configs|targets|labels|relabel_configs|authorization|bearer_token|password|proxy_url|params):' -or
        $Text -match '(?m)^\s*(up|absent)\s*[:(]') { Fail 'inventory-forbidden-field' }
    if ($Text -match "`r" -or $Text -notmatch '^[\x09\x0a\x20-\x7e]+$' -or
        [Text.Encoding]::ASCII.GetByteCount($Text) -gt 65536) { Fail 'inventory-encoding' }
}

function Assert-ManagedFile([string]$Path, [string]$TargetScheme = 'http',
    [int]$Interval = 60, [int]$Timeout = 10) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Fail 'managed-missing' }
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -gt 65536 -or $bytes[$bytes.Length - 1] -ne 10 -or
        ($bytes.Length -gt 1 -and $bytes[$bytes.Length - 2] -eq 10)) { Fail 'managed-shape' }
    foreach ($byte in $bytes) {
        if ($byte -eq 13 -or $byte -gt 127 -or ($byte -lt 32 -and $byte -ne 10)) {
            Fail 'managed-encoding'
        }
    }
    Assert-Inventory ([Text.Encoding]::ASCII.GetString($bytes)) $TargetScheme $Interval $Timeout
}

$engines = [Collections.Generic.List[string]]::new()
foreach ($name in @('pwsh', 'pwsh.exe', 'powershell.exe')) {
    $command = Get-Command $name -ErrorAction SilentlyContinue
    if ($null -ne $command -and -not $engines.Contains($command.Source)) { $engines.Add($command.Source) }
}
if ($engines.Count -lt 1) { Fail 'engine-missing' }

$instances = @('NODE-B.EXAMPLE.COM:9100', 'node-a.example.com.:9100',
    '127.1:09100', '[2001:0db8:0:0:0:0:0:1]:9100')

try {
    foreach ($engine in $engines) {
        Assert-DirectFailureCode $engine
        $preview = Invoke-Generator $engine $instances
        if ($preview.Code -ne 0) { Fail 'preview-code' }
        Assert-Inventory $preview.Text
        $reversed = Invoke-Generator $engine @($instances[3], $instances[2], $instances[1], $instances[0])
        if ($reversed.Code -ne 0 -or $reversed.Text -cne $preview.Text) { Fail 'deterministic-order' }

        $written = Invoke-Generator $engine $instances $inventoryFile
        if ($written.Code -ne 0 -or $written.Text -cne
            'SENTINELEDR_OPERATIONAL_PROMETHEUS_INVENTORY_WRITTEN') { Fail 'write-code' }
        Assert-ManagedFile $inventoryFile

        $rewritten = Invoke-Generator $engine $instances $inventoryFile `
            'sentineledr-operational' 'HTTPS' 120 15
        if ($rewritten.Code -ne 0) { Fail 'managed-rewrite' }
        Assert-ManagedFile $inventoryFile 'https' 120 15

        $yamlWritten = Invoke-Generator $engine $instances $yamlInventoryFile
        if ($yamlWritten.Code -ne 0) { Fail 'yaml-extension' }
        Assert-ManagedFile $yamlInventoryFile

        foreach ($duplicate in @(
                @('NODE.EXAMPLE.COM:9100', 'node.example.com.:9100'),
                @('127.1:9100', '127.0.0.1:09100'),
                @('192.0.2.1:9100', '[::ffff:192.0.2.1]:9100'))) {
            Assert-Failure (Invoke-Generator $engine $duplicate) 'canonical-duplicate'
        }

        $badCases = @(
            [pscustomobject]@{ Instances = @('node.example.com:9100'); Job = 'BadJob'; Scheme = 'http'; Interval = 60; Timeout = 10 },
            [pscustomobject]@{ Instances = @('node.example.com:9100'); Job = 'sentineledr'; Scheme = 'ftp'; Interval = 60; Timeout = 10 },
            [pscustomobject]@{ Instances = @('node.example.com:9100'); Job = 'sentineledr'; Scheme = 'http'; Interval = 60; Timeout = 60 },
            [pscustomobject]@{ Instances = @('node.example.com:0'); Job = 'sentineledr'; Scheme = 'http'; Interval = 60; Timeout = 10 },
            [pscustomobject]@{ Instances = @('node.example.com:65536'); Job = 'sentineledr'; Scheme = 'http'; Interval = 60; Timeout = 10 },
            [pscustomobject]@{ Instances = @('2001:db8::1:9100'); Job = 'sentineledr'; Scheme = 'http'; Interval = 60; Timeout = 10 },
            [pscustomobject]@{ Instances = @('[node.example.com]:9100'); Job = 'sentineledr'; Scheme = 'http'; Interval = 60; Timeout = 10 },
            [pscustomobject]@{ Instances = @('bad_name:9100'); Job = 'sentineledr'; Scheme = 'http'; Interval = 60; Timeout = 10 },
            [pscustomobject]@{ Instances = @('bad..name:9100'); Job = 'sentineledr'; Scheme = 'http'; Interval = 60; Timeout = 10 },
            [pscustomobject]@{ Instances = @(' node.example.com:9100'); Job = 'sentineledr'; Scheme = 'http'; Interval = 60; Timeout = 10 },
            [pscustomobject]@{ Instances = @('999.999.999.999:9100'); Job = 'sentineledr'; Scheme = 'http'; Interval = 60; Timeout = 10 },
            [pscustomobject]@{ Instances = @('[fe80::1%3]:9100'); Job = 'sentineledr'; Scheme = 'http'; Interval = 60; Timeout = 10 },
            [pscustomobject]@{ Instances = @('0.0.0.0:9100'); Job = 'sentineledr'; Scheme = 'http'; Interval = 60; Timeout = 10 },
            [pscustomobject]@{ Instances = @('[::]:9100'); Job = 'sentineledr'; Scheme = 'http'; Interval = 60; Timeout = 10 },
            [pscustomobject]@{ Instances = @('224.0.0.1:9100'); Job = 'sentineledr'; Scheme = 'http'; Interval = 60; Timeout = 10 },
            [pscustomobject]@{ Instances = @('node.example.com:9100?token=secret-sentinel'); Job = 'sentineledr'; Scheme = 'http'; Interval = 60; Timeout = 10 }
        )
        foreach ($case in $badCases) {
            Assert-Failure (Invoke-Generator $engine $case.Instances '' $case.Job $case.Scheme `
                    $case.Interval $case.Timeout) 'invalid-input'
        }

        $tooMany = @(1..257 | ForEach-Object { "node-$($_.ToString('000')).example.com:9100" })
        Assert-Failure (Invoke-Generator $engine $tooMany) 'instance-count'

        $largeCommand = "`$items = @(1..256 | ForEach-Object { " +
            "'n' + `$_.ToString('000') + ('a' * 55) + '.' + ('b' * 63) + '.' + " +
            "('c' * 63) + '.' + ('d' * 61) + ':9100' }); " +
            "& $(Quote-Literal $generator) -JobName sentineledr-operational " +
            "-ExpectedInstance `$items -Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 " +
            "-OutputFile $(Quote-Literal $oversizedFile)"
        Assert-Failure (Invoke-Encoded $engine $largeCommand) 'output-budget'
        if (Test-Path -LiteralPath $oversizedFile) { Fail 'output-budget-created' }

        [IO.File]::WriteAllText($foreignFile, "do-not-overwrite secret-sentinel`n",
            [Text.Encoding]::ASCII)
        $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $foreignFile).Hash
        Assert-Failure (Invoke-Generator $engine $instances $foreignFile) 'foreign-code'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $foreignFile).Hash -cne $before) {
            Fail 'foreign-mutated'
        }
        Remove-Item -LiteralPath $foreignFile -Force

        $invalidText = "# SentinelEDR operational Prometheus target inventory v1 - managed file`r`n" +
            "secret-sentinel`r`n"
        [IO.File]::WriteAllText($invalidManagedFile, $invalidText, [Text.Encoding]::ASCII)
        $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $invalidManagedFile).Hash
        Assert-Failure (Invoke-Generator $engine $instances $invalidManagedFile) 'invalid-managed'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $invalidManagedFile).Hash -cne $before) {
            Fail 'invalid-managed-mutated'
        }
        Remove-Item -LiteralPath $invalidManagedFile -Force

        Assert-Failure (Invoke-Generator $engine $instances 'relative.inventory.yml') 'relative'
        Assert-Failure (Invoke-Generator $engine $instances $badExtension) 'extension'

        foreach ($artifact in @(Get-ChildItem -LiteralPath $testRoot -Force)) {
            if ($artifact.Name -match '\.(tmp|bak)$') { Fail 'temporary-residue' }
        }
    }

    $raceOut1 = Join-Path $testRoot 'race-1.out'
    $raceOut2 = Join-Path $testRoot 'race-2.out'
    $raceErr1 = Join-Path $testRoot 'race-1.err'
    $raceErr2 = Join-Path $testRoot 'race-2.err'
    $raceCommand = Get-CommandText 'sentineledr-operational' $instances 'http' 60 10 $inventoryFile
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
    Assert-ManagedFile $inventoryFile
    if (@(Get-ChildItem -LiteralPath $testRoot -Force | Where-Object {
                $_.Name -match '\.(tmp|bak)$'
            }).Count -ne 0) { Fail 'concurrent-residue' }

    Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_INVENTORY_CONTRACT_OK'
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
