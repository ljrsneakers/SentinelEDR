[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR operational Prometheus rules validation contract test failed: $Category"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) "sedr-prom-rules-validate-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($testRoot)
$ruleFile = Join-Path $testRoot 'sentineledr-operational.rules.yml'
$yamlRuleFile = Join-Path $testRoot 'sentineledr-operational.rules.yaml'
$oversizedFile = Join-Path $testRoot 'oversized.rules.yml'
$foreignFile = Join-Path $testRoot 'foreign.rules.yml'
$generator = Join-Path $PSScriptRoot 'New-SentinelEDROperationalPrometheusRules.ps1'
$validator = Join-Path $PSScriptRoot 'Test-SentinelEDROperationalPrometheusRules.ps1'

function Invoke-Generate([string]$Engine, [string]$Path = $ruleFile) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        Remove-Item -LiteralPath $Path -Force
    }
    $output = @(& $Engine -NoProfile -File $generator `
        -StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 `
        -UnknownForSeconds 180 -StaleForSeconds 120 `
        -UnknownSeverity warning -StaleSeverity critical -OutputFile $Path 2>$null)
    if ($LASTEXITCODE -ne 0 -or ($output -join "`n") -cne
        'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULES_WRITTEN') { Fail 'generate' }
}

function Invoke-Validate([string]$Engine, [string]$Path = $ruleFile,
    [int]$StaleAfter = 300, [string]$UnknownSeverity = 'warning') {
    $output = @(& $Engine -NoProfile -File $validator -RulesFile $Path `
        -StaleAfterSeconds $StaleAfter -WarningForSeconds 120 -CriticalForSeconds 60 `
        -UnknownForSeconds 180 -StaleForSeconds 120 `
        -UnknownSeverity $UnknownSeverity -StaleSeverity critical 2>$null)
    return [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($output -join "`n") }
}

function Assert-Unknown($Result, [string]$Category) {
    if ($Result.Code -ne 3 -or $Result.Text -cne
        'SENTINELEDR PROMETHEUS RULES UNKNOWN - managed rules unavailable or invalid') {
        Fail $Category
    }
}

function Assert-ReadOnly([string]$Engine, [string]$Category,
    [string]$Path = $ruleFile, [int]$StaleAfter = 300,
    [string]$UnknownSeverity = 'warning') {
    $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash
    $result = Invoke-Validate $Engine $Path $StaleAfter $UnknownSeverity
    $after = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash
    if ($before -cne $after) { Fail "$Category-mutated" }
    Assert-Unknown $result $Category
    if ($result.Text -match 'secret-sentinel') { Fail "$Category-leak" }
}

function Rewrite([scriptblock]$Transform) {
    $text = [IO.File]::ReadAllText($ruleFile, [Text.Encoding]::ASCII)
    $updated = & $Transform $text
    if ($updated -ceq $text) { Fail 'rewrite-noop' }
    [IO.File]::WriteAllText($ruleFile, $updated, [Text.Encoding]::ASCII)
}

$engines = [Collections.Generic.List[string]]::new()
foreach ($name in @('pwsh','pwsh.exe','powershell.exe')) {
    $command = Get-Command $name -ErrorAction SilentlyContinue
    if ($null -ne $command -and -not $engines.Contains($command.Source)) { $engines.Add($command.Source) }
}
if ($engines.Count -lt 1) { Fail 'engine-missing' }

try {
    foreach ($engine in $engines) {
        Invoke-Generate $engine
        $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $ruleFile).Hash
        $valid = Invoke-Validate $engine
        $after = (Get-FileHash -Algorithm SHA256 -LiteralPath $ruleFile).Hash
        if ($valid.Code -ne 0 -or $before -cne $after -or $valid.Text -cne
            'SENTINELEDR PROMETHEUS RULES OK - stale_after=300s; warning_for=120s; critical_for=60s; unknown_for=180s,warning; stale_for=120s,critical') {
            Fail 'valid'
        }

        Assert-ReadOnly $engine 'threshold-mismatch' $ruleFile 301
        Assert-ReadOnly $engine 'severity-mismatch' $ruleFile 300 'critical'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace(
                'expr: sentineledr_operational_status_code == 2',
                'expr: vector(1) # secret-sentinel') }
        Assert-ReadOnly $engine 'expression'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace('for: 120s', 'for: 121s') }
        Assert-ReadOnly $engine 'for'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace(
                'summary: SentinelEDR operational status is warning.',
                'summary: secret-sentinel') }
        Assert-ReadOnly $engine 'annotation'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace(
                'severity: critical', 'severity: warning') }
        Assert-ReadOnly $engine 'severity'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace(
                'groups:', "groups:`nsecret: secret-sentinel") }
        Assert-ReadOnly $engine 'extra-key'

        Invoke-Generate $engine
        Rewrite { param($text) "groups:`n" + $text }
        Assert-ReadOnly $engine 'duplicate-key'

        Invoke-Generate $engine
        Rewrite { param($text) $text.Replace(
                'name: sentineledr-operational',
                'name: &secret sentineledr-operational') }
        Assert-ReadOnly $engine 'anchor'

        Invoke-Generate $engine
        $text = [IO.File]::ReadAllText($ruleFile, [Text.Encoding]::ASCII).Replace("`n", "`r`n")
        [IO.File]::WriteAllText($ruleFile, $text, [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'crlf'

        Invoke-Generate $engine
        $text = [IO.File]::ReadAllText($ruleFile, [Text.Encoding]::ASCII)
        $nonASCII = 'warn' + [char]0x00e9 + '.'
        [IO.File]::WriteAllText($ruleFile, $text.Replace('warning.', $nonASCII),
            [Text.UTF8Encoding]::new($false))
        Assert-ReadOnly $engine 'non-ascii'

        Invoke-Generate $engine
        [IO.File]::AppendAllText($ruleFile, "`n", [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'extra-newline'

        Invoke-Generate $engine $yamlRuleFile
        $validYaml = Invoke-Validate $engine $yamlRuleFile
        if ($validYaml.Code -ne 0) { Fail 'yaml-extension' }

        [IO.File]::WriteAllText($oversizedFile, ('x' * 65537), [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'oversized' $oversizedFile

        [IO.File]::WriteAllText($foreignFile, "secret-sentinel`n", [Text.Encoding]::ASCII)
        Assert-ReadOnly $engine 'foreign' $foreignFile

        Assert-Unknown (Invoke-Validate $engine 'relative.rules.yml') 'relative'
    }

    Write-Output 'SENTINELEDR_OPERATIONAL_PROMETHEUS_RULES_VALIDATION_CONTRACT_TEST_OK'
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
