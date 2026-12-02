[CmdletBinding()]
param(
    [string]$UnitPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Category) {
    throw "SentinelEDR systemd unit contract test failed: $Category"
}

if ([string]::IsNullOrWhiteSpace($UnitPath)) {
    $UnitPath = Join-Path $PSScriptRoot 'deploy\systemd\security-agent.service'
}
$resolved = [IO.Path]::GetFullPath($UnitPath)
if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) { Fail 'unit-missing' }
$info = Get-Item -LiteralPath $resolved -Force
if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $info.Length -lt 2 -or $info.Length -gt 65536) { Fail 'unit-file' }

$section = ''
$directives = [Collections.Generic.List[object]]::new()
foreach ($raw in [IO.File]::ReadAllLines($resolved, [Text.Encoding]::UTF8)) {
    $line = $raw.Trim()
    if ($line.Length -eq 0 -or $line.StartsWith('#')) { continue }
    if ($line -match '^\[([A-Za-z]+)\]$') {
        $section = $Matches[1]
        continue
    }
    if ($section.Length -eq 0 -or $line -notmatch '^([A-Za-z][A-Za-z0-9]*)=(.*)$') {
        Fail 'unit-shape'
    }
    $directives.Add([pscustomobject]@{
        Section = $section
        Name = $Matches[1]
        Value = $Matches[2]
    })
}

function Require-Exact([string]$Section, [string]$Name, [string]$Value) {
    $matches = @($directives | Where-Object { $_.Name -ceq $Name })
    if ($matches.Count -ne 1 -or $matches[0].Section -cne $Section -or
        $matches[0].Value -cne $Value) { Fail "directive-$Name" }
}

Require-Exact 'Unit' 'StartLimitIntervalSec' '60'
Require-Exact 'Unit' 'StartLimitBurst' '10'
Require-Exact 'Service' 'Type' 'notify'
Require-Exact 'Service' 'Restart' 'always'
Require-Exact 'Service' 'WatchdogSec' '30'
Require-Exact 'Service' 'NotifyAccess' 'main'

Write-Output 'SENTINELEDR_SYSTEMD_UNIT_CONTRACT_OK'
