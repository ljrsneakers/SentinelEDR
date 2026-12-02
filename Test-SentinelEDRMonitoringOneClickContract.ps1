[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$installer = Join-Path $repoRoot 'Install-SentinelEDR.ps1'

function Fail([string]$Category) {
    throw "SentinelEDR monitoring one-click contract failed: $Category"
}

$cmdFiles = @(Get-ChildItem -LiteralPath $repoRoot -File -Filter '*.cmd')
$monitoringWrappers = @($cmdFiles | Where-Object {
    [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($_.FullName)).Contains(
        'Installation with optional monitoring failed.')
})
$coreWrappers = @($cmdFiles | Where-Object {
    $text = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($_.FullName))
    $text.Contains('Install-SentinelEDR.ps1" %*') -and -not $text.Contains('-WithMonitoring')
})
if ($monitoringWrappers.Count -ne 1 -or $coreWrappers.Count -ne 1 -or
    -not (Test-Path -LiteralPath $installer -PathType Leaf)) { Fail 'fixture-missing' }
$wrapper = $monitoringWrappers[0].FullName
$coreWrapper = $coreWrappers[0].FullName
$coreHashBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $coreWrapper).Hash

$wrapperBytes = [IO.File]::ReadAllBytes($wrapper)
if (@($wrapperBytes | Where-Object { $_ -gt 127 }).Count -ne 0) { Fail 'wrapper-non-ascii' }
$wrapperText = [Text.Encoding]::ASCII.GetString($wrapperBytes)
if ($wrapperText -match '(?<!\r)\n' -or $wrapperText -notmatch '\r\n' -or
    $wrapperText -notmatch '(?m)^powershell\.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-SentinelEDR\.ps1" -WithMonitoring %\*\r?$' -or
    ([regex]::Matches($wrapperText, '(?i)-WithMonitoring').Count -ne 1) -or
    $wrapperText -match '(?i)(password|secret|token|echo\s+%\*)') { Fail 'wrapper-shape' }
$coreBytes = [IO.File]::ReadAllBytes($coreWrapper)
$coreText = [Text.Encoding]::ASCII.GetString($coreBytes)
if (@($coreBytes | Where-Object { $_ -gt 127 }).Count -ne 0 -or
    $coreText -match '(?<!\r)\n' -or $coreText -notmatch '\r\n' -or
    $coreText.Contains('-WithMonitoring')) { Fail 'core-wrapper-drift' }

$realDocker = (Get-Command docker -ErrorAction Stop).Source
$runningBefore = @(& $realDocker ps -q)
if ($LASTEXITCODE -ne 0) { Fail 'runtime-snapshot' }
$imagesBefore = @(& $realDocker image ls --format '{{.ID}}|{{.Repository}}:{{.Tag}}')
if ($LASTEXITCODE -ne 0) { Fail 'image-snapshot' }

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('sedr monitoring one-click ' + [Guid]::NewGuid().ToString('N'))
$copyRoot = Join-Path $testRoot 'repo'
$fakeBin = Join-Path $testRoot 'bin'
$captureLog = Join-Path $testRoot 'powershell-arguments.log'
[IO.Directory]::CreateDirectory($fakeBin) | Out-Null
[IO.Directory]::CreateDirectory($copyRoot) | Out-Null
$copyWrapper = Join-Path $copyRoot ([IO.Path]::GetFileName($wrapper))
[IO.File]::Copy($wrapper, $copyWrapper)
[IO.File]::Copy($installer, (Join-Path $copyRoot 'Install-SentinelEDR.ps1'))
$sourceFile = Join-Path $testRoot 'CaptureArguments.cs'
$fakePowerShell = Join-Path $fakeBin 'powershell.exe'
$captureSource = @'
using System;
using System.IO;

public static class CaptureArguments
{
    public static int Main(string[] args)
    {
        File.WriteAllLines(Environment.GetEnvironmentVariable("SENTINELEDR_FAKE_PS_LOG"), args);
        int code;
        return Int32.TryParse(Environment.GetEnvironmentVariable("SENTINELEDR_FAKE_PS_EXIT"), out code) ? code : 0;
    }
}
'@
[IO.File]::WriteAllText($sourceFile, $captureSource, [Text.Encoding]::ASCII)
$windowsRoot = [Environment]::GetEnvironmentVariable('SystemRoot', 'Process')
if ([string]::IsNullOrEmpty($windowsRoot)) {
    $windowsRoot = [Environment]::GetEnvironmentVariable('SystemRoot', 'Machine')
}
if ([string]::IsNullOrEmpty($windowsRoot)) { Fail 'windows-root-missing' }
$csc = @(
    (Join-Path $windowsRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
    (Join-Path $windowsRoot 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if ([string]::IsNullOrEmpty($csc)) { Fail 'compiler-missing' }
$compileOutput = @(& $csc /nologo /target:exe "/out:$fakePowerShell" $sourceFile 2>&1)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $fakePowerShell -PathType Leaf)) {
    Fail 'compiler-failed'
}

$oldPath = [Environment]::GetEnvironmentVariable('PATH', 'Process')
$oldLog = [Environment]::GetEnvironmentVariable('SENTINELEDR_FAKE_PS_LOG', 'Process')
$oldExit = [Environment]::GetEnvironmentVariable('SENTINELEDR_FAKE_PS_EXIT', 'Process')
try {
    [Environment]::SetEnvironmentVariable('PATH', ($fakeBin + [IO.Path]::PathSeparator + $oldPath), 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_FAKE_PS_LOG', $captureLog, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_FAKE_PS_EXIT', '0', 'Process')

    $output = @(& $copyWrapper -NoStart -NoBrowser -AdminUsername 'alpha beta' -AdminRole admin 2>&1)
    if ($LASTEXITCODE -ne 0) { Fail 'wrapper-success-exit' }
    $arguments = [IO.File]::ReadAllLines($captureLog)
    $expected = @('-NoProfile','-ExecutionPolicy','Bypass','-File',
        (Join-Path $copyRoot 'Install-SentinelEDR.ps1'),'-WithMonitoring','-NoStart','-NoBrowser',
        '-AdminUsername','alpha beta','-AdminRole','admin')
    if ($arguments.Count -ne $expected.Count -or
        (Compare-Object $arguments $expected -SyncWindow 0)) { Fail 'argument-forwarding' }
    if (($output -join "`n") -match '(?i)(password|secret|token)') { Fail 'success-output' }

    [Environment]::SetEnvironmentVariable('SENTINELEDR_FAKE_PS_EXIT', '7', 'Process')
    $failureCommand = 'call "{0}" <nul' -f $copyWrapper
    $failureOutput = @(& $env:ComSpec /d /c $failureCommand 2>&1)
    if ($LASTEXITCODE -ne 1 -or
        ($failureOutput -join "`n") -notmatch 'Installation with optional monitoring failed\.' -or
        ($failureOutput -join "`n") -match '(?i)(password|secret|token)') {
        Fail 'wrapper-failure-exit'
    }
}
finally {
    [Environment]::SetEnvironmentVariable('PATH', $oldPath, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_FAKE_PS_LOG', $oldLog, 'Process')
    [Environment]::SetEnvironmentVariable('SENTINELEDR_FAKE_PS_EXIT', $oldExit, 'Process')
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
}

$runningAfter = @(& $realDocker ps -q)
$imagesAfter = @(& $realDocker image ls --format '{{.ID}}|{{.Repository}}:{{.Tag}}')
if ((($runningBefore | Sort-Object) -join ',') -cne (($runningAfter | Sort-Object) -join ',') -or
    (($imagesBefore | Sort-Object) -join ',') -cne (($imagesAfter | Sort-Object) -join ',')) {
    Fail 'runtime-mutated'
}
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $coreWrapper).Hash -cne $coreHashBefore) {
    Fail 'core-wrapper-mutated'
}
Write-Output 'SENTINELEDR MONITORING ONE-CLICK CONTRACT OK'
