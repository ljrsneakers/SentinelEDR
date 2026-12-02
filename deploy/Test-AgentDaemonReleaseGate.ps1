[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail {
    throw 'SentinelEDR Agent daemon release gate failed'
}

function Invoke-GateContainer {
    param([Parameter(Mandatory)] [string[]]$Arguments)

    & docker @Arguments
    if ($LASTEXITCODE -ne 0) { Fail }
}

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$agentRoot = Join-Path $repositoryRoot 'agent'
$lintConfig = Join-Path $repositoryRoot '.golangci.yml'
if (-not (Test-Path -LiteralPath (Join-Path $agentRoot 'go.mod') -PathType Leaf) -or
    -not (Test-Path -LiteralPath $lintConfig -PathType Leaf)) {
    Fail
}
$lintBody = Get-Content -Raw -LiteralPath $lintConfig
if ($lintBody -notmatch '(?m)^version:\s*"2"\s*$') { Fail }

$mount = ($repositoryRoot -replace '\\', '/') + ':/src:ro'
$goImage = 'golang:1.22.12-bookworm'
$lintImage = 'golangci/golangci-lint:v2.12.2'
$moduleCache = 'sedr-m4412-agent-go-mod'
$buildCache = 'sedr-m4412-agent-go-cache'
$raceCache = 'sedr-m4412-agent-race-cache'
$lintCache = 'sedr-m4412-agent-lint-cache'

Invoke-GateContainer @(
    'run', '--rm', '-e', 'CGO_ENABLED=1', '-e', 'GOPROXY=https://goproxy.cn,direct',
    '-v', $mount, '-v', "${moduleCache}:/go/pkg/mod", '-v', "${buildCache}:/root/.cache/go-build",
    '-w', '/src/agent',
    $goImage, '/bin/sh', '-c',
    '/usr/local/go/bin/go test ./... && /usr/local/go/bin/go vet ./...'
)
Write-Output 'AGENT_DAEMON_GATE_TEST_VET_OK'

Invoke-GateContainer @(
    'run', '--rm', '-e', 'CGO_ENABLED=1', '-e', 'GOPROXY=https://goproxy.cn,direct',
    '-v', $mount, '-v', "${moduleCache}:/go/pkg/mod", '-v', "${raceCache}:/root/.cache/go-build",
    '-w', '/src/agent',
    $goImage, '/bin/sh', '-c', '/usr/local/go/bin/go test -race ./...'
)
Write-Output 'AGENT_DAEMON_GATE_RACE_OK'

Invoke-GateContainer @(
    'run', '--rm', '-e', 'GOPROXY=https://goproxy.cn,direct',
    '-v', $mount, '-v', "${moduleCache}:/go/pkg/mod", '-v', "${lintCache}:/root/.cache/golangci-lint",
    '-w', '/src/agent',
    $lintImage, 'golangci-lint', 'run', '--config', '/src/.golangci.yml', '--timeout=5m', './...'
)
Write-Output 'AGENT_DAEMON_GATE_LINT_OK'
Write-Output 'AGENT_DAEMON_RELEASE_GATE_OK'
