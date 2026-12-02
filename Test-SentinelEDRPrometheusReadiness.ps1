[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateRange(1, 65535)]
    [int]$Port,

    [ValidateRange(500, 30000)]
    [int]$ProbeWindowMilliseconds = 8000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Complete-Probe([bool]$Ready) {
    if ($Ready) {
        Write-Output 'SENTINELEDR PROMETHEUS READINESS READY'
        exit 0
    }
    Write-Output 'SENTINELEDR PROMETHEUS READINESS NOT READY'
    exit 2
}

$handler = $null
$client = $null
$timer = [Diagnostics.Stopwatch]::StartNew()
try {
    Add-Type -AssemblyName System.Net.Http -ErrorAction Stop
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $handler.AllowAutoRedirect = $false
    $handler.MaxResponseHeadersLength = 16
    $client = [Net.Http.HttpClient]::new($handler, $true)
    $client.Timeout = [TimeSpan]::FromMilliseconds(750)
    $uri = [Uri]::new(('http://127.0.0.1:{0}/-/ready' -f $Port))

    while ($timer.ElapsedMilliseconds -lt $ProbeWindowMilliseconds) {
        $response = $null
        try {
            $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get, $uri)
            try {
                $response = $client.SendAsync(
                    $request,
                    [Net.Http.HttpCompletionOption]::ResponseHeadersRead
                ).GetAwaiter().GetResult()
            } finally {
                $request.Dispose()
            }
            if ([int]$response.StatusCode -eq 200) {
                Complete-Probe $true
            }
        } catch {
            # Network, timeout, TLS and protocol details are intentionally discarded.
        } finally {
            if ($null -ne $response) { $response.Dispose() }
        }
        $remaining = $ProbeWindowMilliseconds - [int]$timer.ElapsedMilliseconds
        if ($remaining -gt 0) {
            Start-Sleep -Milliseconds ([Math]::Min(250, $remaining))
        }
    }
} catch {
    # Construction and runtime failures collapse to one fixed result.
} finally {
    if ($null -ne $client) { $client.Dispose() }
    elseif ($null -ne $handler) { $handler.Dispose() }
}

Complete-Probe $false
