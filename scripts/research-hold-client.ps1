# Local controlled fixture only. No proxy, no external targets.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Target,
    [ValidateRange(1024,65535)][int]$Port=8080,
    [ValidateRange(1,6)][int]$Count=4
)
$ErrorActionPreference='Stop'
$ip=$null
if (-not [Net.IPAddress]::TryParse($Target,[ref]$ip) -or $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
    throw 'Expected private IPv4 address.'
}
$b=$ip.GetAddressBytes()
if (-not ($b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168))) {
    throw 'Use a private IPv4 address on an authorized lab network.'
}
$url="http://${ip}:${Port}/hold"
$curl=Join-Path $env:SystemRoot 'System32\curl.exe'
$expected='ZeroGate evidence coverage OK'
$timer=[Diagnostics.Stopwatch]::StartNew()
$curlPassed=0
$webPassed=0
for ($i=0; $i -lt $Count; $i++) {
    $body=& $curl --fail --silent --show-error --noproxy '*' --max-time 8 $url
    if ($LASTEXITCODE -ne 0 -or ($body -join "`n") -cne $expected) { throw 'curl response mismatch' }
    $curlPassed++
    # HttpWebRequest runs in powershell.exe, with finite timeouts and no redirects.
    $request=[Net.HttpWebRequest]::Create($url)
    $request.Proxy=$null
    $request.AllowAutoRedirect=$false
    $request.KeepAlive=$false
    $request.Timeout=8000
    $request.ReadWriteTimeout=8000
    $response=$request.GetResponse()
    try {
        if ([int]$response.StatusCode -ne 200 -or $response.ContentLength -ne $expected.Length) { throw 'Unexpected HTTP response' }
        $reader=New-Object IO.StreamReader($response.GetResponseStream())
        try { $body=$reader.ReadToEnd() } finally { $reader.Dispose() }
        if ($body -cne $expected) { throw 'PowerShell response mismatch' }
        $webPassed++
    } finally { $response.Dispose() }
}
$timer.Stop()
[ordered]@{schema_version=1;curl_expected=$Count;curl_passed=$curlPassed;powershell_expected=$Count;powershell_passed=$webPassed;elapsed_ms=$timer.ElapsedMilliseconds;body_verified=$true} | ConvertTo-Json -Compress
