[CmdletBinding()]
param([string]$Destination)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Destination)) {
    $Destination = Join-Path $PSScriptRoot '..\driver'
}
$Expected = @{
    'WinDivert.dll' = 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2'
    'WinDivert64.sys' = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2'
}
$ArchiveHash = '63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15'
$Temp = Join-Path ([System.IO.Path]::GetTempPath()) ('ZeroGate-' + [Guid]::NewGuid().ToString('N'))
function Assert-Hash([string]$Path, [string]$Hash) {
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Hash) { throw "SHA-256 mismatch: $Path" }
}
try {
    New-Item -ItemType Directory -Path $Temp | Out-Null
    $Zip = Join-Path $Temp 'WinDivert.zip'
    Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip' -OutFile $Zip
    Assert-Hash $Zip $ArchiveHash
    Expand-Archive -LiteralPath $Zip -DestinationPath $Temp
    $Root = Join-Path $Temp 'WinDivert-2.2.2-A'
    foreach ($Name in $Expected.Keys) { Assert-Hash (Join-Path $Root "x64\$Name") $Expected[$Name] }
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    foreach ($Name in $Expected.Keys) {
        $Target = Join-Path $Destination $Name
        if (Test-Path -LiteralPath $Target) { Assert-Hash $Target $Expected[$Name] }
    }
    foreach ($Name in $Expected.Keys) { if (-not (Test-Path -LiteralPath (Join-Path $Destination $Name))) { Copy-Item -LiteralPath (Join-Path $Root "x64\$Name") -Destination $Destination } }
    foreach ($Name in @('LICENSE','README','VERSION')) {
        $Target = Join-Path $Destination ("WinDivert-$Name")
        if (-not (Test-Path -LiteralPath $Target)) { Copy-Item -LiteralPath (Join-Path $Root $Name) -Destination $Target }
    }
    Write-Output "WinDivert 2.2.2 files verified: $Destination. Driver was not started."
} finally { if (Test-Path -LiteralPath $Temp) { Remove-Item -LiteralPath $Temp -Recurse -Force } }
