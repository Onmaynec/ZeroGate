# Opt-in local ETW schema research. No attribution and no upload.
[CmdletBinding(DefaultParameterSetName='Existing')]
param(
    [Parameter(Mandatory=$true, ParameterSetName='Manifest')]
    [switch]$Manifest,
    [Parameter(Mandatory=$true, ParameterSetName='Existing')]
    [string]$EtlPath,
    [Parameter(ParameterSetName='Existing')]
    [Parameter(ParameterSetName='Collect')]
    [string]$HeaderTool,
    [Parameter(Mandatory=$true, ParameterSetName='Collect')]
    [switch]$Collect,
    [Parameter(Mandatory=$true, ParameterSetName='Collect')]
    [switch]$IsolatedLab,
    [Parameter(ParameterSetName='Collect')]
    [ValidateRange(1,30)]
    [int]$Seconds = 15
)
$ErrorActionPreference = 'Stop'
$provider = 'Microsoft-Windows-Kernel-Network'
if ($PSCmdlet.ParameterSetName -eq 'Manifest') {
    if (-not $Manifest) { throw 'Manifest switch required.' }
    $metadata = Get-WinEvent -ListProvider $provider
    try {
        $schemas = @($metadata.Events | Select-Object -First 513 | ForEach-Object {
            $entry = $_
            $fields = @()
            if ($entry.Template) {
                [xml]$template = $entry.Template
                $fields = @($template.SelectNodes("//*[local-name()='data']") | ForEach-Object {
                    [ordered]@{ name=$_.GetAttribute('name'); input_type=$_.GetAttribute('inType'); output_type=$_.GetAttribute('outType') }
                })
            }
            [ordered]@{ id=$entry.Id; version=$entry.Version; opcode=if ($entry.Opcode) {$entry.Opcode.Value} else {$null}; fields=$fields }
        })
        [ordered]@{ schema_version=2; provider=$provider; mode='manifest'; capture_started=$false; attribution_tested=$false; loss_verified=$false; schemas=@($schemas | Select-Object -First 512); truncated=($schemas.Count -gt 512) } | ConvertTo-Json -Depth 8
    } finally { $metadata.Dispose() }
    return
}
$session = $null
$directory = $null
$started = $false
$stopFailed = $false
try {
    if ($PSCmdlet.ParameterSetName -eq 'Collect') {
        if (-not $Collect -or -not $IsolatedLab) { throw 'Explicit isolated lab consent required.' }
        $session = 'ZeroGateResearch-' + [Guid]::NewGuid().ToString('N')
        $directory = Join-Path ([IO.Path]::GetTempPath()) $session
        [void](New-Item -ItemType Directory -Path $directory)
        $EtlPath = Join-Path $directory 'network.etl'
        $logman = Join-Path $env:SystemRoot 'System32\logman.exe'
        Write-Host "Local ETW capture; may contain other machine network metadata. Session: $session"
        & $logman create trace $session -p $provider -o $EtlPath -f bincirc -max 16 -nb 4 16 -bs 64 -ct perf -ets | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "Cannot start ETW session $session (code $LASTEXITCODE)." }
        $started = $true
        Start-Sleep -Seconds $Seconds
        & $logman stop $session -ets | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "Cannot stop ETW session $session." }
        $started = $false
    }
    $file = Get-Item -LiteralPath $EtlPath
    if ($file.PSIsContainer -or $file.Extension -ne '.etl' -or $file.Length -gt 64MB) {
        throw 'Expected a local ETL file of at most 64 MiB.'
    }
    $headerDiagnostics = $null
    if ($HeaderTool) {
        $tool = Get-Item -LiteralPath $HeaderTool
        if ($tool.PSIsContainer -or $tool.Extension -ne '.exe') { throw 'HeaderTool must be the locally built ZeroGate ETL header executable.' }
        $headerJson = & $tool.FullName $file.FullName
        if ($LASTEXITCODE -ne 0) { throw 'Native ETL header reader failed.' }
        $headerDiagnostics = ($headerJson -join "`n") | ConvertFrom-Json
        if ($headerDiagnostics.source -ne 'OpenTraceW.LogfileHeader' -or -not $headerDiagnostics.header_only) { throw 'Unexpected header tool response.' }
    }
    $counts = @{}
    $examined = 0
    $selected = 0
    $timestampsPresent = 0
    $timestampsMissing = 0
    $timestampRegressions = 0
    $previousTicks = $null
    $minTicks = $null
    $maxTicks = $null
    Get-WinEvent -Path $file.FullName -Oldest -MaxEvents 100001 | ForEach-Object {
        $record = $_
        try {
            $examined++
            if ($examined -le 100000 -and $record.ProviderName -eq $provider) {
                $selected++
                if ($null -eq $record.TimeCreated) {
                    $timestampsMissing++
                } else {
                    $ticks = $record.TimeCreated.ToUniversalTime().Ticks
                    $timestampsPresent++
                    if ($null -ne $previousTicks -and $ticks -lt $previousTicks) { $timestampRegressions++ }
                    if ($null -eq $minTicks -or $ticks -lt $minTicks) { $minTicks = $ticks }
                    if ($null -eq $maxTicks -or $ticks -gt $maxTicks) { $maxTicks = $ticks }
                    $previousTicks = $ticks
                }
                [xml]$xml = $record.ToXml()
                $names = @($xml.Event.EventData.Data | ForEach-Object {
                    if ($_ -is [System.Xml.XmlElement]) { $_.GetAttribute('Name') }
                })
                if ($names.Count -gt 128 -or @($names | Where-Object { $_ -notmatch '^[A-Za-z0-9_.:-]{1,128}
                $key = "$($record.Id):$($record.Version):$($record.Opcode):$($names -join ',')"
                if (-not $counts.ContainsKey($key)) {
                    if ($counts.Count -ge 256) { throw 'Too many distinct event schemas; report incomplete.' }
                    $counts[$key] = [ordered]@{ id=$record.Id; version=$record.Version; opcode=$record.Opcode; fields=$names; count=0 }
                }
                $counts[$key].count++
            }
        } finally {
            $record.Dispose()
        }
    }
    [ordered]@{
        schema_version=2; provider=$provider; mode='trace_schema'; examined=[Math]::Min($examined,100000);
        provider_events=$selected; truncated=($examined -gt 100000); events_lost=$null;
        timestamps_present=$timestampsPresent; timestamps_missing=$timestampsMissing; timestamp_regressions=$timestampRegressions;
        timestamp_span_ms=if ($null -ne $minTicks) { [long][Math]::Floor(($maxTicks-$minTicks)/10000) } else { $null };
        header_diagnostics=$headerDiagnostics;
        loss_verified=$false; attribution_tested=$false; schemas=@($counts.Values | Sort-Object id,version,opcode)
    } | ConvertTo-Json -Depth 6
} finally {
    if ($started) {
        & $logman stop $session -ets | Out-Host
        $stopFailed = ($LASTEXITCODE -ne 0)
        if ($stopFailed) { Write-Warning "Stop failed. Stop session $session manually; local trace retained at $directory." }
    }
    if ($directory -and -not $stopFailed) {
        Remove-Item -LiteralPath $directory -Recurse -Force
    }
}
 }).Count -gt 0) { throw 'Unsupported observed field name or count; report incomplete.' }
                $key = "$($record.Id):$($record.Version):$($record.Opcode):$($names -join ',')"
                if (-not $counts.ContainsKey($key)) {
                    if ($counts.Count -ge 256) { throw 'Too many distinct event schemas; report incomplete.' }
                    $counts[$key] = [ordered]@{ id=$record.Id; version=$record.Version; opcode=$record.Opcode; fields=$names; count=0 }
                }
                $counts[$key].count++
            }
        } finally {
            $record.Dispose()
        }
    }
    [ordered]@{
        schema_version=1; provider=$provider; mode='trace_schema'; examined=[Math]::Min($examined,100000);
        provider_events=$selected; truncated=($examined -gt 100000); events_lost=$null;
        loss_verified=$false; attribution_tested=$false; schemas=@($counts.Values | Sort-Object id,version,opcode)
    } | ConvertTo-Json -Depth 6
} finally {
    if ($started) {
        & $logman stop $session -ets | Out-Host
        $stopFailed = ($LASTEXITCODE -ne 0)
        if ($stopFailed) { Write-Warning "Stop failed. Stop session $session manually; local trace retained at $directory." }
    }
    if ($directory -and -not $stopFailed) {
        Remove-Item -LiteralPath $directory -Recurse -Force
    }
}
