<#
.SYNOPSIS
    ThreatHunt-X Harmless Local Telemetry Simulation Script
.DESCRIPTION
    Generates benign, observable Windows PowerShell Operational (Event ID 4104)
    and harmless file/DNS telemetry locally without modifying security controls,
    registry autoruns, or targeting external hosts.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
Write-Host "[ThreatHunt-X] Starting harmless local telemetry simulation..." -ForegroundColor Cyan

# 1. Harmless encoded PowerShell command (outputs a benign message only)
$benignScript = 'Write-Output "ThreatHunt-X benign encoded PowerShell telemetry check"'
$bytes = [System.Text.Encoding]::Unicode.GetBytes($benignScript)
$encoded = [Convert]::ToBase64String($bytes)
Write-Host "[1/3] Executing benign -EncodedCommand echo..."
powershell.exe -NoProfile -NonInteractive -EncodedCommand $encoded

# 2. Harmless temporary marker file creation & immediate cleanup
$tempMarker = Join-Path $env:TEMP "threathunt_x_sim_marker.txt"
Write-Host "[2/3] Creating and cleaning up temporary marker file: $tempMarker"
"ThreatHunt-X harmless validation marker $(Get-Date -Format o)" | Out-File -FilePath $tempMarker -Encoding utf8
Remove-Item -Path $tempMarker -Force -ErrorAction SilentlyContinue

# 3. Harmless local DNS lookup against reserved RFC 2606 example.com
Write-Host "[3/3] Performing harmless RFC 2606 DNS resolution (example.com)..."
Resolve-DnsName -Name "example.com" -Type A -ErrorAction SilentlyContinue | Select-Object -First 1 | Format-Table -AutoSize

Write-Host "[ThreatHunt-X] Harmless simulation completed. Poll Microsoft-Windows-PowerShell/Operational to observe Event ID 4104." -ForegroundColor Green
