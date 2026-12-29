# SPDX-License-Identifier: AGPL-3.0-only
<#
.SYNOPSIS
    Stops and removes the RuruServer Windows service and firewall rules.
#>

[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\Program Files\Ruru\Server',
    [switch]$PurgeData,
    [string]$DataDir = 'C:\ProgramData\Ruru\Server'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'uninstall-server.ps1 must be run from an elevated Administrator PowerShell session.'
}

$installedBin = Join-Path $InstallDir 'ruru-server.exe'
if (Test-Path $installedBin) {
    & $installedBin stop 2>$null
    & $installedBin uninstall
}

Get-NetFirewallRule -DisplayName 'Ruru Server Agent (TCP 8443)' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Get-NetFirewallRule -DisplayName 'Ruru Server Console (TCP 9443 LAN)' -ErrorAction SilentlyContinue | Remove-NetFirewallRule

if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force -Path $InstallDir
}
if ($PurgeData -and (Test-Path $DataDir)) {
    Remove-Item -Recurse -Force -Path $DataDir
}

Write-Host 'RuruServer uninstalled.' -ForegroundColor Green
