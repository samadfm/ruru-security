# SPDX-License-Identifier: AGPL-3.0-only
<#
.SYNOPSIS
    Stops and removes the RuruAgent Windows service.
#>

[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\Program Files\Ruru\Agent',
    [switch]$PurgeData,
    [string]$DataDir = 'C:\ProgramData\Ruru\Agent'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'uninstall-agent.ps1 must be run from an elevated Administrator PowerShell session.'
}

if ($null -ne (Get-Service -Name 'RuruAgentUpdater' -ErrorAction SilentlyContinue)) {
    Stop-Service -Name 'RuruAgentUpdater' -Force -ErrorAction SilentlyContinue
    & sc.exe delete RuruAgentUpdater | Out-Null
}

$installedBin = Join-Path $InstallDir 'ruru-agent.exe'
if (Test-Path $installedBin) {
    & $installedBin stop 2>$null
    & $installedBin uninstall
}

if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force -Path $InstallDir
}
if ($PurgeData -and (Test-Path $DataDir)) {
    Remove-Item -Recurse -Force -Path $DataDir
}

Write-Host 'RuruAgent uninstalled.' -ForegroundColor Green
