# SPDX-License-Identifier: AGPL-3.0-only
<#
.SYNOPSIS
    Turnkey Milestone M1 installer for a Windows 11 PC (Ruru Server + console + optional local CA trust).

.DESCRIPTION
    Builds (or uses prebuilt) ruru-server.exe, ruru-agent.exe, and console\dist,
    installs RuruServer as a Windows service with localhost + LAN IP TLS, prints
    the single-use setup bootstrap code, and shows the https://127.0.0.1:9443 URL.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\packaging\windows\install-all-local.ps1 -SkipDatabaseInit
#>

[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$SkipDatabaseInit,
    [switch]$TrustLocalCA,
    [string]$ConsoleBindAddr = '127.0.0.1:9443',
    [string]$AgentBindAddr = ':8443'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'install-all-local.ps1 must be run from an elevated Administrator PowerShell session.'
}

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

if (-not $SkipBuild) {
    Write-Host 'Building console static assets...' -ForegroundColor Cyan
    Push-Location (Join-Path $repoRoot 'console')
    try {
        & npm.cmd run build
        if ($LASTEXITCODE -ne 0) { throw 'console build failed' }
    } finally {
        Pop-Location
    }

    Write-Host 'Building Windows Server and Agent binaries...' -ForegroundColor Cyan
    & (Join-Path $repoRoot 'scripts\build-release.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'build-release.ps1 failed' }
}

$installServer = Join-Path $PSScriptRoot 'install-server.ps1'
$serverArgs = @{
    ConsoleBindAddr = $ConsoleBindAddr
    AgentBindAddr   = $AgentBindAddr
}
if ($SkipDatabaseInit) {
    $serverArgs['SkipDatabaseInit'] = $true
}
& $installServer @serverArgs

$dataDir = 'C:\ProgramData\Ruru\Server'
# Security: ONLY the name-constrained Console CA (ruru-console-ca.crt)
# may ever be imported into LocalMachine Root. Never import the agent CA (ruru-ca.crt).
$consoleCACertPath = Join-Path $dataDir 'ruru-console-ca.crt'
$bootstrapFile = Join-Path $dataDir 'setup-bootstrap.txt'

# Wait briefly for service startup to write ruru-console-ca.crt and setup-bootstrap.txt.
for ($i = 0; $i -lt 15; $i++) {
    if ((Test-Path $consoleCACertPath) -and (Test-Path $bootstrapFile)) { break }
    Start-Sleep -Seconds 1
}

if ($TrustLocalCA -and (Test-Path $consoleCACertPath)) {
    Write-Host 'Importing name-constrained Ruru Console CA into LocalMachine Trusted Root store...' -ForegroundColor Cyan
    Import-Certificate -FilePath $consoleCACertPath -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
}

Write-Host "`n================ Ruru Server Ready ================" -ForegroundColor Green
Write-Host ("Open console: https://" + ($ConsoleBindAddr -replace "^127\.0\.0\.1:", "localhost:")) -ForegroundColor White
if (Test-Path $bootstrapFile) {
    Write-Host (Get-Content -Raw $bootstrapFile) -ForegroundColor Yellow
}
