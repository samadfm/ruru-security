# SPDX-License-Identifier: AGPL-3.0-only
<#
.SYNOPSIS
    Builds the console, builds ruru-uitest, runs the UI smoke tests, and prints the report path.

.DESCRIPTION
    This script orchestrates the browser-based UI smoke test:
    1. Builds the console (npm run build)
    2. Builds ruru-uitest (go build -tags uitest ./cmd/ruru-uitest)
    3. Starts ruru-uitest in background
    4. Runs Playwright tests via Node script
    5. Stops ruru-uitest
    6. Prints the report path: dist/uitest/report.md

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\ui-test.ps1
#>

[CmdletBinding()]
param()

$script:exitCode = 0

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$consoleDir = Join-Path $repoRoot 'console'
$distDir = Join-Path $repoRoot 'dist'
$uitestDir = Join-Path $distDir 'uitest'
$reportPath = Join-Path $uitestDir 'report.md'

$machinePath = [System.Environment]::GetEnvironmentVariable('Path', 'Machine')
$userPath = [System.Environment]::GetEnvironmentVariable('Path', 'User')
$goBin = Join-Path $env:USERPROFILE 'go\bin'
$env:Path = @($machinePath, $userPath, $goBin) -join ';'
$env:GOTOOLCHAIN = 'local'

function Write-Step($msg) {
    Write-Host "`n===== $msg =====" -ForegroundColor Cyan
}

function Invoke-CommandEx {
    param(
        [string]$Command,
        [string[]]$Arguments,
        [string]$WorkingDirectory = $repoRoot
    )
    Write-Host "Running: $Command $($Arguments -join ' ')" -ForegroundColor Gray
    $proc = Start-Process -FilePath $Command -ArgumentList $Arguments -WorkingDirectory $WorkingDirectory -Wait -NoNewWindow -PassThru
    if ($proc.ExitCode -ne 0) {
        throw "Command failed with exit code $($proc.ExitCode): $Command $($Arguments -join ' ')"
    }
}

try {
    Write-Step "1. Building console (npm run build)"
    Push-Location $consoleDir
    try {
        & npm.cmd run build
        if ($LASTEXITCODE -ne 0) {
            throw "npm run build failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }

    Write-Step "2. Building ruru-uitest (go build -tags uitest)"
    Invoke-CommandEx -Command 'go' -Arguments @('build', '-tags', 'uitest', '-o', (Join-Path $distDir 'ruru-uitest.exe'), './cmd/ruru-uitest')

    Write-Step "3. Starting ruru-uitest server"
    $uitestExe = Join-Path $distDir 'ruru-uitest.exe'
    $uitestProc = $null

    # Refuse to start if port 34567 is already in use. An orphan ruru-uitest.exe
    # from a previous run would serve stale code and hide test failures.
    $port = 34567
    $portInUse = $false
    try {
        $socket = New-Object System.Net.Sockets.TcpClient
        $connectTask = $socket.ConnectAsync('127.0.0.1', $port)
        $portInUse = $connectTask.Wait(1000)
        $socket.Close()
    } catch {
        $portInUse = $false
    }
    if ($portInUse) {
        throw "Port $port is already in use. An orphan ruru-uitest.exe from a previous run may be serving stale code. Stop that process and run this script again."
    }

    $uitestProc = Start-Process -FilePath $uitestExe -WindowStyle Hidden -PassThru

    # Wait for server to start and get the URL
    $baseUrl = $null
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Seconds 1
        try {
            $line = $uitestProc.StandardOutput.ReadLine()
            if ($line -and $line -match 'UITEST_BASE_URL=(.+)') {
                $baseUrl = $matches[1]
                break
            }
        } catch { }
    }

    if (-not $baseUrl) {
        $baseUrl = "http://127.0.0.1:34567"
        Write-Host "Warning: Could not detect server URL, using fallback: $baseUrl" -ForegroundColor Yellow
    }

    Write-Host "UI test server running at: $baseUrl" -ForegroundColor Green

    $env:UITEST_BASE_URL = $baseUrl

    Write-Step "4. Running Playwright UI tests"
    Push-Location $consoleDir
    try {
        & node uitest/run-tests.mjs
        if ($LASTEXITCODE -ne 0) {
            throw "UI tests failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }

    Write-Step "6. Report"
    if (Test-Path $reportPath) {
        Write-Host "`nReport written to: $reportPath" -ForegroundColor Green
        $reportContent = Get-Content $reportPath -Raw
        Write-Host $reportContent
    } else {
        Write-Host "`nERROR: Report not found at $reportPath" -ForegroundColor Red
        exit 1
    }
} catch {
    Write-Host "`nERROR: $_" -ForegroundColor Red
    $script:exitCode = 1
} finally {
    if ($uitestProc) {
        Stop-Process -Id $uitestProc.Id -Force -ErrorAction SilentlyContinue
    }
}
exit $script:exitCode