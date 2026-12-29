# SPDX-License-Identifier: AGPL-3.0-only
<#
.SYNOPSIS
    Cross-builds Ruru Server and Agent release binaries for Windows and Linux.

.DESCRIPTION
    Builds static, stripped, trimpath binaries for:
      - windows/amd64
      - linux/amd64
      - linux/arm64
    Outputs binaries to dist/release/<goos>-<goarch>/ and generates
    dist/release/SHA256SUMS.txt.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
#>

[CmdletBinding()]
param(
    [string]$Version = '0.1.0-dev',
    [string]$OutputDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$machinePath = [System.Environment]::GetEnvironmentVariable('Path', 'Machine')
$userPath = [System.Environment]::GetEnvironmentVariable('Path', 'User')
$goBin = Join-Path $env:USERPROFILE 'go\bin'
$env:Path = @($machinePath, $userPath, $goBin) -join ';'
$env:GOTOOLCHAIN = 'local'

$repoRoot = Split-Path -Parent $PSScriptRoot
if ($OutputDir -eq '') {
    $OutputDir = Join-Path $repoRoot 'dist\release'
}

$targets = @(
    @{ GOOS = 'windows'; GOARCH = 'amd64'; Ext = '.exe' },
    @{ GOOS = 'linux';   GOARCH = 'amd64'; Ext = '' },
    @{ GOOS = 'linux';   GOARCH = 'arm64'; Ext = '' },
    @{ GOOS = 'darwin';  GOARCH = 'amd64'; Ext = '' },
    @{ GOOS = 'darwin';  GOARCH = 'arm64'; Ext = '' }
)

$binaries = @(
    @{ Name = 'ruru-server';        Pkg = './cmd/ruru-server';        OnlyOS = '';        LdFlags = '-s -w' },
    @{ Name = 'ruru-agent';         Pkg = './cmd/ruru-agent';         OnlyOS = '';        LdFlags = '-s -w' },
    @{ Name = 'ruru-agent-updater'; Pkg = './cmd/ruru-agent-updater'; OnlyOS = '';        LdFlags = '-s -w' },
    @{ Name = 'ruru-tray';          Pkg = './cmd/ruru-tray';          OnlyOS = 'windows'; LdFlags = '-H=windowsgui -s -w' },
    @{ Name = 'ruru-setup';         Pkg = './cmd/ruru-setup';         OnlyOS = 'windows'; LdFlags = '-s -w' }
)

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$checksumLines = New-Object System.Collections.Generic.List[string]

Push-Location $repoRoot
try {
    foreach ($t in $targets) {
        $dirName = "$($t.GOOS)-$($t.GOARCH)"
        $targetDir = Join-Path $OutputDir $dirName
        New-Item -ItemType Directory -Force -Path $targetDir | Out-Null

        foreach ($b in $binaries) {
            if ($b.OnlyOS -ne '' -and $b.OnlyOS -ne $t.GOOS) {
                continue
            }
            $outFile = Join-Path $targetDir ($b.Name + $t.Ext)
            Write-Host "Building $($b.Name) ($dirName)..." -ForegroundColor Cyan

            $prevGOOS = $env:GOOS
            $prevGOARCH = $env:GOARCH
            $prevCGO = $env:CGO_ENABLED
            try {
                $env:GOOS = $t.GOOS
                $env:GOARCH = $t.GOARCH
                $env:CGO_ENABLED = '0'

                & go build -trimpath -ldflags $b.LdFlags -o $outFile $b.Pkg
                if ($LASTEXITCODE -ne 0) {
                    throw "go build failed for $($b.Name) ($dirName)"
                }
            } finally {
                $env:GOOS = $prevGOOS
                $env:GOARCH = $prevGOARCH
                $env:CGO_ENABLED = $prevCGO
            }

            $hash = (Get-FileHash -Algorithm SHA256 -Path $outFile).Hash.ToLowerInvariant()
            $relPath = "$dirName/$($b.Name)$($t.Ext)"
            $checksumLines.Add("$hash  $relPath")
        }
    }
} finally {
    Pop-Location
}

$sumsPath = Join-Path $OutputDir 'SHA256SUMS.txt'
Set-Content -Path $sumsPath -Value ($checksumLines -join "`n") -Encoding UTF8
Write-Host "`nRelease build complete ($Version). Checksums written to $sumsPath" -ForegroundColor Green
