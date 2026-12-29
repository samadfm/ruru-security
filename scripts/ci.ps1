# SPDX-License-Identifier: AGPL-3.0-only
<#
.SYNOPSIS
    Runs the complete Ruru CI pipeline (quality gates + cross-tenant isolation + release build)
    and writes a dated report to dist/ci-report.txt.

.DESCRIPTION
    Executes in order, failing closed on any error:
      1. scripts/check.ps1 (all 17 Go, security, licence, dependency-age, and Svelte console gates)
      2. Explicit cross-tenant isolation test suite (./internal/server/isolation/... and ./internal/server/api/...)
      2b. Database backed API tests (disposable PostgreSQL 55432)
      2c. Browser UI Smoke Test (optional, enabled with -WithUi)
      3. scripts/build-release.ps1 (reproducible windows/amd64, linux/amd64, linux/arm64 binaries + SHA256SUMS.txt)
    Writes a timestamped summary report to dist/ci-report.txt.
#>

[CmdletBinding()]
param(
    [switch]$SkipReleaseBuild,
    [switch]$WithUi,
    [string]$StagingDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$machinePath = [System.Environment]::GetEnvironmentVariable('Path', 'Machine')
$userPath = [System.Environment]::GetEnvironmentVariable('Path', 'User')
$goBin = Join-Path $env:USERPROFILE 'go\bin'
$env:Path = @($machinePath, $userPath, $goBin) -join ';'
$env:GOTOOLCHAIN = 'local'

$repoRoot = Split-Path -Parent $PSScriptRoot
$distDir = Join-Path $repoRoot 'dist'
New-Item -ItemType Directory -Force -Path $distDir | Out-Null
$reportPath = Join-Path $distDir 'ci-report.txt'

$startedAt = Get-Date
$gitBranch = ''
$gitCommit = ''
$gitCommitFull = ''
Push-Location $repoRoot
try {
    $gitBranch = (& git rev-parse --abbrev-ref HEAD 2>$null | Select-Object -First 1)
    $gitCommit = (& git rev-parse --short HEAD 2>$null | Select-Object -First 1)
    $gitCommitFull = (& git rev-parse HEAD 2>$null | Select-Object -First 1)
} finally {
    Pop-Location
}

$stepResults = New-Object System.Collections.Generic.List[object]
$failed = $false

function Invoke-CIStep {
    param(
        [string]$Name,
        [scriptblock]$Action
    )
    Write-Host "`n==================== CI STEP: $Name ====================" -ForegroundColor Cyan
    $stepStart = Get-Date
    $status = 'PASS'
    $detail = 'OK'
    try {
        & $Action
        if ($LASTEXITCODE -ne 0) {
            $status = 'FAIL'
            $detail = "Exit code $LASTEXITCODE"
            $script:failed = $true
        }
    } catch {
        $status = 'FAIL'
        $detail = $_.Exception.Message
        $script:failed = $true
    }
    $elapsed = [math]::Round(((Get-Date) - $stepStart).TotalSeconds, 2)
    $stepResults.Add([pscustomobject]@{
        Step    = $Name
        Status  = $status
        Seconds = $elapsed
        Detail  = $detail
    })
    if ($status -eq 'PASS') {
        Write-Host "CI STEP PASSED: $Name (${elapsed}s)" -ForegroundColor Green
    } else {
        Write-Host "CI STEP FAILED: $Name ($detail)" -ForegroundColor Red
    }
}

Push-Location $repoRoot
try {
    $consoleOutDir = ''
    $consoleManifestDir = Join-Path $repoRoot 'console\dist'
    $releaseOutDir = Join-Path $repoRoot 'dist\release'
    $manifestPath = Join-Path $distDir 'ci-manifest.json'
    if ($StagingDir -ne '') {
        $absStaging = $StagingDir
        if (-not [System.IO.Path]::IsPathRooted($absStaging)) {
            $absStaging = Join-Path $repoRoot $absStaging
        }
        $consoleOutDir = Join-Path $absStaging 'console'
        $consoleManifestDir = $consoleOutDir
        $releaseOutDir = Join-Path $absStaging 'release'
        $manifestPath = Join-Path $absStaging 'ci-manifest.json'
        New-Item -ItemType Directory -Force -Path $absStaging | Out-Null
    }

    Invoke-CIStep -Name '1. Full Quality & Security Gates (scripts/check.ps1)' -Action {
        if ($consoleOutDir -ne '') {
            & powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'check.ps1') -ConsoleOutDir $consoleOutDir
        } else {
            & powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'check.ps1')
        }
    }

    Invoke-CIStep -Name '2. Cross-Tenant Isolation & Auth/API Suite' -Action {
        & go test -v -count=1 ./internal/server/isolation/... ./internal/server/api/... ./internal/server/auth/...
    }

    Invoke-CIStep -Name '2b. Database backed API tests (disposable PostgreSQL 55432)' -Action {
        $global:LASTEXITCODE = 0
        $pgBin = (Get-ChildItem 'C:\Program Files\PostgreSQL\*\bin' -Directory -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1).FullName
        if (-not $pgBin) { throw 'PostgreSQL client tools not found under C:\Program Files\PostgreSQL.' }
        $psqlExe = Join-Path $pgBin 'psql.exe'
        $pgIsReadyExe = Join-Path $pgBin 'pg_isready.exe'
        $up = (Test-NetConnection -ComputerName 127.0.0.1 -Port 55432 -WarningAction SilentlyContinue).TcpTestSucceeded
        if (-not $up) {
            Start-Process -FilePath (Join-Path $pgBin 'pg_ctl.exe') -ArgumentList '-D','C:\RURU-pgtest\data','-l','C:\RURU-pgtest\pg.log','-o','"-p 55432"','start' -WindowStyle Hidden
        }
        # Wait for PostgreSQL to accept connections, not just for the TCP port to open.
        # pg_isready reports ready only once the database system is out of startup state.
        $ready = $false
        for ($i = 0; $i -lt 60; $i++) {
            & $pgIsReadyExe -h 127.0.0.1 -p 55432 2>$null
            if ($LASTEXITCODE -eq 0) { $ready = $true; break }
            Start-Sleep -Seconds 2
        }
        if (-not $ready) { throw 'Disposable PostgreSQL on 127.0.0.1:55432 did not become ready within 120 seconds.' }
        $db = 'ruru_ci_' + (Get-Date -Format 'HHmmss')
        $oldOwner = $env:RURU_OWNER_DSN
        $exe = Join-Path $env:TEMP ('ruru-ci-server-' + $db + '.exe')
        try {
            & $psqlExe -h 127.0.0.1 -p 55432 -U postgres -d postgres -v ON_ERROR_STOP=1 -q -c "CREATE DATABASE $db OWNER ruru_owner"
            if ($LASTEXITCODE -ne 0) { throw 'Could not create the CI database.' }
            & go build -o $exe ./cmd/ruru-server
            if ($LASTEXITCODE -ne 0) { throw 'Could not build ruru-server for the CI database.' }
            $env:RURU_OWNER_DSN = "postgres://ruru_owner@127.0.0.1:55432/${db}?sslmode=disable"
            & $exe migrate
            if ($LASTEXITCODE -ne 0) { throw 'Migrations failed on the CI database.' }
            $env:RURU_TEST_API_DSN = "postgres://ruru_app@127.0.0.1:55432/${db}?sslmode=disable"
            & go test -count=1 -p 1 ./internal/server/api/... ./internal/server/auth/...
            # The cleanup below runs psql, which resets the exit code. Keep the test result.
            if ($LASTEXITCODE -ne 0) { throw 'Database backed API tests failed.' }
        } finally {
            Remove-Item Env:RURU_TEST_API_DSN -ErrorAction SilentlyContinue
            if ($oldOwner) { $env:RURU_OWNER_DSN = $oldOwner } else { Remove-Item Env:RURU_OWNER_DSN -ErrorAction SilentlyContinue }
            Remove-Item $exe -Force -ErrorAction SilentlyContinue
            & $psqlExe -h 127.0.0.1 -p 55432 -U postgres -d postgres -q -c "DROP DATABASE IF EXISTS $db WITH (FORCE)" 2>$null
        }
    }

    if ($WithUi) {
        Invoke-CIStep -Name '2c. Browser UI Smoke Test' -Action {
            & powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'ui-test.ps1')
        }
    }
    if (-not $SkipReleaseBuild) {
        Invoke-CIStep -Name '3. Release Cross-Build & Checksums (scripts/build-release.ps1)' -Action {
            & powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'build-release.ps1') -OutputDir $releaseOutDir
        }
    }
} finally {
    Pop-Location
}

$finishedAt = Get-Date
$totalSec = [math]::Round(($finishedAt - $startedAt).TotalSeconds, 2)
$overall = if ($failed) { 'FAILED' } else { 'PASSED' }

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add('====================================================================')
$lines.Add('Ruru Full CI Pipeline Report')
$lines.Add("Date:     $($finishedAt.ToString('yyyy-MM-dd HH:mm:ss zzz'))")
$lines.Add("Branch:   $gitBranch")
$lines.Add("Commit:   $gitCommit")
$lines.Add("Duration: ${totalSec}s")
$lines.Add("Overall:  $overall")
$lines.Add('====================================================================')
$lines.Add('')
foreach ($r in $stepResults) {
    $lines.Add(("{0,-58} {1,-6} {2,7}s  {3}" -f $r.Step, $r.Status, $r.Seconds, $r.Detail))
}
$lines.Add('')
$sumsPath = Join-Path $releaseOutDir 'SHA256SUMS.txt'
if (Test-Path $sumsPath) {
    $lines.Add('Release SHA-256 Checksums:')
    foreach ($sumLine in (Get-Content -Path $sumsPath)) {
        $lines.Add("  $sumLine")
    }
}

[System.IO.File]::WriteAllLines($reportPath, $lines, [System.Text.UTF8Encoding]::new($false))

# B-044: Write a verified build manifest bound to HEAD + binary/console SHA-256s so
# upgrade-local.ps1 refuses stale console assets or binaries. Remove any stale manifest on failure.
if ($failed -or $SkipReleaseBuild) {
    if (Test-Path -LiteralPath $manifestPath) {
        Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue
    }
} else {
    $binHashes = [ordered]@{}
    if (Test-Path -LiteralPath $releaseOutDir) {
        $relRootNorm = (Resolve-Path -LiteralPath $releaseOutDir).Path.TrimEnd('\') + '\'
        $binFiles = @(Get-ChildItem -LiteralPath $releaseOutDir -Recurse -File | Sort-Object FullName)
        foreach ($bf in $binFiles) {
            if ($bf.Name -eq 'SHA256SUMS.txt' -or $bf.Name -eq 'ci-manifest.json') { continue }
            $relPath = $bf.FullName.Substring($relRootNorm.Length).Replace('\', '/')
            $binHashes[$relPath] = (Get-FileHash -LiteralPath $bf.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }
    $consoleHashes = [ordered]@{}
    if (Test-Path -LiteralPath $consoleManifestDir) {
        $conRootNorm = (Resolve-Path -LiteralPath $consoleManifestDir).Path.TrimEnd('\') + '\'
        $conFiles = @(Get-ChildItem -LiteralPath $consoleManifestDir -Recurse -File | Sort-Object FullName)
        foreach ($cf in $conFiles) {
            $relPath = $cf.FullName.Substring($conRootNorm.Length).Replace('\', '/')
            $consoleHashes[$relPath] = (Get-FileHash -LiteralPath $cf.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }
    $manifestObj = [ordered]@{
        schema_version = 1
        overall        = $overall
        git_commit     = ([string]$gitCommitFull).Trim()
        git_branch     = ([string]$gitBranch).Trim()
        built_at_utc   = $finishedAt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        binaries       = $binHashes
        console        = $consoleHashes
    }
    $manifestJson = ($manifestObj | ConvertTo-Json -Depth 5) + "`n"
    [System.IO.File]::WriteAllText($manifestPath, $manifestJson, [System.Text.UTF8Encoding]::new($false))
    Write-Host "Verified CI manifest written to: $manifestPath" -ForegroundColor Green
}

Write-Host "`n==================== Ruru CI Summary ($overall) ====================" -ForegroundColor $(if ($failed) { 'Red' } else { 'Green' })
$stepResults | Format-Table -AutoSize
Write-Host "Report written to: $reportPath" -ForegroundColor White

if ($failed) {
    exit 1
}
exit 0
