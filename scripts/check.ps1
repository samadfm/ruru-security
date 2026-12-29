# SPDX-License-Identifier: AGPL-3.0-only
<#
.SYNOPSIS
    Runs all Ruru local CI quality and security gates.

.DESCRIPTION
    Implements the merge quality gates defined in docs/SECURITY.md section 4
    and docs/IMPROVEMENT_LOOP.md section 2:
      - Go formatting (gofmt), build, vet, tests (with -race when gcc/CGO is available)
      - Go static analysis and security scanners: staticcheck, gosec, govulncheck
      - Secret scanning: gitleaks
      - Semgrep (when local rule config exists)
      - Console gates: svelte-check, ESLint, Vite static build, npm audit

    By default this script fails closed (exits 1) if any gate fails OR if a
    required security scanner is not installed. Pass -AllowMissingTools during
    local development to run all installed gates while warning about missing tools.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\check.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\check.ps1 -AllowMissingTools
#>

[CmdletBinding()]
param(
    [switch]$AllowMissingTools,
    [switch]$SkipConsole,
    [switch]$SkipDepAge,
    [switch]$CleanInstall,
    [string]$ConsoleOutDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Ensure freshly installed Machine/User tools and GOPATH\bin are on PATH.
$machinePath = [System.Environment]::GetEnvironmentVariable('Path', 'Machine')
$userPath = [System.Environment]::GetEnvironmentVariable('Path', 'User')
$goBin = Join-Path $env:USERPROFILE 'go\bin'
$env:Path = @($machinePath, $userPath, $goBin) -join ';'
$env:GOTOOLCHAIN = 'local'

$repoRoot = Split-Path -Parent $PSScriptRoot
$results = New-Object System.Collections.Generic.List[object]
$hasFailure = $false

function Add-GateResult {
    param(
        [string]$Gate,
        [string]$Status,
        [string]$Detail
    )
    $results.Add([pscustomobject]@{
        Gate   = $Gate
        Status = $Status
        Detail = $Detail
    })
}

function Invoke-GateCommand {
    param(
        [string]$Gate,
        [string]$Executable,
        [string[]]$Arguments,
        [string]$WorkingDirectory = $repoRoot,
        [string]$InstallHint = '',
        [bool]$Required = $true
    )

    Write-Host "`n==> [$Gate]" -ForegroundColor Cyan

    $cmd = Get-Command $Executable -ErrorAction SilentlyContinue
    if ($null -eq $cmd) {
        $msg = "Tool '$Executable' not found."
        if ($InstallHint -ne '') {
            $msg = "$msg Install: $InstallHint"
        }
        if ($Required -and -not $AllowMissingTools) {
            Write-Host "MISSING (required): $msg" -ForegroundColor Red
            Add-GateResult -Gate $Gate -Status 'MISSING' -Detail $msg
            $script:hasFailure = $true
        } else {
            Write-Host "MISSING (warning): $msg" -ForegroundColor Yellow
            Add-GateResult -Gate $Gate -Status 'WARN' -Detail $msg
        }
        return
    }

    Push-Location $WorkingDirectory
    try {
        $exitCode = 0
        if ($Arguments.Count -eq 0) {
            & $cmd.Source
        } elseif ($Arguments.Count -eq 1) {
            & $cmd.Source $Arguments[0]
        } else {
            & $cmd.Source $Arguments[0] @($Arguments[1..($Arguments.Count-1)])
        }
        $exitCode = $LASTEXITCODE
        if ($exitCode -ne 0) {
            Write-Host "FAILED (exit code $exitCode)" -ForegroundColor Red
            Add-GateResult -Gate $Gate -Status 'FAIL' -Detail "Exit code $exitCode"
            $script:hasFailure = $true
        } else {
            Write-Host "PASSED" -ForegroundColor Green
            Add-GateResult -Gate $Gate -Status 'PASS' -Detail 'OK'
        }
    } finally {
        Pop-Location
    }
}

Push-Location $repoRoot
try {
    # 1. gofmt check across Go source folders.
    Write-Host "`n==> [gofmt]" -ForegroundColor Cyan
    $gofmtCmd = Get-Command gofmt -ErrorAction SilentlyContinue
    if ($null -eq $gofmtCmd) {
        Write-Host "MISSING (required): gofmt not found." -ForegroundColor Red
        Add-GateResult -Gate 'gofmt' -Status 'MISSING' -Detail 'Install Go'
        $hasFailure = $true
    } else {
        $goDirs = @('cmd', 'internal') | Where-Object { Test-Path (Join-Path $repoRoot $_) }
        $unformatted = @(& $gofmtCmd.Source -l @goDirs)
        if ($unformatted.Count -gt 0) {
            Write-Host "FAILED: Unformatted files:" -ForegroundColor Red
            $unformatted | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
            Add-GateResult -Gate 'gofmt' -Status 'FAIL' -Detail "$($unformatted.Count) unformatted file(s)"
            $hasFailure = $true
        } else {
            Write-Host "PASSED" -ForegroundColor Green
            Add-GateResult -Gate 'gofmt' -Status 'PASS' -Detail 'OK'
        }
    }

    # 2. Go build, cross-platform Server/Agent builds (ADR-030, T-057), and vet.
    Invoke-GateCommand -Gate 'go build' -Executable 'go' -Arguments @('build', './...') -InstallHint 'winget install --id GoLang.Go -e'

    foreach ($target in @(
        @{ OS = 'windows'; Arch = 'amd64' },
        @{ OS = 'linux';   Arch = 'amd64' },
        @{ OS = 'linux';   Arch = 'arm64' },
        @{ OS = 'darwin';  Arch = 'amd64' },
        @{ OS = 'darwin';  Arch = 'arm64' }
    )) {
        $prevOS = $env:GOOS
        $prevArch = $env:GOARCH
        $prevCGO = $env:CGO_ENABLED
        try {
            $env:GOOS = $target.OS
            $env:GOARCH = $target.Arch
            $env:CGO_ENABLED = '0'
            $buildPkgs = @('build', './cmd/ruru-server', './cmd/ruru-agent', './cmd/ruru-agent-updater')
            if ($target.OS -eq 'windows') {
                $buildPkgs += './cmd/ruru-tray'
            }
            Invoke-GateCommand -Gate "cross build ($($target.OS)/$($target.Arch))" -Executable 'go' -Arguments $buildPkgs -InstallHint 'winget install --id GoLang.Go -e'
        } finally {
            $env:GOOS = $prevOS
            $env:GOARCH = $prevArch
            $env:CGO_ENABLED = $prevCGO
        }
    }

    Invoke-GateCommand -Gate 'go vet' -Executable 'go' -Arguments @('vet', './...') -InstallHint 'winget install --id GoLang.Go -e'

    # 3. Go unit tests (enable -race when a C compiler is present for CGO).
    $gccCmd = Get-Command gcc -ErrorAction SilentlyContinue
    if ($null -ne $gccCmd) {
        Invoke-GateCommand -Gate 'go test -race' -Executable 'go' -Arguments @('test', '-race', '-count=1', './...') -InstallHint 'winget install --id GoLang.Go -e'
    } else {
        Write-Host "`nNote: gcc not found on PATH; running go test without -race (install mingw-w64/gcc for race detector)." -ForegroundColor Yellow
        Invoke-GateCommand -Gate 'go test' -Executable 'go' -Arguments @('test', '-count=1', './...') -InstallHint 'winget install --id GoLang.Go -e'
    }

    # 4. Go security and static analysis scanners.
    Invoke-GateCommand -Gate 'staticcheck' -Executable 'staticcheck' -Arguments @('./...') -InstallHint 'go install honnef.co/go/tools/cmd/staticcheck@v0.8.2'
    Invoke-GateCommand -Gate 'gosec' -Executable 'gosec' -Arguments @('-exclude-dir=console', './...') -InstallHint 'go install github.com/securego/gosec/v2/cmd/gosec@v2.30.0'
    Invoke-GateCommand -Gate 'govulncheck' -Executable 'govulncheck' -Arguments @('./...') -InstallHint 'go install golang.org/x/vuln/cmd/govulncheck@v1.10.0'
    Invoke-GateCommand -Gate 'osv-scanner' -Executable 'osv-scanner' -Arguments @('scan', 'source', '--lockfile', 'go.mod', '--lockfile', 'console/package-lock.json') -InstallHint 'go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.7.0'

    # 4b. Custom go/analysis checker (rurulint) - bans exec.Command with shell,
    # math/rand in security code, http.DefaultClient/http.Get outside SSRF dialer,
    # and uncapped io.ReadAll on request bodies.
    $rurulintDir = "$repoRoot\internal\checker"
    if (Test-Path $rurulintDir) {
        Write-Host "`n==> [rurulint]" -ForegroundColor Cyan
        $goCmd = Get-Command go -ErrorAction SilentlyContinue
        if ($null -eq $goCmd) {
            Write-Host "MISSING (warning): go not found. Install: go install golang.org/x/tools/go/analysis/passes/...@latest" -ForegroundColor Yellow
            Add-GateResult -Gate 'rurulint' -Status 'WARN' -Detail 'go not found'
        } else {
            Push-Location $repoRoot
            try {
                $checkerPath = "$repoRoot\internal\checker"
                $exitCode = 0
                & go run $checkerPath ./...
                $exitCode = $LASTEXITCODE
                if ($exitCode -ne 0) {
                    Write-Host "FAILED (exit code $exitCode)" -ForegroundColor Red
                    Add-GateResult -Gate 'rurulint' -Status 'FAIL' -Detail "Exit code $exitCode"
                    $script:hasFailure = $true
                } else {
                    Write-Host "PASSED" -ForegroundColor Green
                    Add-GateResult -Gate 'rurulint' -Status 'PASS' -Detail 'OK'
                }
            } catch {
                Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
                Add-GateResult -Gate 'rurulint' -Status 'FAIL' -Detail $_.Exception.Message
                $script:hasFailure = $true
            } finally {
                Pop-Location
            }
        }
    } else {
        Write-Host "`n==> [rurulint]" -ForegroundColor Cyan
        Write-Host "SKIPPED: internal/checker not found." -ForegroundColor DarkGray
        Add-GateResult -Gate 'rurulint' -Status 'SKIP' -Detail 'internal/checker not found'
    }

    # 5. Secret scanning (gitleaks).
    Invoke-GateCommand -Gate 'gitleaks' -Executable 'gitleaks' -Arguments @('detect', '--no-banner', '--redact', '--config', '.gitleaks.toml', '--source', '.') -InstallHint 'Install gitleaks v8.30.1 from official GitHub release with SHA-256 verification'

    # 6. Semgrep (runs when local rule set exists).
    $semgrepDir = Join-Path $repoRoot '.semgrep'
    if (Test-Path $semgrepDir) {
        # Run semgrep tests first to validate rules
        Invoke-GateCommand -Gate 'semgrep test' -Executable 'semgrep' -Arguments @('test', $semgrepDir) -InstallHint 'pip install semgrep'
        # Run semgrep scan with error on findings
        Invoke-GateCommand -Gate 'semgrep' -Executable 'semgrep' -Arguments @('scan', '--config', $semgrepDir, '--error', '--metrics', 'off', '.') -InstallHint 'pip install semgrep'
    } else {
        Write-Host "`n==> [semgrep]" -ForegroundColor Cyan
        Write-Host "SKIPPED: no .semgrep rule directory yet." -ForegroundColor DarkGray
        Add-GateResult -Gate 'semgrep' -Status 'SKIP' -Detail 'No .semgrep rules yet'
    }

    # 7. Licence files and SPDX header check (ADR-005, T-034).
    $spdxScript = Join-Path $PSScriptRoot 'check-spdx.mjs'
    if (Test-Path $spdxScript) {
        Invoke-GateCommand -Gate 'spdx & licences' -Executable 'node' -Arguments @($spdxScript) -InstallHint 'Install Node.js LTS'
    }

    # 8. Dependency 7 day cooldown check (go.sum and console/package-lock.json).
    $depAgeScript = Join-Path $PSScriptRoot 'check-dep-age.mjs'
    if (-not $SkipDepAge -and (Test-Path $depAgeScript)) {
        Invoke-GateCommand -Gate 'dep age (>=7d)' -Executable 'node' -Arguments @($depAgeScript) -InstallHint 'Install Node.js LTS'
    }

    # 8b. Packaging reg.exe lint: Windows PowerShell 5.1 mangles embedded
    # double quotes and drops empty string arguments when calling reg.exe add.
    Write-Host "`n==> [packaging reg.exe lint]" -ForegroundColor Cyan
    $regViolations = @()
    $packRoot = Join-Path $repoRoot 'packaging'
    if (Test-Path -LiteralPath $packRoot) {
        Get-ChildItem -LiteralPath $packRoot -Recurse -Filter '*.ps1' | ForEach-Object {
            $relPath = $_.FullName.Substring($repoRoot.Length).TrimStart('\', '/')
            $lineNo = 0
            foreach ($line in Get-Content -LiteralPath $_.FullName) {
                $lineNo++
                $trimmed = $line.Trim()
                if ($trimmed.StartsWith('#')) { continue }
                if ($trimmed -match '(?i)\breg(\.exe)?\s+add\b') {
                    if ($trimmed -match '(?i)/d\s+(''''''|""|/f\b|$)' -or $trimmed -match '(?i)/d\s+.*"') {
                        $regViolations += "${relPath}:${lineNo}: $trimmed"
                    }
                }
            }
        }
    }
    if ($regViolations.Count -gt 0) {
        Write-Host "FAILED: Unsafe reg.exe add in packaging (use [Microsoft.Win32.Registry]):" -ForegroundColor Red
        $regViolations | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
        Add-GateResult -Gate 'packaging reg.exe lint' -Status 'FAIL' -Detail "$($regViolations.Count) unsafe reg.exe add call(s)"
        $hasFailure = $true
    } else {
        Write-Host "PASSED" -ForegroundColor Green
        Add-GateResult -Gate 'packaging reg.exe lint' -Status 'PASS' -Detail 'OK'
    }

    # 8c. Source hygiene: public code must not reference internal chat ids, assistant
    # tool names or sprint numbers (docs/design/B-059-engineering-quality.md).
    Write-Host "`n==> [source hygiene]" -ForegroundColor Cyan
    $hygienePattern = 'MSG' + '-\d{4}|\b' + 'Claude\b|Anti' + 'gravity|\b' + 'Codex\b|\b' + 'Gemini\b|Nemo' + 'tron|\bSprint ' + '\d'
    $hygieneFiles = git -C $repoRoot ls-files '*.go' '*.ts' '*.svelte' '*.ps1' '*.sh' '*.sql' '*.mjs'
    # Exclude this script itself since it contains the pattern definition
    $hygieneFiles = $hygieneFiles | Where-Object { $_ -ne 'scripts/check.ps1' -and $_ -notmatch '^server/migrations/00(0[1-9]|1[0-3])_' }
    # Migrations 0001 to 0013 are already applied on live installs; their bytes are frozen by checksum, so their old comments cannot be cleaned.
    $hygieneHits = @(Select-String -Path ($hygieneFiles | ForEach-Object { Join-Path $repoRoot $_ }) -Pattern $hygienePattern)
    if ($hygieneHits.Count -gt 0) {
        $hygieneFileCount = @($hygieneHits | Select-Object -Unique -ExpandProperty Path).Count
        Write-Host "FAILED: $($hygieneHits.Count) internal reference(s) in $hygieneFileCount file(s)." -ForegroundColor Red
        Add-GateResult -Gate 'source hygiene' -Status 'FAIL' -Detail "$($hygieneHits.Count) internal reference(s)"
        $script:hasFailure = $true
    } else {
        Write-Host "PASSED" -ForegroundColor Green
        Add-GateResult -Gate 'source hygiene' -Status 'PASS' -Detail 'OK'
    }
    # 8. Console (Svelte + TypeScript) quality gates (A9: enforce ignore-scripts).
    $consoleDir = Join-Path $repoRoot 'console'
    if (-not $SkipConsole -and (Test-Path (Join-Path $consoleDir 'package.json'))) {
        # Verify console/.npmrc keeps ignore-scripts=true (A9 supply chain defense in depth).
        $npmrcPath = Join-Path $consoleDir '.npmrc'
        $npmrcText = if (Test-Path $npmrcPath) { Get-Content -Path $npmrcPath -Raw } else { '' }
        if ($npmrcText -notmatch '(?m)^ignore-scripts\s*=\s*true\s*$') {
            Write-Host "`n==> [console ignore-scripts]" -ForegroundColor Cyan
            Write-Host "FAILED: console/.npmrc must contain ignore-scripts=true (A9)." -ForegroundColor Red
            Add-GateResult -Gate 'console ignore-scripts' -Status 'FAIL' -Detail 'Missing ignore-scripts=true in console/.npmrc'
            $hasFailure = $true
        } else {
            Add-GateResult -Gate 'console ignore-scripts' -Status 'PASS' -Detail 'OK'
        }
        $nodeModulesDir = Join-Path $consoleDir 'node_modules'
        if ($CleanInstall -or (-not (Test-Path $nodeModulesDir))) {
            Invoke-GateCommand -Gate 'console npm ci --ignore-scripts' -Executable 'npm.cmd' -Arguments @('ci', '--ignore-scripts') -WorkingDirectory $consoleDir -InstallHint 'Install Node.js LTS'
        }
        Invoke-GateCommand -Gate 'console check' -Executable 'npm.cmd' -Arguments @('run', 'check') -WorkingDirectory $consoleDir -InstallHint 'Install Node.js LTS'
        Invoke-GateCommand -Gate 'console lint' -Executable 'npm.cmd' -Arguments @('run', 'lint') -WorkingDirectory $consoleDir -InstallHint 'Install Node.js LTS'
        Invoke-GateCommand -Gate 'console test' -Executable 'npm.cmd' -Arguments @('run', 'test') -WorkingDirectory $consoleDir -InstallHint 'Install Node.js LTS'
        if ($ConsoleOutDir -ne '') {
            $absConsoleOut = $ConsoleOutDir
            if (-not [System.IO.Path]::IsPathRooted($absConsoleOut)) {
                $absConsoleOut = Join-Path $repoRoot $absConsoleOut
            }
            Invoke-GateCommand -Gate 'console build' -Executable 'npx.cmd' -Arguments @('vite', 'build', '--outDir', $absConsoleOut, '--emptyOutDir') -WorkingDirectory $consoleDir -InstallHint 'Install Node.js LTS'
        } else {
            Invoke-GateCommand -Gate 'console build' -Executable 'npm.cmd' -Arguments @('run', 'build') -WorkingDirectory $consoleDir -InstallHint 'Install Node.js LTS'
        }
        $npmAuditScript = Join-Path $PSScriptRoot 'check-npm-audit.mjs'
        if (Test-Path $npmAuditScript) {
            Invoke-GateCommand -Gate 'console audit' -Executable 'node' -Arguments @($npmAuditScript) -InstallHint 'Install Node.js LTS'
        } else {
            Invoke-GateCommand -Gate 'console audit' -Executable 'npm.cmd' -Arguments @('audit', '--audit-level=moderate') -WorkingDirectory $consoleDir -InstallHint 'Install Node.js LTS'
        }
    }
} finally {
    Pop-Location
}

Write-Host "`n================ Ruru Quality Gate Summary ================" -ForegroundColor White
$results | Format-Table -AutoSize

if ($hasFailure) {
    Write-Host "Quality gates FAILED." -ForegroundColor Red
    exit 1
}

Write-Host "All executed quality gates PASSED." -ForegroundColor Green
exit 0
