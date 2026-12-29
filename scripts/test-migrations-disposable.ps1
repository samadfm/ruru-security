# SPDX-License-Identifier: AGPL-3.0-only
<#
.SYNOPSIS
    Runs every embedded migration (0001 to latest) and the PostgreSQL RLS invariant
    tests against a disposable database, then drops it. The live ruru database is
    never touched.

.DESCRIPTION
    1. Asks once for the postgres superuser password (kept only in this process).
    2. Creates database ruru_migtest owned by ruru_owner with pgcrypto.
    3. Sets RURU_TEST_OWNER_DSN from owner.env (password reused, database swapped).
    4. Runs the PostgreSQL migration and FORCE RLS invariant tests.
    5. Drops ruru_migtest and clears secrets from the environment.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\test-migrations-disposable.ps1
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = '',
    [string]$OwnerEnv = 'C:\ProgramData\Ruru\Keys\owner.env',
    [string]$PostgresHost = '127.0.0.1',
    [int]$PostgresPort = 5432,
    [string]$TestDatabase = 'ruru_migtest'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated Administrator PowerShell (owner.env is readable only by Administrators).'
}
if ($TestDatabase -notmatch '^ruru_[a-z0-9_]{1,40}$' -or $TestDatabase -eq 'ruru') {
    throw 'TestDatabase must look like ruru_<name> and must never be the live ruru database.'
}
if ($RepoRoot -eq '') { $RepoRoot = Split-Path -Parent $PSScriptRoot }

$psql = (Get-ChildItem -Path 'C:\Program Files\PostgreSQL\*\bin\psql.exe' -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1).FullName
if (-not $psql) { throw 'psql.exe not found under C:\Program Files\PostgreSQL.' }

$ownerLine = (Get-Content -LiteralPath $OwnerEnv | Where-Object { $_ -like 'RURU_OWNER_DSN=*' } | Select-Object -First 1)
if (-not $ownerLine) { throw "RURU_OWNER_DSN not found in $OwnerEnv" }
$ownerDsn = $ownerLine.Substring('RURU_OWNER_DSN='.Length)
$testDsn = [regex]::Replace($ownerDsn, '/[^/?]+(\?|$)', "/$TestDatabase`$1", 1)
if ($testDsn -eq $ownerDsn -or $testDsn -notmatch "/$TestDatabase(\?|$)") { throw 'Could not derive the disposable DSN safely.' }

$testExit = 1
$sec = Read-Host -Prompt 'PostgreSQL superuser (postgres) password' -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try {
    $env:PGPASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
    $create = "DROP DATABASE IF EXISTS $TestDatabase;`nCREATE DATABASE $TestDatabase OWNER ruru_owner;`n"
    $create | & $psql -h $PostgresHost -p $PostgresPort -U postgres -d postgres -v ON_ERROR_STOP=1 -q
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the disposable database.' }
    'CREATE EXTENSION IF NOT EXISTS pgcrypto;' | & $psql -h $PostgresHost -p $PostgresPort -U postgres -d $TestDatabase -v ON_ERROR_STOP=1 -q
    if ($LASTEXITCODE -ne 0) { throw 'Could not enable pgcrypto in the disposable database.' }

    $env:RURU_TEST_OWNER_DSN = $testDsn
    Push-Location $RepoRoot
    try {
        Write-Host 'Running migration and FORCE RLS invariant tests on the disposable database...' -ForegroundColor Cyan
        & go test -count=1 -v -run 'Postgres|Migrat|B010|Detections' ./internal/server/isolation/ ./cmd/ruru-server/ 2>&1 |
            Select-String -Pattern '^(=== RUN|--- (PASS|FAIL|SKIP)|ok|FAIL|PASS)' | ForEach-Object { $_.Line }
        $testExit = $LASTEXITCODE
    } finally {
        Pop-Location
    }
} finally {
    Remove-Item Env:RURU_TEST_OWNER_DSN -ErrorAction SilentlyContinue
    if ($env:PGPASSWORD) {
        "DROP DATABASE IF EXISTS $TestDatabase WITH (FORCE);" | & $psql -h $PostgresHost -p $PostgresPort -U postgres -d postgres -q 2>$null
    }
    Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}
if ($testExit -ne 0) { throw 'Disposable database tests FAILED. Do not upgrade; review the output.' }
Write-Host 'All disposable database tests passed. The live database was not touched.' -ForegroundColor Green
