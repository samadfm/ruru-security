# SPDX-License-Identifier: AGPL-3.0-only
# Migration rehearsal: applies the OLD release migrations to a disposable database,
# adds sample rows, then applies the NEW migrations on top. Windows PowerShell 5.1.
# Usage: .\scripts\migration-rehearsal.ps1 -OldRef 81ba22d -NewRepo <path to the repository checkout>
param(
  [Parameter(Mandatory = $true)][string]$OldRef,
  [Parameter(Mandatory = $true)][string]$NewRepo,
  [int]$Port = 55432
)
$ErrorActionPreference = 'Stop'
$env:GOTOOLCHAIN = 'local'
$pgBin = (Get-ChildItem 'C:\Program Files\PostgreSQL\*\bin' -Directory | Sort-Object FullName -Descending | Select-Object -First 1).FullName
$psql = Join-Path $pgBin 'psql.exe'
$db = 'ruru_rehearsal_' + (Get-Date -Format 'HHmmss')
$oldExe = Join-Path $env:TEMP ($db + '_old.exe')
$newExe = Join-Path $env:TEMP ($db + '_new.exe')
function Q($sql) { & $psql -h 127.0.0.1 -p $Port -U postgres -d postgres -v ON_ERROR_STOP=1 -q -t -A -c $sql }
try {
  Q "CREATE DATABASE $db OWNER ruru_owner"
  $oldTree = Join-Path $env:TEMP ($db + '_oldtree'); & git -C $NewRepo worktree add --detach $oldTree $OldRef | Out-Null
  Push-Location $oldTree; & go build -o $oldExe ./cmd/ruru-server; if ($LASTEXITCODE -ne 0) { throw 'old build failed' }; Pop-Location
  Push-Location $NewRepo; & go build -o $newExe ./cmd/ruru-server; if ($LASTEXITCODE -ne 0) { throw 'new build failed' }; Pop-Location
  $env:RURU_OWNER_DSN = "postgres://ruru_owner@127.0.0.1:$Port/${db}?sslmode=disable"
  Write-Host '== apply OLD migrations'
  & $oldExe migrate; if ($LASTEXITCODE -ne 0) { throw 'old migrate failed' }
  $before = & $psql -h 127.0.0.1 -p $Port -U postgres -d $db -t -A -c 'SELECT count(*) FROM applied_migrations'
  Write-Host "migrations before: $before"
  Write-Host '== seed sample rows (as superuser, they exist before the new migrations run)'
  & $psql -h 127.0.0.1 -p $Port -U postgres -d $db -v ON_ERROR_STOP=1 -q -f (Join-Path $PSScriptRoot 'migration-rehearsal-seed.sql'); if ($LASTEXITCODE -ne 0) { throw 'seed failed' }
  Write-Host '== apply NEW migrations on top'
  & $newExe migrate; if ($LASTEXITCODE -ne 0) { throw 'new migrate failed' }
  $after = & $psql -h 127.0.0.1 -p $Port -U postgres -d $db -t -A -c 'SELECT count(*) FROM applied_migrations'
  Write-Host "migrations after: $after"
  Write-Host '== run NEW migrate again (must be a no-op)'
  & $newExe migrate; if ($LASTEXITCODE -ne 0) { throw 'second migrate failed' }
  $rls = & $psql -h 127.0.0.1 -p $Port -U postgres -d $db -t -A -c "SELECT count(*) FROM pg_tables t JOIN pg_namespace n ON n.nspname=t.schemaname JOIN pg_class c ON c.relname=t.tablename AND c.relnamespace=n.oid WHERE t.schemaname='public' AND t.tablename IN ('remote_sessions') AND c.relforcerowsecurity"
  Write-Host "remote_sessions forced RLS: $rls"
  if (([string]$rls).Trim() -ne '1') { throw 'remote_sessions must have forced row level security' }
  $checks = @(
    @('web_policies client_id filled', 'SELECT count(*) FROM web_policies WHERE client_id IS NOT NULL'),
    @('web_access_requests client_id filled', 'SELECT count(*) FROM web_access_requests WHERE client_id IS NOT NULL'),
    @('firewall_rules created_by_id kept', 'SELECT count(*) FROM firewall_rules WHERE created_by_id IS NOT NULL'),
    @('firewall_profiles created_by_id kept', 'SELECT count(*) FROM firewall_profiles WHERE created_by_id IS NOT NULL'),
    @('vault_headers client_id filled', 'SELECT count(*) FROM vault_headers WHERE client_id IS NOT NULL')
  )
  foreach ($c in $checks) {
    $n = & $psql -h 127.0.0.1 -p $Port -U postgres -d $db -t -A -c $c[1]
    Write-Host ("{0}: {1}" -f $c[0], $n)
    if ([int]$n -lt 1) { throw ("seeded row lost: " + $c[0]) }
  }  if ([int]$after -le [int]$before) { throw 'no new migrations were applied' }
  Write-Host 'REHEARSAL PASSED'
} finally {
  Remove-Item Env:RURU_OWNER_DSN -ErrorAction SilentlyContinue
  Remove-Item $oldExe, $newExe -Force -ErrorAction SilentlyContinue
  if ($oldTree) { & git -C $NewRepo worktree remove --force $oldTree 2>$null }
  & $psql -h 127.0.0.1 -p $Port -U postgres -d postgres -q -c "DROP DATABASE IF EXISTS $db WITH (FORCE)" 2>$null
}