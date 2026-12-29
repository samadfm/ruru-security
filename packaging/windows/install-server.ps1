# SPDX-License-Identifier: AGPL-3.0-only
<#
.SYNOPSIS
    Installs Ruru Server as a Windows service with local PostgreSQL and ADR-030 firewall rules.

.DESCRIPTION
    1. Copies ruru-server.exe and built console static assets into C:\Program Files\Ruru\Server.
    2. Creates C:\ProgramData\Ruru\Server with SYSTEM and Administrators only NTFS ACLs.
    3. Optionally bootstraps a local PostgreSQL 16 database (role ruru_app + database ruru)
       using server\migrations\0001_init.sql and writes the connection string to
       C:\ProgramData\Ruru\Server\server.env (never echoed to stdout).
    4. Installs and starts the RuruServer Windows service.
    5. Creates Windows Defender Firewall rules per ADR-030:
       - TCP 8443 inbound for agent mTLS connections (the only port to forward on router)
       - TCP 9443 inbound strictly for LocalSubnet on Private/Domain profiles (LAN console only)

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\packaging\windows\install-server.ps1 -ServerBinary .\dist\release\windows-amd64\ruru-server.exe
#>

[CmdletBinding()]
param(
    [string]$ServerBinary = '',
    [string]$ConsoleDistDir = '',
    [string]$InstallDir = 'C:\Program Files\Ruru\Server',
    [string]$DataDir = 'C:\ProgramData\Ruru\Server',
    [ValidateSet('', 'localhost', 'lan')]
    [string]$ConsoleMode = '',
    [string]$ConsoleHostname = '',
    [string]$ConsoleBindAddr = '127.0.0.1:9443',
    [string]$AgentBindAddr = ':8443',
    [switch]$SkipDatabaseInit,
    [string]$PostgresSuperUser = 'postgres',
    [string]$PostgresHost = '127.0.0.1',
    [int]$PostgresPort = 5432
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Require Administrator elevation.
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'install-server.ps1 must be run from an elevated Administrator PowerShell session.'
}

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if ($ServerBinary -eq '') {
    $ServerBinary = Join-Path $repoRoot 'dist\release\windows-amd64\ruru-server.exe'
}
if ($ConsoleDistDir -eq '') {
    $ConsoleDistDir = Join-Path $repoRoot 'console\dist'
}
if (-not (Test-Path $ServerBinary)) {
    throw "ruru-server.exe not found at '$ServerBinary'. Run scripts\build-release.ps1 first."
}

$probePort = [int]($AgentBindAddr.Substring($AgentBindAddr.LastIndexOf(':') + 1))
$busy = @(Get-NetTCPConnection -State Listen -LocalPort $probePort -ErrorAction SilentlyContinue | Where-Object { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Path -ne (Join-Path $InstallDir 'ruru-server.exe') })
if ($busy.Count -gt 0) {
    $owner = (Get-Process -Id $busy[0].OwningProcess -ErrorAction SilentlyContinue).Path
    throw "Agent port $probePort is already used by $owner. Re-run with -AgentBindAddr ':8444' (or another free port)."
}

# 0. Stop any existing RuruServer service/process and wait up to 90 s before replacing files.
$existingSrv = Get-Service -Name 'RuruServer' -ErrorAction SilentlyContinue
if ($null -ne $existingSrv -and $existingSrv.Status -ne 'Stopped') {
    Write-Host 'Stopping existing RuruServer service before installing updated binary...' -ForegroundColor Cyan
    Stop-Service -Name 'RuruServer' -Force -ErrorAction SilentlyContinue
}
$waitDeadline = (Get-Date).AddSeconds(90)
while ((Get-Process -Name 'ruru-server' -ErrorAction SilentlyContinue) -and ((Get-Date) -lt $waitDeadline)) {
    Start-Sleep -Seconds 2
}
$stillRunning = @(Get-Process -Name 'ruru-server' -ErrorAction SilentlyContinue)
if ($stillRunning.Count -gt 0) {
    Write-Warning 'ruru-server did not exit within 90 seconds; stopping it so the install can continue.'
    $stillRunning | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 3
    if (Get-Process -Name 'ruru-server' -ErrorAction SilentlyContinue) {
        throw 'ruru-server is still running. Nothing was changed; close it and re-run install-server.ps1.'
    }
}

# 1. Stage binaries and console assets.
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
$installedBin = Join-Path $InstallDir 'ruru-server.exe'
Copy-Item -Force -Path $ServerBinary -Destination $installedBin

$targetConsoleDir = Join-Path $DataDir 'console'
if (Test-Path (Join-Path $ConsoleDistDir 'index.html')) {
    New-Item -ItemType Directory -Force -Path $targetConsoleDir | Out-Null
    Copy-Item -Recurse -Force -Path (Join-Path $ConsoleDistDir '*') -Destination $targetConsoleDir
}

# 2. Restrict NTFS permissions on DataDir to SYSTEM and Administrators only.
& icacls.exe $DataDir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Failed to apply restrictive ACL to $DataDir"
}

# 3. Bootstrap local PostgreSQL database and least-privilege ruru_app role.
$envFile = Join-Path $DataDir 'server.env'
$dbURL = ''
if (-not $SkipDatabaseInit) {
    $psql = Get-Command psql.exe -ErrorAction SilentlyContinue
    if ($null -eq $psql) {
        throw 'psql.exe not found on PATH. Run: $env:Path += '';C:\Program Files\PostgreSQL\16\bin'' then re-run. (Use -SkipDatabaseInit only if server.env already has RURU_DATABASE_DSN.)'
    } else {
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $ownerBytes = New-Object byte[] 24
        $appBytes = New-Object byte[] 24
        $rng.GetBytes($ownerBytes)
        $rng.GetBytes($appBytes)
        $ownerPass = [Convert]::ToBase64String($ownerBytes).Replace('+', 'A').Replace('/', 'B').Replace('=', '')
        $appPass = [Convert]::ToBase64String($appBytes).Replace('+', 'A').Replace('/', 'B').Replace('=', '')

        $migrationsDir = Join-Path $repoRoot 'server\migrations'
        $migrationFiles = @(Get-ChildItem -Path $migrationsDir -Filter '*.sql' -File | Sort-Object Name)
        if ($migrationFiles.Count -eq 0) {
            throw "No database migrations found in $migrationsDir"
        }

        Write-Host 'Initializing PostgreSQL database ruru with ruru_owner (migrations) and ruru_app (NOSUPERUSER NOBYPASSRLS)...' -ForegroundColor Cyan
        & $psql.Source -h $PostgresHost -p $PostgresPort -U $PostgresSuperUser -v ON_ERROR_STOP=1 -c "DO `$`$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'ruru_owner') THEN CREATE ROLE ruru_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; END IF; IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'ruru_app') THEN CREATE ROLE ruru_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; END IF; END `$`$;"
        $alterRoleSql = "SET log_statement = 'none';`nALTER ROLE ruru_owner WITH PASSWORD '$ownerPass';`nALTER ROLE ruru_app WITH PASSWORD '$appPass';`n"
        $alterRoleSql | & $psql.Source -h $PostgresHost -p $PostgresPort -U $PostgresSuperUser -v ON_ERROR_STOP=1
        $dbExists = & $psql.Source -h $PostgresHost -p $PostgresPort -U $PostgresSuperUser -tAc "SELECT 1 FROM pg_database WHERE datname='ruru'"
        if ("$dbExists".Trim() -ne '1') {
            & $psql.Source -h $PostgresHost -p $PostgresPort -U $PostgresSuperUser -v ON_ERROR_STOP=1 -c "CREATE DATABASE ruru OWNER ruru_owner;"
        }
        & $psql.Source -h $PostgresHost -p $PostgresPort -U $PostgresSuperUser -d ruru -v ON_ERROR_STOP=1 -c "CREATE EXTENSION IF NOT EXISTS pgcrypto; ALTER SCHEMA public OWNER TO ruru_owner; REVOKE CREATE ON SCHEMA public FROM PUBLIC;"

        $prevPGPass = $env:PGPASSWORD
        try {
            $env:PGPASSWORD = $ownerPass
            foreach ($mf in $migrationFiles) {
                Write-Host "Applying migration $($mf.Name)..." -ForegroundColor Cyan
                & $psql.Source -h $PostgresHost -p $PostgresPort -U ruru_owner -d ruru -v ON_ERROR_STOP=1 -f $mf.FullName
            }
        } finally {
            $env:PGPASSWORD = $prevPGPass
        }

        $dbURL = "postgres://ruru_app:$appPass@${PostgresHost}:${PostgresPort}/ruru?sslmode=disable"
        $ownerDSN = "postgres://ruru_owner:$ownerPass@${PostgresHost}:${PostgresPort}/ruru?sslmode=disable"
    }
}

# 2b. Create 256-bit Server master key OUTSIDE DataDir.
$keyDir = 'C:\ProgramData\Ruru\Keys'
$masterKeyFile = Join-Path $keyDir 'master.key'
New-Item -ItemType Directory -Force -Path $keyDir | Out-Null
& icacls.exe $keyDir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' | Out-Null
if ((Get-Variable -Name ownerDSN -ErrorAction SilentlyContinue) -and $ownerDSN -ne '') {
    $ownerEnvFile = Join-Path $keyDir 'owner.env'
    [System.IO.File]::WriteAllText($ownerEnvFile, "RURU_OWNER_DSN=$ownerDSN`n", (New-Object System.Text.UTF8Encoding($false)))
    & icacls.exe $ownerEnvFile /inheritance:r /grant:r 'SYSTEM:F' 'BUILTIN\Administrators:F' | Out-Null
}
if (-not (Test-Path $masterKeyFile)) {
    $mkRng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $mkBytes = New-Object byte[] 32
    $mkRng.GetBytes($mkBytes)
    $mkHex = ([System.BitConverter]::ToString($mkBytes)).Replace('-', '').ToLowerInvariant()
    [System.Array]::Clear($mkBytes, 0, $mkBytes.Length)
    Set-Content -Path $masterKeyFile -Value $mkHex -NoNewline -Encoding ASCII
    & icacls.exe $masterKeyFile /inheritance:r /grant:r 'SYSTEM:F' 'BUILTIN\Administrators:F' | Out-Null
}

function Test-RuruConsoleHostname {
    param([string]$Name)
    $h = $Name.Trim().ToLowerInvariant()
    if ($h -eq '' -or $h.Length -gt 253) { return $false }
    $ipObj = $null
    if ([System.Net.IPAddress]::TryParse($h, [ref]$ipObj)) { return $false }
    if ($h -match '[^a-z0-9.\-]' -or $h.StartsWith('.') -or $h.EndsWith('.')) { return $false }
    $parts = $h.Split('.')
    $allNumParts = ($parts.Count -le 4)
    foreach ($p in $parts) {
        if ($p.Length -eq 0 -or $p.Length -gt 63 -or $p.StartsWith('-') -or $p.EndsWith('-')) { return $false }
        if ($p -notmatch '^([0-9]+|0x[0-9a-f]+|0[0-7]+)$') { $allNumParts = $false }
    }
    if ($allNumParts) { return $false }
    if ($parts[$parts.Count - 1] -match '^[0-9]+$') { return $false }
    return $true
}

# 3b. Resolve B-012 console bind mode (localhost-only default or LAN on Private/Domain LocalSubnet).
if ($ConsoleMode -eq '') {
    if ($ConsoleBindAddr -match '^(0\.0\.0\.0|\[::\]|):') {
        $ConsoleMode = 'lan'
    } elseif ([Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
        $ans = Read-Host -Prompt 'Allow LAN console access on port 9443 (Private/Domain LocalSubnet only, never Public)? [y/N]'
        if ($ans -match '^(y|yes)$') {
            $ConsoleMode = 'lan'
        } else {
            $ConsoleMode = 'localhost'
        }
    } else {
        $ConsoleMode = 'localhost'
    }
}
if ($ConsoleMode -eq 'lan') {
    if ($ConsoleBindAddr -eq '127.0.0.1:9443') {
        $ConsoleBindAddr = '0.0.0.0:9443'
    }
    if ($ConsoleHostname -ne '') {
        if (-not (Test-RuruConsoleHostname -Name $ConsoleHostname)) {
            throw "Invalid -ConsoleHostname '$ConsoleHostname': must be a computer name or FQDN (not a password, number, or IP address)."
        }
        $ConsoleHostname = $ConsoleHostname.Trim().ToLowerInvariant()
    } else {
        $defaultHost = $env:COMPUTERNAME.ToLowerInvariant()
        if ([Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
            while ($true) {
                $customHost = Read-Host -Prompt "Computer name for the LAN address (not a password). Press Enter to use '$defaultHost'"
                $candidate = if ($customHost -and $customHost.Trim() -ne '') { $customHost.Trim().ToLowerInvariant() } else { $defaultHost }
                if (Test-RuruConsoleHostname -Name $candidate) {
                    $ConsoleHostname = $candidate
                    break
                }
                Write-Warning "Invalid computer name '$candidate'. Enter a DNS hostname such as '$defaultHost' or 'ruru.home.lan' (not a number, IP address, or password)."
            }
        } else {
            $ConsoleHostname = $defaultHost
        }
    }
}

$envLines = @(
    "RURU_AGENT_ADDR=$AgentBindAddr"
    "RURU_CONSOLE_MODE=$ConsoleMode"
    "RURU_CONSOLE_ADDR=$ConsoleBindAddr"
    "RURU_DATA_DIR=$DataDir"
    "RURU_CONSOLE_DIR=$targetConsoleDir"
    "RURU_MASTER_KEY_FILE=$masterKeyFile"
)
if ($ConsoleHostname -ne '') {
    $envLines += "RURU_CONSOLE_HOSTNAME=$ConsoleHostname"
}
if ($dbURL -ne '') {
    $envLines += "RURU_DATABASE_DSN=$dbURL"
}
[System.IO.File]::WriteAllText($envFile, ($envLines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))  # no BOM: a BOM would hide the first key from the server
& icacls.exe $envFile /inheritance:r /grant:r 'SYSTEM:F' 'BUILTIN\Administrators:F' | Out-Null

# 4. Configure ADR-030 / B-012 Windows Firewall rules.
$agentPort = [int]($AgentBindAddr.Substring($AgentBindAddr.LastIndexOf(':') + 1))
$consolePort = [int]($ConsoleBindAddr.Substring($ConsoleBindAddr.LastIndexOf(':') + 1))
foreach ($old in @(Get-NetFirewallRule -DisplayName 'Ruru Server Agent (TCP *' -ErrorAction SilentlyContinue)) {
    if ($old.DisplayName -ne "Ruru Server Agent (TCP $agentPort)") { Remove-NetFirewallRule -Name $old.Name }
}
if (-not (Get-NetFirewallRule -DisplayName "Ruru Server Agent (TCP $agentPort)" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule `
        -DisplayName "Ruru Server Agent (TCP $agentPort)" `
        -Direction Inbound `
        -Action Allow `
        -Protocol TCP `
        -LocalPort $agentPort `
        -Profile Domain,Private,Public `
        -Program $installedBin | Out-Null
}
function Get-RuruPrimaryLanInterface {
    # Bind LAN console firewall rules strictly to the primary physical default-route
    # interface (A2), excluding virtual/WSL/Hyper-V/VPN adapters.
    $virtualPattern = '(?i)(vethernet|hyper-v|wsl|vmware|virtualbox|tailscale|wireguard|zerotier|loopback|tap-|tun|docker|npcap)'
    $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Sort-Object { $_.RouteMetric + $_.InterfaceMetric })
    foreach ($route in $routes) {
        $adapter = Get-NetAdapter -InterfaceIndex $route.InterfaceIndex -ErrorAction SilentlyContinue
        if ($null -eq $adapter -or $adapter.Status -ne 'Up') { continue }
        if ($adapter.InterfaceAlias -match $virtualPattern -or $adapter.InterfaceDescription -match $virtualPattern) { continue }
        $ipObj = Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
            Select-Object -First 1
        if ($null -ne $ipObj) {
            return [PSCustomObject]@{
                InterfaceAlias = [string]$adapter.InterfaceAlias
                IPAddress      = [string]$ipObj.IPAddress
            }
        }
    }
    return $null
}

$lanRuleName = "Ruru Server Console (TCP $consolePort LAN)"
if ($ConsoleMode -eq 'lan') {
    $existingLanRule = Get-NetFirewallRule -DisplayName $lanRuleName -ErrorAction SilentlyContinue
    if ($null -ne $existingLanRule) {
        Remove-NetFirewallRule -DisplayName $lanRuleName -ErrorAction SilentlyContinue
    }
    $primaryLan = Get-RuruPrimaryLanInterface
    $fwParams = @{
        DisplayName   = $lanRuleName
        Direction     = 'Inbound'
        Action        = 'Allow'
        Protocol      = 'TCP'
        LocalPort     = $consolePort
        RemoteAddress = 'LocalSubnet'
        Profile       = @('Domain', 'Private')
        Program       = $installedBin
    }
    if ($null -ne $primaryLan) {
        $fwParams['InterfaceAlias'] = $primaryLan.InterfaceAlias
        $fwParams['LocalAddress'] = $primaryLan.IPAddress
    } else {
        Write-Warning 'Could not identify primary physical default-route NIC; creating LAN rule with LocalSubnet on Domain/Private only.'
    }
    New-NetFirewallRule @fwParams | Out-Null
    # The LAN rule never applies on a Public network (by design). Warn instead of silently failing.
    $publicNics = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.NetworkCategory -eq 'Public' })
    foreach ($nic in $publicNics) {
        Write-Warning ("Network '{0}' is set to Public, so other LAN devices cannot reach the console. If this is your trusted home or office LAN, run in this admin window: Set-NetConnectionProfile -InterfaceAlias '{0}' -NetworkCategory Private" -f $nic.InterfaceAlias)
    }
} else {
    Remove-NetFirewallRule -DisplayName $lanRuleName -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName 'Ruru Server Console (TCP 9443 LAN)' -ErrorAction SilentlyContinue
}

# 5. Register and start the Windows service.
$existing = Get-Service -Name 'RuruServer' -ErrorAction SilentlyContinue
if ($null -eq $existing) {
    & $installedBin install
    if ($LASTEXITCODE -ne 0) {
        throw 'ruru-server install failed'
    }
}
& $installedBin start
if ($LASTEXITCODE -ne 0) {
    throw 'ruru-server start failed'
}
Start-Sleep -Seconds 2

$consoleCaPath = Join-Path $DataDir 'ruru-console-ca.crt'
$caFingerprint = ''
if (Test-Path $consoleCaPath) {
    $x509 = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($consoleCaPath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha.ComputeHash($x509.RawData)
        $caFingerprint = ([BitConverter]::ToString($hashBytes)).Replace('-', ':')
        $currentThumb = $x509.Thumbprint

        # B-054: Trust the name-constrained Ruru Console CA in LocalMachine\Root so
        # Chrome, Edge, and every local Windows user trust https://localhost:9443
        # without browser warnings, and prune stale Ruru Console CAs with old thumbprints.
        foreach ($storeLoc in @('Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root')) {
            $stale = @(Get-ChildItem -Path $storeLoc -ErrorAction SilentlyContinue | Where-Object {
                $_.Subject -like '*CN=Ruru Console CA*' -and $_.Thumbprint -ne $currentThumb
            })
            foreach ($oldCert in $stale) {
                Remove-Item -LiteralPath $oldCert.PSPath -Force -ErrorAction SilentlyContinue
            }
        }
        $alreadyTrusted = @(Get-ChildItem -Path 'Cert:\LocalMachine\Root' -ErrorAction SilentlyContinue | Where-Object {
            $_.Thumbprint -eq $currentThumb
        })
        if ($alreadyTrusted.Count -eq 0) {
            & certutil.exe -addstore Root $consoleCaPath | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Write-Host "Trusted Ruru Console CA in LocalMachine\Root ($currentThumb)." -ForegroundColor Green
            } else {
                Write-Warning "certutil -addstore Root returned exit code $LASTEXITCODE; trust $consoleCaPath manually if browsers warn."
            }
        }
        # Enable Firefox enterprise root import only when Firefox is installed.
        $firefoxInstalled = (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Mozilla\Mozilla Firefox') -or
            (Test-Path -LiteralPath 'C:\Program Files\Mozilla Firefox\firefox.exe') -or
            (Test-Path -LiteralPath 'C:\Program Files (x86)\Mozilla Firefox\firefox.exe')
        if ($firefoxInstalled) {
            $ffCertPolicyPath = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\Certificates'
            if (-not (Test-Path -LiteralPath $ffCertPolicyPath)) {
                New-Item -Path $ffCertPolicyPath -Force | Out-Null
            }
            New-ItemProperty -Path $ffCertPolicyPath -Name 'ImportEnterpriseRoots' -Value 1 -PropertyType DWord -Force | Out-Null
            Write-Host 'Enabled Firefox enterprise root trust so Firefox trusts the local Ruru Console CA.' -ForegroundColor Green
        }
    } finally {
        $sha.Dispose()
        $x509.Dispose()
    }
}

Write-Host "RuruServer installed and started. Console mode: $ConsoleMode ($ConsoleBindAddr)  Agent port: $AgentBindAddr" -ForegroundColor Green
Write-Host "Local console URL: https://localhost:$consolePort" -ForegroundColor Green
if ($ConsoleMode -eq 'lan' -and $ConsoleHostname -ne '') {
    Write-Host "LAN console URL (use this hostname for passkeys): https://${ConsoleHostname}:$consolePort" -ForegroundColor Cyan
}
if ($caFingerprint -ne '') {
    Write-Host "Console CA certificate: $consoleCaPath" -ForegroundColor Cyan
    Write-Host "Console CA SHA-256 fingerprint (verify before trusting on another admin PC): $caFingerprint" -ForegroundColor Yellow
    Write-Host "On this PC, Chrome, Edge, and Firefox (after restart) trust the name-constrained Console CA automatically." -ForegroundColor Green
    Write-Host "To trust it on another Windows admin PC (pinned SHA-256, current user, no elevation required):" -ForegroundColor Yellow
    Write-Host "  `$expected = ('$caFingerprint' -replace '[:\s-]','').ToLowerInvariant(); `$tmp = Join-Path `$env:TEMP 'ruru-console-ca.crt'; curl.exe -fsSLk 'https://${ConsoleHostname}:$consolePort/api/v1/ca/console.crt' -o `$tmp; `$actual = ((certutil.exe -hashfile `$tmp SHA256 | Select-Object -Skip 1 -First 1) -replace '\s','').ToLowerInvariant(); if (`$actual -ne `$expected) { Remove-Item `$tmp -Force; throw 'SHA-256 mismatch' }; certutil.exe -user -addstore Root `$tmp; Remove-Item `$tmp -Force" -ForegroundColor Cyan
}
