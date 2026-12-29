# SPDX-License-Identifier: AGPL-3.0-only
<#
.SYNOPSIS
    Upgrades the live local Windows RuruServer and RuruAgent installation in 1 command.

.DESCRIPTION
    1. Stops RuruAgent and RuruServer Windows services cleanly (never touches Docker containers).
    2. Copies freshly built ruru-server.exe, ruru-agent.exe, console\dist, and cross-built
       release binaries into <serverDir>\releases so GET /agent/v1/download/{os}/{arch} works.
    3. Ensures C:\ProgramData\Ruru\Keys\owner.env exists (SYSTEM and Administrators only).
       On a pre-Stage-2 install where owner.env does not exist yet, prompts once for the
       postgres superuser password, rotates ruru_owner's password, writes owner.env, and clears PGPASSWORD.
    4. Runs `ruru-server.exe migrate` to apply any pending SQL migrations (e.g. 0006) with SHA-256 verification.
    5. Restarts RuruServer and RuruAgent, prints versions, service states, and memory usage.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\packaging\windows\upgrade-local.ps1
#>

[CmdletBinding()]
param(
    [string]$RepoRoot = '',
    [string]$StagingDir = '',
    [string]$KeysDir = 'C:\ProgramData\Ruru\Keys',
    [string]$PostgresHost = '127.0.0.1',
    [int]$PostgresPort = 5432,
    [string]$DatabaseName = 'ruru',
    [ValidateSet('', 'localhost', 'lan')]
    [string]$ConsoleMode = '',
    [string]$ConsoleHostname = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'upgrade-local.ps1 must be run from an elevated Administrator PowerShell session.'
}

if ($RepoRoot -eq '') {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}

function Assert-RuruVerifiedBuildManifest {
    param(
        [Parameter(Mandatory = $true)][string]$RepoRoot,
        [Parameter(Mandatory = $true)][string]$ManifestPath,
        [Parameter(Mandatory = $true)][string]$ReleaseDir,
        [Parameter(Mandatory = $true)][string]$ConsoleDir
    )
    if (-not (Test-Path -LiteralPath $ManifestPath)) {
        throw "Refusing upgrade: CI build manifest not found at $ManifestPath. Run scripts\ci.ps1 on HEAD first."
    }
    $raw = [System.IO.File]::ReadAllText($ManifestPath, [System.Text.UTF8Encoding]::new($false))
    $manifest = $raw | ConvertFrom-Json
    if ($null -eq $manifest -or $manifest.overall -ne 'PASSED') {
        throw "Refusing upgrade: CI manifest at $ManifestPath is not PASSED."
    }
    $manifestCommit = ([string]$manifest.git_commit).Trim().ToLowerInvariant()
    if ($manifestCommit -notmatch '^[0-9a-f]{40}$') {
        throw "Refusing upgrade: CI manifest has invalid git_commit '$manifestCommit'."
    }
    $headOut = @(& git -C $RepoRoot rev-parse HEAD)
    if ($LASTEXITCODE -ne 0 -or $headOut.Count -eq 0 -or [string]::IsNullOrWhiteSpace([string]$headOut[0])) {
        throw "Refusing upgrade: unable to resolve git HEAD in $RepoRoot."
    }
    $headCommit = ([string]$headOut[0]).Trim().ToLowerInvariant()
    if ($headCommit -ne $manifestCommit) {
        throw "Refusing stale build: CI manifest commit ($manifestCommit) does not match repo HEAD ($headCommit). Run scripts\ci.ps1 on HEAD first."
    }

    if ($null -eq $manifest.binaries) {
        throw "Refusing upgrade: CI manifest is missing binaries map."
    }
    $binProps = @($manifest.binaries.PSObject.Properties)
    if ($binProps.Count -eq 0) {
        throw "Refusing upgrade: CI manifest binaries map is empty."
    }
    $seenBins = @{}
    foreach ($p in $binProps) {
        $rel = [string]$p.Name
        $expected = ([string]$p.Value).Trim().ToLowerInvariant()
        if ($rel -match '\.\.' -or [System.IO.Path]::IsPathRooted($rel)) {
            throw "Refusing upgrade: unsafe binary path '$rel' in CI manifest."
        }
        $fullPath = Join-Path $ReleaseDir ($rel.Replace('/', '\'))
        if (-not (Test-Path -LiteralPath $fullPath)) {
            throw "Refusing stale build: binary missing: $fullPath. Run scripts\ci.ps1 first."
        }
        $actual = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "Refusing stale or modified binary: $rel (expected $expected, got $actual). Run scripts\ci.ps1 first."
        }
        $seenBins[$rel] = $true
    }
    foreach ($reqBin in @('windows-amd64/ruru-server.exe', 'windows-amd64/ruru-agent.exe')) {
        if (-not $seenBins.ContainsKey($reqBin)) {
            throw "Refusing upgrade: CI manifest missing required binary '$reqBin'."
        }
    }

    if ($null -eq $manifest.console) {
        throw "Refusing upgrade: CI manifest is missing console map."
    }
    $conProps = @($manifest.console.PSObject.Properties)
    if ($conProps.Count -eq 0) {
        throw "Refusing upgrade: CI manifest console map is empty."
    }
    $expectedConsole = @{}
    foreach ($p in $conProps) {
        $rel = [string]$p.Name
        $expected = ([string]$p.Value).Trim().ToLowerInvariant()
        if ($rel -match '\.\.' -or [System.IO.Path]::IsPathRooted($rel)) {
            throw "Refusing upgrade: unsafe console path '$rel' in CI manifest."
        }
        $fullPath = Join-Path $ConsoleDir ($rel.Replace('/', '\'))
        if (-not (Test-Path -LiteralPath $fullPath)) {
            throw "Refusing stale console build: missing file $fullPath. Run scripts\ci.ps1 first."
        }
        $actual = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "Refusing stale or modified console asset: $rel (expected $expected, got $actual). Run scripts\ci.ps1 first."
        }
        $expectedConsole[$rel] = $true
    }
    if (-not $expectedConsole.ContainsKey('index.html')) {
        throw "Refusing upgrade: CI manifest console map is missing index.html."
    }
    $conRootNorm = (Resolve-Path -LiteralPath $ConsoleDir).Path.TrimEnd('\') + '\'
    $actualConFiles = @(Get-ChildItem -LiteralPath $ConsoleDir -Recurse -File)
    if ($actualConFiles.Count -ne $expectedConsole.Count) {
        throw "Refusing stale console build: $ConsoleDir contains $($actualConFiles.Count) files, CI manifest recorded $($expectedConsole.Count). Run scripts\ci.ps1 first."
    }
    foreach ($cf in $actualConFiles) {
        $rel = $cf.FullName.Substring($conRootNorm.Length).Replace('\', '/')
        if (-not $expectedConsole.ContainsKey($rel)) {
            throw "Refusing stale console build: unexpected unverified file '$rel' in $ConsoleDir. Run scripts\ci.ps1 first."
        }
    }
}

if ($StagingDir -ne '') {
    $absStaging = $StagingDir
    if (-not [System.IO.Path]::IsPathRooted($absStaging)) {
        $absStaging = Join-Path $RepoRoot $absStaging
    }
    $srcRel = Join-Path $absStaging 'release'
    $srcDist = Join-Path $absStaging 'console'
    $manifestPath = Join-Path $absStaging 'ci-manifest.json'
} else {
    $srcRel = Join-Path $RepoRoot 'dist\release'
    $srcDist = Join-Path $RepoRoot 'console\dist'
    $manifestPath = Join-Path $RepoRoot 'dist\ci-manifest.json'
}

$srcServer  = Join-Path $srcRel 'windows-amd64\ruru-server.exe'
$srcAgent   = Join-Path $srcRel 'windows-amd64\ruru-agent.exe'
$srcUpdater = Join-Path $srcRel 'windows-amd64\ruru-agent-updater.exe'
$srcTray    = Join-Path $srcRel 'windows-amd64\ruru-tray.exe'

foreach ($p in @($srcServer, $srcAgent, $srcDist)) {
    if (-not (Test-Path $p)) {
        throw "Required build artifact missing: $p. Run scripts\ci.ps1 first."
    }
}

Assert-RuruVerifiedBuildManifest -RepoRoot $RepoRoot -ManifestPath $manifestPath -ReleaseDir $srcRel -ConsoleDir $srcDist

$srvCim = Get-CimInstance Win32_Service -Filter "Name='RuruServer'" -ErrorAction Stop
$agtCim = Get-CimInstance Win32_Service -Filter "Name='RuruAgent'" -ErrorAction SilentlyContinue

function Get-ServiceExecutablePath {
    param([string]$PathName)
    if ($PathName -match '^"([^"]+)"') {
        return $Matches[1]
    }
    if ($PathName -match '^(\S+)') {
        return $Matches[1]
    }
    throw "Could not parse executable path from service PathName: $PathName"
}

$serverBin = Get-ServiceExecutablePath -PathName $srvCim.PathName
$serverDir = Split-Path -Parent $serverBin
$releasesTarget = Join-Path $serverDir 'releases'

# Read existing server.env settings (RURU_CONSOLE_DIR, RURU_CONSOLE_MODE, RURU_CONSOLE_ADDR, RURU_CONSOLE_HOSTNAME).
$serverDataDir = 'C:\ProgramData\Ruru\Server'
$consoleTarget = Join-Path $serverDataDir 'console'
$serverEnvPath = Join-Path $serverDataDir 'server.env'
$existingConsoleMode = ''
$existingConsoleAddr = '127.0.0.1:9443'
$existingConsoleHost = ''
if (Test-Path $serverEnvPath) {
    foreach ($line in (Get-Content -Path $serverEnvPath -ErrorAction SilentlyContinue)) {
        $clean = $line.Trim().TrimStart([char]0xFEFF)
        if ($clean -match '^RURU_CONSOLE_DIR=(.+)$') { $consoleTarget = $Matches[1].Trim() }
        if ($clean -match '^RURU_CONSOLE_MODE=(.+)$') { $existingConsoleMode = $Matches[1].Trim().ToLowerInvariant() }
        if ($clean -match '^RURU_CONSOLE_ADDR=(.+)$') { $existingConsoleAddr = $Matches[1].Trim() }
        if ($clean -match '^RURU_CONSOLE_HOSTNAME=(.+)$') { $existingConsoleHost = $Matches[1].Trim().ToLowerInvariant() }
    }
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

# Ask ONCE on upgrade if RURU_CONSOLE_MODE is not yet configured (B-012).
$desiredConsoleMode = $ConsoleMode
$desiredConsoleHost = $ConsoleHostname.Trim().ToLowerInvariant()
if ($desiredConsoleHost -ne '' -and -not (Test-RuruConsoleHostname -Name $desiredConsoleHost)) {
    throw "Invalid -ConsoleHostname '$desiredConsoleHost': must be a computer name or FQDN (not a password, number, or IP address)."
}
if ($desiredConsoleMode -eq '') {
    if ($existingConsoleMode -ne '') {
        $desiredConsoleMode = $existingConsoleMode
        if ($desiredConsoleHost -eq '') { $desiredConsoleHost = $existingConsoleHost }
    } elseif ([Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
        $ans = Read-Host -Prompt 'Enable LAN console access on 0.0.0.0:9443 (Private/Domain LocalSubnet firewall rule only, never Public)? [y/N]'
        if ($ans -match '^(y|yes)$') {
            $desiredConsoleMode = 'lan'
            $defaultHost = $env:COMPUTERNAME.ToLowerInvariant()
            while ($true) {
                $customHost = Read-Host -Prompt "Computer name for the LAN address (not a password). Press Enter to use '$defaultHost'"
                $candidate = if ($customHost -and $customHost.Trim() -ne '') { $customHost.Trim().ToLowerInvariant() } else { $defaultHost }
                if (Test-RuruConsoleHostname -Name $candidate) {
                    $desiredConsoleHost = $candidate
                    break
                }
                Write-Warning "Invalid computer name '$candidate'. Enter a DNS hostname such as '$defaultHost' or 'ruru.home.lan' (not a number, IP address, or password)."
            }
        } else {
            $desiredConsoleMode = 'localhost'
        }
    } else {
        $desiredConsoleMode = 'localhost'
    }
} elseif ($desiredConsoleMode -eq 'lan' -and $desiredConsoleHost -eq '') {
    $desiredConsoleHost = if ($existingConsoleHost -ne '' -and (Test-RuruConsoleHostname -Name $existingConsoleHost)) { $existingConsoleHost } else { $env:COMPUTERNAME.ToLowerInvariant() }
}
if ($desiredConsoleMode -eq 'lan' -and $desiredConsoleHost -ne '' -and -not (Test-RuruConsoleHostname -Name $desiredConsoleHost)) {
    $desiredConsoleHost = $env:COMPUTERNAME.ToLowerInvariant()
    Write-Warning "Replaced invalid existing RURU_CONSOLE_HOSTNAME with '$desiredConsoleHost'."
}

$consolePort = 9443
if ($existingConsoleAddr -match ':(\d+)$') {
    $consolePort = [int]$Matches[1]
}
$desiredConsoleAddr = if ($desiredConsoleMode -eq 'lan') { "0.0.0.0:$consolePort" } else { "127.0.0.1:$consolePort" }

if (Test-Path $serverEnvPath) {
    $updatedEnv = [System.Collections.Generic.List[string]]::new()
    $sawMode = $false
    $sawAddr = $false
    $sawHost = $false
    foreach ($line in (Get-Content -Path $serverEnvPath -ErrorAction SilentlyContinue)) {
        $clean = $line.Trim().TrimStart([char]0xFEFF)
        if ($clean -eq '') { continue }
        if ($clean -match '^RURU_CONSOLE_MODE=') {
            $updatedEnv.Add("RURU_CONSOLE_MODE=$desiredConsoleMode")
            $sawMode = $true
        } elseif ($clean -match '^RURU_CONSOLE_ADDR=') {
            $updatedEnv.Add("RURU_CONSOLE_ADDR=$desiredConsoleAddr")
            $sawAddr = $true
        } elseif ($clean -match '^RURU_CONSOLE_HOSTNAME=') {
            if ($desiredConsoleHost -ne '') {
                $updatedEnv.Add("RURU_CONSOLE_HOSTNAME=$desiredConsoleHost")
            }
            $sawHost = $true
        } else {
            $updatedEnv.Add($clean)
        }
    }
    if (-not $sawMode) { $updatedEnv.Add("RURU_CONSOLE_MODE=$desiredConsoleMode") }
    if (-not $sawAddr) { $updatedEnv.Add("RURU_CONSOLE_ADDR=$desiredConsoleAddr") }
    if (-not $sawHost -and $desiredConsoleHost -ne '') { $updatedEnv.Add("RURU_CONSOLE_HOSTNAME=$desiredConsoleHost") }
    [System.IO.File]::WriteAllText($serverEnvPath, ($updatedEnv -join "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
    & icacls.exe $serverEnvPath /inheritance:r /grant:r 'SYSTEM:F' 'BUILTIN\Administrators:F' | Out-Null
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

# Enforce B-012 / A2 Windows Firewall rule for console port (primary physical default-route NIC, Private/Domain LocalSubnet only, never Public).
$lanRuleName = "Ruru Server Console (TCP $consolePort LAN)"
if ($desiredConsoleMode -eq 'lan') {
    Remove-NetFirewallRule -DisplayName $lanRuleName -ErrorAction SilentlyContinue
    $primaryLan = Get-RuruPrimaryLanInterface
    $fwParams = @{
        DisplayName   = $lanRuleName
        Direction     = 'Inbound'
        Action        = 'Allow'
        Protocol      = 'TCP'
        LocalPort     = $consolePort
        RemoteAddress = 'LocalSubnet'
        Profile       = @('Domain', 'Private')
        Program       = $serverBin
    }
    if ($null -ne $primaryLan) {
        $fwParams['InterfaceAlias'] = $primaryLan.InterfaceAlias
        $fwParams['LocalAddress'] = $primaryLan.IPAddress
        Write-Host ("Configured LAN console firewall rule ($lanRuleName, InterfaceAlias=$($primaryLan.InterfaceAlias), LocalAddress=$($primaryLan.IPAddress), Profile=Domain,Private, RemoteAddress=LocalSubnet).") -ForegroundColor Cyan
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

$agentBin = ''
if ($null -ne $agtCim) {
    $agentBin = Get-ServiceExecutablePath -PathName $agtCim.PathName
}

Write-Host '1. Stopping Ruru services...' -ForegroundColor Cyan
Stop-Service -Name RuruAgentUpdater -Force -ErrorAction SilentlyContinue
if ($null -ne $agtCim) { Stop-Service -Name RuruAgent -Force -ErrorAction SilentlyContinue }
Stop-Service -Name RuruServer -Force -ErrorAction SilentlyContinue

# Wait until all service and tray processes have really exited before replacing files.
# Stop-Service can return while the process is still shutting down, which locks the exe.
$trayRunning = @(Get-Process -Name 'ruru-tray' -ErrorAction SilentlyContinue)
if ($trayRunning.Count -gt 0) {
    $trayRunning | Stop-Process -Force -ErrorAction SilentlyContinue
}
foreach ($procName in @('ruru-agent-updater', 'ruru-agent', 'ruru-server', 'ruru-tray')) {
    $deadline = (Get-Date).AddSeconds(90)
    while ((Get-Process -Name $procName -ErrorAction SilentlyContinue) -and ((Get-Date) -lt $deadline)) {
        Start-Sleep -Seconds 2
    }
    $still = @(Get-Process -Name $procName -ErrorAction SilentlyContinue)
    if ($still.Count -gt 0) {
        Write-Warning "$procName did not exit within 90 seconds; stopping it so the upgrade can continue."
        $still | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 3
        if (Get-Process -Name $procName -ErrorAction SilentlyContinue) {
            throw "$procName is still running. Nothing else was changed in this step; close it and run the upgrade again."
        }
    }
}
Write-Host "2. Installing updated binaries, console assets ($consoleTarget), and agent release catalog ($releasesTarget)..." -ForegroundColor Cyan
Copy-Item -Path $srcServer -Destination $serverBin -Force
$trayInstalledPath = ''
$updaterInstalledPath = ''
if ($agentBin -ne '') {
    $agentDir = Split-Path -Parent $agentBin
    Copy-Item -Path $srcAgent -Destination $agentBin -Force
    if (Test-Path $srcUpdater) {
        $updaterInstalledPath = Join-Path $agentDir 'ruru-agent-updater.exe'
        Copy-Item -Path $srcUpdater -Destination $updaterInstalledPath -Force
        $updBinPath = "`"$updaterInstalledPath`" --install-dir `"$agentDir`" --data-dir `"C:\ProgramData\Ruru\Agent`""
        # PowerShell 5.1 mangles the quotes inside binPath when passing it to sc.exe, so the
        # service was never created. New-Service passes the path correctly; recreate it each time.
        if ($null -ne (Get-Service -Name 'RuruAgentUpdater' -ErrorAction SilentlyContinue)) {
            Stop-Service -Name RuruAgentUpdater -Force -ErrorAction SilentlyContinue
            & sc.exe delete RuruAgentUpdater | Out-Null
            Start-Sleep -Seconds 2
        }
        New-Service -Name 'RuruAgentUpdater' -BinaryPathName $updBinPath -DisplayName 'Ruru Endpoint Security Agent Updater' -StartupType Automatic | Out-Null
        if ($null -eq (Get-Service -Name 'RuruAgentUpdater' -ErrorAction SilentlyContinue)) { throw 'Could not create the RuruAgentUpdater service.' }
        & sc.exe failure RuruAgentUpdater reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null
    }
    if (Test-Path $srcTray) {
        $trayInstalledPath = Join-Path $agentDir 'ruru-tray.exe'
        Copy-Item -Path $srcTray -Destination $trayInstalledPath -Force
    }
}

if (Test-Path $consoleTarget) {
    Remove-Item -Path $consoleTarget -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $consoleTarget | Out-Null
Copy-Item -Path (Join-Path $srcDist '*') -Destination $consoleTarget -Recurse -Force

# Stage agent and tray binaries for GET /agent/v1/download/{os}/{arch} (bundle format 2).
New-Item -ItemType Directory -Force -Path $releasesTarget | Out-Null
foreach ($sub in @('windows-amd64', 'linux-amd64', 'linux-arm64')) {
    $fromSub = Join-Path $srcRel $sub
    if (Test-Path $fromSub) {
        $toSub = Join-Path $releasesTarget $sub
        New-Item -ItemType Directory -Force -Path $toSub | Out-Null
        Copy-Item -Path (Join-Path $fromSub 'ruru-agent*') -Destination $toSub -Force -ErrorAction SilentlyContinue
        Copy-Item -Path (Join-Path $fromSub 'ruru-tray*') -Destination $toSub -Force -ErrorAction SilentlyContinue
        Copy-Item -Path (Join-Path $fromSub 'ruru-setup*') -Destination $toSub -Force -ErrorAction SilentlyContinue
    }
}

# Idempotently register the least-privilege user logon scheduled task and Explorer right-click Scan with Ruru for ruru-tray.exe.
if ($trayInstalledPath -ne '' -and (Test-Path $trayInstalledPath)) {
    $trayAction = New-ScheduledTaskAction -Execute $trayInstalledPath
    $trayTrigger = New-ScheduledTaskTrigger -AtLogOn
    $trayPrincipal = New-ScheduledTaskPrincipal -GroupId 'BUILTIN\Users' -RunLevel Limited
    $traySettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskPath '\Ruru\' -TaskName 'RuruTray' -Action $trayAction -Trigger $trayTrigger -Principal $trayPrincipal -Settings $traySettings -Description 'Ruru security status and scan tray icon (Tier 1 IPC)' -Force | Out-Null

    $icoPath = Join-Path (Split-Path -Parent $trayInstalledPath) 'ruru-owl.ico'
    & $trayInstalledPath --write-ico $icoPath
    if ($LASTEXITCODE -ne 0 -or (-not (Test-Path -LiteralPath $icoPath))) {
        $icoPath = $trayInstalledPath
    }
    foreach ($t in @(
        @{ Key = 'HKLM\SOFTWARE\Classes\*\shell\RuruScan';                    Arg = '%1' },
        @{ Key = 'HKLM\SOFTWARE\Classes\Directory\shell\RuruScan';            Arg = '%1' },
        @{ Key = 'HKLM\SOFTWARE\Classes\Directory\Background\shell\RuruScan'; Arg = '%V' },
        @{ Key = 'HKLM\SOFTWARE\Classes\Drive\shell\RuruScan';                Arg = '%1' }
    )) {
        # Write via the .NET registry API: Windows PowerShell 5.1 mangles embedded quotes
        # and drops empty arguments when calling reg.exe (owner upgrade 2026-12-02).
        $lm = [Microsoft.Win32.Registry]::LocalMachine
        $base = $t.Key -replace '^HKLM\\', ''
        $sz = [Microsoft.Win32.RegistryValueKind]::String
        $lm.DeleteSubKeyTree($base + '\command', $false)
        $k = $lm.CreateSubKey($base)
        try {
            $k.SetValue('MUIVerb', 'Scan with Ruru', $sz)
            $k.SetValue('Icon', $icoPath, $sz)
            $k.SetValue('SubCommands', '', $sz)
        } finally { $k.Close() }
        foreach ($s in @(
            @{ Name = '01ScanItem';  Label = 'Scan this item'; Cmd = ('"' + $trayInstalledPath + '" --scan-path "' + $t.Arg + '"') },
            @{ Name = '02QuickScan'; Label = 'Quick scan';     Cmd = ('"' + $trayInstalledPath + '" --quick-scan') },
            @{ Name = '03FullScan';  Label = 'Full scan';      Cmd = ('"' + $trayInstalledPath + '" --full-scan') }
        )) {
            $sk = $lm.CreateSubKey($base + '\shell\' + $s.Name)
            try {
                $sk.SetValue('', $s.Label, $sz)
                $sk.SetValue('Icon', $icoPath, $sz)
            } finally { $sk.Close() }
            $ck = $lm.CreateSubKey($base + '\shell\' + $s.Name + '\command')
            try { $ck.SetValue('', $s.Cmd, $sz) } finally { $ck.Close() }
        }
    }

    # Create Start menu shortcut "Ruru Security" and launch tray immediately.
    $programsDir = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'
    $lnkPath = Join-Path $programsDir 'Ruru Security.lnk'
    try {
        $wsh = New-Object -ComObject WScript.Shell
        $sc = $wsh.CreateShortcut($lnkPath)
        $sc.TargetPath = $trayInstalledPath
        $sc.Arguments = '--show'
        $sc.WorkingDirectory = (Split-Path -Parent $trayInstalledPath)
        $sc.IconLocation = $icoPath + ',0'
        $sc.Description = 'Open Ruru Security'
        $sc.Save()
    } catch {
        Write-Warning "Could not create Start menu shortcut ($lnkPath): $_"
    }
    & schtasks.exe /run /tn '\Ruru\RuruTray' 2>$null | Out-Null
    Write-Host "Ruru tray started. Look for the owl icon in the taskbar notification area (or the ^ hidden icons menu) or open 'Ruru Security' from the Start menu." -ForegroundColor Green
}

# 3. Ensure C:\ProgramData\Ruru\Keys\owner.env exists for ruru-server migrate.
$ownerEnvPath = Join-Path $KeysDir 'owner.env'
if (-not (Test-Path $ownerEnvPath)) {
    Write-Host "3. Initializing $ownerEnvPath for automated PostgreSQL migrations (1-time recovery)..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path $KeysDir | Out-Null
    & icacls.exe $KeysDir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' | Out-Null

    $psqlPath = $null
    $psqlCmd = Get-Command psql.exe -ErrorAction SilentlyContinue
    if ($null -ne $psqlCmd) { $psqlPath = $psqlCmd.Source }
    if ($null -eq $psqlPath) {
        $candidates = @(Get-ChildItem -Path 'C:\Program Files\PostgreSQL\*\bin\psql.exe' -ErrorAction SilentlyContinue | Sort-Object FullName -Descending)
        if ($candidates.Count -gt 0) { $psqlPath = $candidates[0].FullName }
    }
    if ($null -eq $psqlPath) {
        throw 'psql.exe not found; install PostgreSQL client tools or create C:\ProgramData\Ruru\Keys\owner.env manually.'
    }

    # Generate fresh random hex password for ruru_owner.
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] 24
    $rng.GetBytes($bytes)
    $rng.Dispose()
    $ownerPass = ([BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()

    $secPg = Read-Host -Prompt 'Enter PostgreSQL superuser (postgres) password to rotate ruru_owner and save owner.env' -AsSecureString
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPg)
    try {
        $env:PGPASSWORD = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
        # Pass ALTER ROLE via stdin with log_statement=none so password never appears in process args or PG logs.
        $rotateSql = "SET log_statement = 'none';`nALTER ROLE ruru_owner WITH PASSWORD '$ownerPass';`n"
        $rotateSql | & $psqlPath -h $PostgresHost -p $PostgresPort -U postgres -d $DatabaseName -v ON_ERROR_STOP=1
        if ($LASTEXITCODE -ne 0) {
            throw 'Failed to rotate ruru_owner password via psql.'
        }
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
    }

    $ownerDSN = "postgres://ruru_owner:${ownerPass}@${PostgresHost}:${PostgresPort}/${DatabaseName}?sslmode=disable"
    [System.IO.File]::WriteAllText($ownerEnvPath, "RURU_OWNER_DSN=$ownerDSN`n", [System.Text.UTF8Encoding]::new($false))
    & icacls.exe $ownerEnvPath /inheritance:r /grant:r 'SYSTEM:F' 'BUILTIN\Administrators:F' | Out-Null
    Write-Host "Saved $ownerEnvPath with SYSTEM + Administrators only ACL." -ForegroundColor Green
}

Write-Host '4. Running ruru-server migrate...' -ForegroundColor Cyan
& $serverBin migrate --owner-env $ownerEnvPath
if ($LASTEXITCODE -ne 0) {
    throw 'ruru-server migrate failed! Services left stopped so you can inspect the error safely.'
}

Write-Host '5. Restarting RuruServer and RuruAgent...' -ForegroundColor Cyan
Start-Service -Name RuruServer
Start-Sleep -Seconds 2
if ($null -ne $agtCim) {
    Start-Service -Name RuruAgent
    if ($updaterInstalledPath -ne '' -and (Get-Service -Name 'RuruAgentUpdater' -ErrorAction SilentlyContinue)) {
        Start-Service -Name RuruAgentUpdater
    }
}
Start-Sleep -Seconds 4

Write-Host "`nUpgrade complete!" -ForegroundColor Green
& $serverBin version
if ($agentBin -ne '') { & $agentBin version }

$consoleCaPath = Join-Path $serverDataDir 'ruru-console-ca.crt'
if (Test-Path $consoleCaPath) {
    $x509 = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($consoleCaPath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha.ComputeHash($x509.RawData)
        $caFingerprint = ([BitConverter]::ToString($hashBytes)).Replace('-', ':')
        $currentThumb = $x509.Thumbprint

        # B-054: Keep LocalMachine\Root in sync with the current name-constrained Console CA
        # and remove stale Ruru Console CAs whose thumbprint no longer matches.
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
                Write-Host "Trusted current Ruru Console CA in LocalMachine\Root ($currentThumb)." -ForegroundColor Green
            }
        }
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

        Write-Host "Console mode: $desiredConsoleMode ($desiredConsoleAddr)" -ForegroundColor Cyan
        Write-Host "Local URL: https://localhost:$consolePort" -ForegroundColor Green
        if ($desiredConsoleMode -eq 'lan' -and $desiredConsoleHost -ne '') {
            Write-Host "LAN URL (use hostname for passkeys): https://${desiredConsoleHost}:$consolePort" -ForegroundColor Cyan
        }
        Write-Host "Console CA ($consoleCaPath) SHA-256: $caFingerprint" -ForegroundColor Yellow
        if ($desiredConsoleMode -eq 'lan') {
            Write-Host "On this PC, Chrome, Edge, and Firefox (after restart) trust the name-constrained Console CA automatically." -ForegroundColor Green
            Write-Host "To trust it on another Windows admin PC (pinned SHA-256, current user, no elevation required):" -ForegroundColor Yellow
            Write-Host "  `$expected = ('$caFingerprint' -replace '[:\s-]','').ToLowerInvariant(); `$tmp = Join-Path `$env:TEMP 'ruru-console-ca.crt'; curl.exe -fsSLk 'https://${desiredConsoleHost}:$consolePort/api/v1/ca/console.crt' -o `$tmp; `$actual = ((certutil.exe -hashfile `$tmp SHA256 | Select-Object -Skip 1 -First 1) -replace '\s','').ToLowerInvariant(); if (`$actual -ne `$expected) { Remove-Item `$tmp -Force; throw 'SHA-256 mismatch' }; certutil.exe -user -addstore Root `$tmp; Remove-Item `$tmp -Force" -ForegroundColor Cyan
        }
    } finally {
        $sha.Dispose()
        $x509.Dispose()
    }
}

Get-Service -Name RuruServer, RuruAgent, RuruAgentUpdater -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType -AutoSize
Get-Process -Name ruru-server, ruru-agent -ErrorAction SilentlyContinue |
    Select-Object Name, Id, @{n='WorkingSetMB';e={[math]::Round($_.WorkingSet64/1MB,2)}}, @{n='PrivateMB';e={[math]::Round($_.PrivateMemorySize64/1MB,2)}} |
    Format-Table -AutoSize
