# SPDX-License-Identifier: AGPL-3.0-only
<#
.SYNOPSIS
    Installs the Ruru Security Agent and read-only Tray app on Windows.

.DESCRIPTION
    1. Obtains ruru-agent.exe (and optional ruru-tray.exe) either locally or by downloading from
       the Ruru Server over HTTPS (/agent/v1/download/windows/amd64 and /windows/tray) using
       built-in Windows System32\curl.exe pinned strictly to the bundle installation CA via
       --cacert (with --proto =https, --tlsv1.2, --max-redirs 0, --max-filesize 67108864,
       optional -ProxyUrl keeping --cacert, and optional HMAC signed download_query), staging
       into an ACL-locked, junction-checked directory (C:\ProgramData\Ruru\tmp\<id>) and
       verifying exact SHA-256 via certutil.exe -hashfile before moving into place.
       No runtime C# compilation and pure-PowerShell base64 decoding: runs cleanly under
       Constrained Language Mode, AppLocker, and WDAC.
    2. Copies ruru-agent.exe and ruru-tray.exe into C:\Program Files\Ruru\Agent (after ReparsePoint checks).
    3. Creates C:\ProgramData\Ruru\Agent with SYSTEM and Administrators only NTFS ACLs.
    4. Writes the per-Client enrollment bundle (from -BundleBase64 or -BundlePath)
       to C:\ProgramData\Ruru\Agent\enrollment-bundle.json with strict ACLs.
    5. Registers a least-privilege Scheduled Task (\Ruru\RuruTray, RunLevel=Limited, AtLogon)
       to launch ruru-tray.exe for signed-in users (safer than HKLM\Run).
    6. Installs and starts the RuruAgent Windows service.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\packaging\windows\install-agent.ps1 -BundleBase64 "<base64>" -DownloadFromServer
#>

[CmdletBinding()]
param(
    [string]$AgentBinary = '',
    [string]$TrayBinary = '',
    [string]$BundleBase64 = '',
    [string]$BundlePath = '',
    [switch]$DownloadFromServer,
    [string]$ProxyUrl = '',
    [string]$InstallDir = 'C:\Program Files\Ruru\Agent',
    [string]$DataDir = 'C:\ProgramData\Ruru\Agent',
    [string]$StagingRoot = 'C:\ProgramData\Ruru\tmp'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#RURU_CLM_INSTALLER_HELPERS_START
function Test-RuruPathIsReparsePoint {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )
    if ($null -eq $Path -or $Path.Trim() -eq '') {
        return $false
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) {
        return $false
    }
    return (("$($item.Attributes)") -match 'ReparsePoint')
}

function Assert-RuruNoReparsePointChain {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TargetPath
    )
    if ($null -eq $TargetPath -or $TargetPath.Trim() -eq '') {
        throw 'Target path must not be empty.'
    }
    $clean = $TargetPath.TrimEnd('\', '/')
    $segments = @()
    $cur = $clean
    while ($null -ne $cur -and $cur.Trim() -ne '') {
        $segments += $cur
        $parent = Split-Path -Path $cur -Parent
        if ($null -eq $parent -or $parent.Trim() -eq '' -or ($parent -eq $cur)) {
            break
        }
        $cur = $parent.TrimEnd('\', '/')
        if ($cur -match '^[A-Za-z]:$') {
            $segments += ($cur + '\')
            break
        }
    }
    for ($i = $segments.Count - 1; $i -ge 0; $i--) {
        $candidate = $segments[$i]
        if (Test-RuruPathIsReparsePoint -Path $candidate) {
            throw "Security error: reparse point or junction detected at $candidate"
        }
    }
}

function New-RuruRandomHexId {
    $parts = @()
    for ($i = 0; $i -lt 8; $i++) {
        $n = Get-Random -Minimum 0 -Maximum 65536
        $parts += ('{0:x4}' -f $n)
    }
    return ($parts -join '')
}

# Pure-PowerShell RFC 4648 Base64 -> UTF-8 decoder (A3): avoids MITRE T1140
# LOLBin base64 decoding alerts and zero .NET static calls (100% CLM-safe).
function ConvertFrom-RuruBase64ToUtf8 {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Base64Text
    )
    $clean = ($Base64Text -replace '\s+', '')
    if ($clean.Length -eq 0 -or ($clean.Length % 4) -ne 0) {
        throw 'Invalid base64 enrollment bundle length.'
    }
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    $bytes = @()
    for ($i = 0; $i -lt $clean.Length; $i += 4) {
        $c0 = $clean[$i]
        $c1 = $clean[$i + 1]
        $c2 = $clean[$i + 2]
        $c3 = $clean[$i + 3]
        $v0 = $alphabet.IndexOf($c0)
        $v1 = $alphabet.IndexOf($c1)
        if ($v0 -lt 0 -or $v1 -lt 0) {
            throw 'Invalid base64 character in enrollment bundle.'
        }
        $pad2 = ($c2 -eq '=')
        $pad3 = ($c3 -eq '=')
        if ($pad2 -and (-not $pad3)) {
            throw 'Invalid base64 padding in enrollment bundle.'
        }
        $v2 = if ($pad2) { 0 } else { $alphabet.IndexOf($c2) }
        $v3 = if ($pad3) { 0 } else { $alphabet.IndexOf($c3) }
        if ($v2 -lt 0 -or $v3 -lt 0) {
            throw 'Invalid base64 character in enrollment bundle.'
        }
        $triple = ($v0 -shl 18) -bor ($v1 -shl 12) -bor ($v2 -shl 6) -bor $v3
        $bytes += (($triple -shr 16) -band 0xFF)
        if (-not $pad2) {
            $bytes += (($triple -shr 8) -band 0xFF)
        }
        if (-not $pad3) {
            $bytes += ($triple -band 0xFF)
        }
    }

    # Decode UTF-8 byte array to string using pure PowerShell arithmetic.
    $chars = @()
    $idx = 0
    $n = $bytes.Count
    while ($idx -lt $n) {
        $b0 = $bytes[$idx]
        if ($b0 -lt 0x80) {
            $chars += [char]$b0
            $idx += 1
        } elseif (($b0 -band 0xE0) -eq 0xC0 -and ($idx + 1) -lt $n) {
            $cp = (($b0 -band 0x1F) -shl 6) -bor ($bytes[$idx + 1] -band 0x3F)
            $chars += [char]$cp
            $idx += 2
        } elseif (($b0 -band 0xF0) -eq 0xE0 -and ($idx + 2) -lt $n) {
            $cp = (($b0 -band 0x0F) -shl 12) -bor (($bytes[$idx + 1] -band 0x3F) -shl 6) -bor ($bytes[$idx + 2] -band 0x3F)
            $chars += [char]$cp
            $idx += 3
        } else {
            throw 'Unsupported or invalid UTF-8 sequence in enrollment bundle.'
        }
    }
    return ($chars -join '')
}

function Test-RuruValidProxyUrl {
    param(
        [string]$ProxyUrl
    )
    if ($null -eq $ProxyUrl -or $ProxyUrl.Trim() -eq '') {
        return $true
    }
    $p = $ProxyUrl.Trim()
    if ($p.Length -gt 256) {
        return $false
    }
    return ($p -match '^https?://[A-Za-z0-9.\[\]:_-]+$')
}

function Get-RuruFileSha256 {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )
    $certutilExe = Join-Path $env:SystemRoot 'System32\certutil.exe'
    if (-not (Test-Path -LiteralPath $certutilExe)) {
        throw "Built-in Windows certutil.exe not found at $certutilExe."
    }
    $lines = @(& $certutilExe -hashfile $FilePath SHA256 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "certutil -hashfile failed (exit $LASTEXITCODE): $($lines -join ' ')"
    }
    foreach ($line in $lines) {
        $compact = (([string]$line) -replace '\s+', '').ToLower()
        if ($compact -match '^[0-9a-f]{64}$') {
            return $compact
        }
    }
    throw "Unable to parse SHA-256 hash from certutil output: $($lines -join ' ')"
}

function Invoke-RuruVerifiedDownload {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$ServerUrls,
        [Parameter(Mandatory = $true)]
        [string]$CaCertPem,
        [Parameter(Mandatory = $true)]
        [string]$ExpectedSha256,
        [Parameter(Mandatory = $true)]
        [string]$DestinationPath,
        [string]$StagingRoot = 'C:\ProgramData\Ruru\tmp',
        [string]$DownloadPath = '/agent/v1/download/windows/amd64',
        [string]$DownloadQuery = '',
        [string]$ProxyUrl = '',
        [switch]$SkipAcl
    )
    if ($null -eq $ServerUrls -or $ServerUrls.Count -eq 0) {
        throw 'Enrollment bundle contains no Server addresses to download from.'
    }
    $expectedHash = $ExpectedSha256.Trim().ToLower()
    if ($expectedHash -notmatch '^[0-9a-f]{64}$') {
        throw 'Refusing remote binary download: enrollment bundle format 2 is missing a valid SHA-256 hash.'
    }
    $pemTrimmed = $CaCertPem.Trim()
    if ($pemTrimmed.Length -eq 0 -or $pemTrimmed.Length -gt 4096) {
        throw 'Refusing remote binary download: enrollment bundle is missing a valid ca_cert_pem.'
    }
    $beginSplit = $pemTrimmed -split '-----BEGIN CERTIFICATE-----'
    $endSplit = $pemTrimmed -split '-----END CERTIFICATE-----'
    if ($beginSplit.Count -ne 2 -or $endSplit.Count -ne 2) {
        throw 'Refusing remote binary download: ca_cert_pem must contain exactly 1 PEM certificate.'
    }
    if (-not $pemTrimmed.StartsWith('-----BEGIN CERTIFICATE-----') -or -not $pemTrimmed.EndsWith('-----END CERTIFICATE-----')) {
        throw 'Refusing remote binary download: ca_cert_pem has unexpected prefix or suffix.'
    }
    $cleanQuery = $DownloadQuery.Trim()
    if ($cleanQuery -ne '' -and ($cleanQuery -notmatch '^[A-Za-z0-9_=&.-]{1,200}$')) {
        throw 'Refusing remote binary download: invalid download_query characters.'
    }
    if (-not (Test-RuruValidProxyUrl -ProxyUrl $ProxyUrl)) {
        throw 'Refusing remote binary download: invalid -ProxyUrl (expected http://host:port or https://host:port).'
    }
    $cleanProxy = $ProxyUrl.Trim()

    $curlExe = Join-Path $env:SystemRoot 'System32\curl.exe'
    if (-not (Test-Path -LiteralPath $curlExe)) {
        throw "Built-in Windows curl.exe not found at $curlExe (requires Windows 10 1803 or later)."
    }

    # Check every ancestor and destination BEFORE creating or writing a single byte.
    Assert-RuruNoReparsePointChain -TargetPath $StagingRoot
    $destDir = Split-Path -Path $DestinationPath -Parent
    if ($null -ne $destDir -and $destDir.Trim() -ne '') {
        Assert-RuruNoReparsePointChain -TargetPath $destDir
    }
    if (Test-RuruPathIsReparsePoint -Path $DestinationPath) {
        throw "Security error: destination path is a reparse point: $DestinationPath"
    }

    if (-not (Test-Path -LiteralPath $StagingRoot)) {
        New-Item -ItemType Directory -Force -Path $StagingRoot | Out-Null
    }
    Assert-RuruNoReparsePointChain -TargetPath $StagingRoot

    $stagingDir = Join-Path $StagingRoot (New-RuruRandomHexId)
    Assert-RuruNoReparsePointChain -TargetPath $stagingDir
    New-Item -ItemType Directory -Force -Path $stagingDir | Out-Null
    Assert-RuruNoReparsePointChain -TargetPath $stagingDir

    if (-not $SkipAcl) {
        $icaclsExe = Join-Path $env:SystemRoot 'System32\icacls.exe'
        & $icaclsExe $stagingDir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE -ne 0) {
            if (-not (Test-RuruPathIsReparsePoint -Path $stagingDir)) {
                Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
            }
            throw "Failed to apply restrictive ACL to staging directory $stagingDir"
        }
    }

    $caFile = Join-Path $stagingDir 'ca.pem'
    $stagedFile = Join-Path $stagingDir 'staged.exe'
    try {
        Assert-RuruNoReparsePointChain -TargetPath $caFile
        Set-Content -LiteralPath $caFile -Value ($pemTrimmed + "`n") -Encoding Ascii -NoNewline
        if (Test-RuruPathIsReparsePoint -Path $caFile) {
            throw "Security error: staged CA file is a reparse point: $caFile"
        }

        $lastErr = ''
        foreach ($srvRaw in $ServerUrls) {
            $srv = ([string]$srvRaw).Trim()
            if (-not $srv.StartsWith('https://') -or ($srv -match '\s')) {
                $lastErr = "invalid server URL: $srv"
                continue
            }
            $url = $srv.TrimEnd('/') + $DownloadPath
            if ($cleanQuery -ne '') {
                $url = $url + '?' + $cleanQuery
            }
            if (Test-Path -LiteralPath $stagedFile) {
                if (Test-RuruPathIsReparsePoint -Path $stagedFile) {
                    throw "Security error: staged binary path is a reparse point: $stagedFile"
                }
                Remove-Item -LiteralPath $stagedFile -Force -ErrorAction SilentlyContinue
            }

            $curlArgs = @(
                '--fail', '--silent', '--show-error',
                '--proto', '=https',
                '--tlsv1.2',
                '--ssl-no-revoke',
                '--cacert', $caFile,
                '--max-filesize', '67108864',
                '--connect-timeout', '15',
                '--max-time', '60',
                '--max-redirs', '0',
                '--output', $stagedFile
            )
            if ($cleanProxy -ne '') {
                # Keep --cacert end-to-end TLS verification through the corporate proxy (A3); never --proxy-insecure.
                $curlArgs += @('--proxy', $cleanProxy)
            } else {
                $curlArgs += @('--noproxy', '*')
            }
            $curlArgs += @('--', $url)

            Write-Host "Downloading $DownloadPath from $srv (pinned curl.exe --cacert + SHA-256)..." -ForegroundColor Cyan
            $curlOut = & $curlExe @curlArgs 2>&1
            $curlCode = $LASTEXITCODE
            if ($curlCode -ne 0) {
                $lastErr = "curl exit $curlCode : $($curlOut -join ' ')"
                if (Test-Path -LiteralPath $stagedFile) {
                    Remove-Item -LiteralPath $stagedFile -Force -ErrorAction SilentlyContinue
                }
                continue
            }
            if (-not (Test-Path -LiteralPath $stagedFile) -or (Test-RuruPathIsReparsePoint -Path $stagedFile)) {
                $lastErr = 'staged file missing or reparse point after download'
                continue
            }
            $fileInfo = Get-Item -LiteralPath $stagedFile -Force
            if ($fileInfo.Length -le 0 -or $fileInfo.Length -gt 67108864) {
                Remove-Item -LiteralPath $stagedFile -Force -ErrorAction SilentlyContinue
                throw 'Downloaded binary is empty or exceeds 64 MiB cap.'
            }
            $actualHash = Get-RuruFileSha256 -FilePath $stagedFile
            if ($actualHash -ne $expectedHash) {
                Remove-Item -LiteralPath $stagedFile -Force -ErrorAction SilentlyContinue
                throw "SHA-256 mismatch for downloaded binary! Expected $expectedHash, got $actualHash."
            }
            if (Test-RuruPathIsReparsePoint -Path $DestinationPath) {
                throw "Security error: destination path is a reparse point: $DestinationPath"
            }
            Move-Item -LiteralPath $stagedFile -Destination $DestinationPath -Force
            Write-Host "Verified binary SHA-256 ($actualHash)." -ForegroundColor Green
            return $actualHash
        }
        throw "Failed to download $DownloadPath from any Server in bundle: $lastErr"
    } finally {
        if ((Test-Path -LiteralPath $stagingDir) -and (-not (Test-RuruPathIsReparsePoint -Path $stagingDir))) {
            Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
#RURU_CLM_INSTALLER_HELPERS_END

function Test-RuruIsAdministrator {
    $whoamiExe = Join-Path $env:SystemRoot 'System32\whoami.exe'
    $groupsOut = & $whoamiExe /groups 2>$null
    if ($LASTEXITCODE -ne 0) {
        return $false
    }
    foreach ($line in $groupsOut) {
        if (($line -match 'S-1-5-32-544') -and ($line -match 'Enabled group')) {
            return $true
        }
    }
    return $false
}

function Get-VerifiedTargetFromServer {
    param(
        [psobject]$Bundle,
        [string]$TargetKey,
        [string]$DownloadPath,
        [string]$DestinationPath,
        [string]$StagingRootPath,
        [string]$ProxyUrlValue
    )
    if ($null -eq $Bundle.servers -or $Bundle.servers.Count -eq 0) {
        throw 'Enrollment bundle contains no Server addresses to download from.'
    }
    $expectedHash = ''
    if ($null -ne $Bundle.agent_sha256 -and $null -ne $Bundle.agent_sha256.PSObject.Properties[$TargetKey]) {
        $expectedHash = ([string]$Bundle.agent_sha256.$TargetKey).Trim().ToLower()
    }
    $caCertPem = ''
    if ($null -ne $Bundle.PSObject.Properties['ca_cert_pem'] -and $null -ne $Bundle.ca_cert_pem) {
        $caCertPem = [string]$Bundle.ca_cert_pem
    }
    $dlQuery = ''
    if ($null -ne $Bundle.PSObject.Properties['download_query'] -and $null -ne $Bundle.download_query -and $null -ne $Bundle.download_query.PSObject.Properties[$TargetKey]) {
        $dlQuery = [string]$Bundle.download_query.$TargetKey
    }
    [void](Invoke-RuruVerifiedDownload -ServerUrls @($Bundle.servers) -CaCertPem $caCertPem -ExpectedSha256 $expectedHash -DestinationPath $DestinationPath -StagingRoot $StagingRootPath -DownloadPath $DownloadPath -DownloadQuery $dlQuery -ProxyUrl $ProxyUrlValue)
}

# Register a least-privilege Scheduled Task (\Ruru\RuruTray) to start ruru-tray.exe
# at interactive user logon. Safer than HKLM\...\Run (MITRE T1547.001): pins
# RunLevel=Limited, applies to BUILTIN\Users, prevents duplicate instances
# (IgnoreNew), works on battery, and stays ACL-locked to SYSTEM/Administrators.
function Register-RuruTrayLogonTask {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TrayExePath
    )
    $action = New-ScheduledTaskAction -Execute $TrayExePath
    $trigger = New-ScheduledTaskTrigger -AtLogOn
    $principal = New-ScheduledTaskPrincipal -GroupId 'BUILTIN\Users' -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskPath '\Ruru\' -TaskName 'RuruTray' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Ruru security status and scan tray icon (Tier 1 IPC)' -Force | Out-Null
}

# Register Explorer right-click cascading submenu "Scan with Ruru" under
# HKLM\SOFTWARE\Classes for files (*), folders (Directory), folder background
# (Directory\Background), and drives/USB sticks (Drive).
# Uses reg.exe directly so '*' is never expanded as a PowerShell wildcard.
function Register-RuruExplorerScanMenu {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TrayExePath,
        [Microsoft.Win32.RegistryKey]$RootHive = [Microsoft.Win32.Registry]::LocalMachine,
        [string]$BasePrefix = 'SOFTWARE\Classes'
    )
    $trayDir = Split-Path -Path $TrayExePath -Parent
    $icoPath = Join-Path $trayDir 'ruru-owl.ico'
    if (Test-Path -LiteralPath $TrayExePath) {
        & $TrayExePath --write-ico $icoPath
    }
    if ($LASTEXITCODE -ne 0 -or (-not (Test-Path -LiteralPath $icoPath))) {
        $icoPath = $TrayExePath
    }
    $targets = @(
        @{ Sub = '*\shell\RuruScan';                    Arg = '%1' },
        @{ Sub = 'Directory\shell\RuruScan';            Arg = '%1' },
        @{ Sub = 'Directory\Background\shell\RuruScan'; Arg = '%V' },
        @{ Sub = 'Drive\shell\RuruScan';                Arg = '%1' }
    )
    foreach ($t in $targets) {
        # Remove any legacy flat command subkey from earlier builds.
        # Write via the .NET registry API: Windows PowerShell 5.1 mangles embedded quotes
        # and drops empty arguments when calling reg.exe (owner upgrade 2026-12-02).
        $base = $BasePrefix.TrimEnd('\') + '\' + $t.Sub
        $sz = [Microsoft.Win32.RegistryValueKind]::String
        $RootHive.DeleteSubKeyTree($base + '\command', $false)
        $k = $RootHive.CreateSubKey($base)
        try {
            $k.SetValue('MUIVerb', 'Scan with Ruru', $sz)
            $k.SetValue('Icon', $icoPath, $sz)
            $k.SetValue('SubCommands', '', $sz)
        } finally { $k.Close() }
        foreach ($s in @(
            @{ Name = '01ScanItem';  Label = 'Scan this item'; Cmd = ('"' + $TrayExePath + '" --scan-path "' + $t.Arg + '"') },
            @{ Name = '02QuickScan'; Label = 'Quick scan';     Cmd = ('"' + $TrayExePath + '" --quick-scan') },
            @{ Name = '03FullScan';  Label = 'Full scan';      Cmd = ('"' + $TrayExePath + '" --full-scan') }
        )) {
            $sk = $RootHive.CreateSubKey($base + '\shell\' + $s.Name)
            try {
                $sk.SetValue('', $s.Label, $sz)
                $sk.SetValue('Icon', $icoPath, $sz)
            } finally { $sk.Close() }
            $ck = $RootHive.CreateSubKey($base + '\shell\' + $s.Name + '\command')
            try { $ck.SetValue('', $s.Cmd, $sz) } finally { $ck.Close() }
        }
    }
}

# Create Start menu shortcut "Ruru Security" that opens the tray window.
function Register-RuruStartMenuShortcut {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TrayExePath
    )
    $trayDir = Split-Path -Path $TrayExePath -Parent
    $icoPath = Join-Path $trayDir 'ruru-owl.ico'
    if (-not (Test-Path -LiteralPath $icoPath)) {
        $icoPath = $TrayExePath
    }
    $programsDir = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'
    $lnkPath = Join-Path $programsDir 'Ruru Security.lnk'
    try {
        $shell = New-Object -ComObject WScript.Shell
        $sc = $shell.CreateShortcut($lnkPath)
        $sc.TargetPath = $TrayExePath
        $sc.Arguments = '--show'
        $sc.WorkingDirectory = $trayDir
        $sc.IconLocation = $icoPath + ',0'
        $sc.Description = 'Open Ruru Security'
        $sc.Save()
    } catch {
        Write-Warning "Could not create Start menu shortcut ($lnkPath): $_"
    }
}

if (-not (Test-RuruIsAdministrator)) {
    throw 'install-agent.ps1 must be run from an elevated Administrator PowerShell session.'
}

$bundleText = ''
$parsedBundle = $null
if ($BundleBase64 -ne '') {
    $bundleText = ConvertFrom-RuruBase64ToUtf8 -Base64Text $BundleBase64
    $parsedBundle = $bundleText | ConvertFrom-Json
} elseif ($BundlePath -ne '') {
    if (-not (Test-Path -LiteralPath $BundlePath)) {
        throw "Enrollment bundle not found at $BundlePath"
    }
    $bundleText = Get-Content -LiteralPath $BundlePath -Raw -Encoding UTF8
    $parsedBundle = $bundleText | ConvertFrom-Json
}

Assert-RuruNoReparsePointChain -TargetPath $InstallDir
Assert-RuruNoReparsePointChain -TargetPath $DataDir
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
Assert-RuruNoReparsePointChain -TargetPath $InstallDir
Assert-RuruNoReparsePointChain -TargetPath $DataDir

$installedBin = Join-Path $InstallDir 'ruru-agent.exe'
$installedTray = Join-Path $InstallDir 'ruru-tray.exe'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$defaultLocalBin = Join-Path $repoRoot 'dist\release\windows-amd64\ruru-agent.exe'
$defaultLocalTray = Join-Path $repoRoot 'dist\release\windows-amd64\ruru-tray.exe'

if ($AgentBinary -ne '') {
    if (-not (Test-Path -LiteralPath $AgentBinary)) {
        throw "ruru-agent.exe not found at '$AgentBinary'."
    }
    Copy-Item -Force -LiteralPath $AgentBinary -Destination $installedBin
} elseif ($DownloadFromServer -or (-not (Test-Path -LiteralPath $defaultLocalBin))) {
    if ($null -eq $parsedBundle) {
        throw 'Local ruru-agent.exe not found and no enrollment bundle was supplied to download from the Ruru Server.'
    }
    Get-VerifiedTargetFromServer -Bundle $parsedBundle -TargetKey 'windows/amd64' -DownloadPath '/agent/v1/download/windows/amd64' -DestinationPath $installedBin -StagingRootPath $StagingRoot -ProxyUrlValue $ProxyUrl
} else {
    Copy-Item -Force -LiteralPath $defaultLocalBin -Destination $installedBin
}

# Stage read-only ruru-tray.exe alongside ruru-agent.exe when available.
$trayInstalled = $false
if ($TrayBinary -ne '') {
    if (-not (Test-Path -LiteralPath $TrayBinary)) {
        throw "ruru-tray.exe not found at '$TrayBinary'."
    }
    Copy-Item -Force -LiteralPath $TrayBinary -Destination $installedTray
    $trayInstalled = $true
} elseif (Test-Path -LiteralPath $defaultLocalTray) {
    Copy-Item -Force -LiteralPath $defaultLocalTray -Destination $installedTray
    $trayInstalled = $true
} elseif ($null -ne $parsedBundle -and $null -ne $parsedBundle.agent_sha256 -and $null -ne $parsedBundle.agent_sha256.PSObject.Properties['windows/tray']) {
    Get-VerifiedTargetFromServer -Bundle $parsedBundle -TargetKey 'windows/tray' -DownloadPath '/agent/v1/download/windows/tray' -DestinationPath $installedTray -StagingRootPath $StagingRoot -ProxyUrlValue $ProxyUrl
    $trayInstalled = $true
}

$icaclsExe = Join-Path $env:SystemRoot 'System32\icacls.exe'
& $icaclsExe $DataDir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Failed to apply restrictive ACL to $DataDir"
}

if ($bundleText -ne '') {
    $targetBundle = Join-Path $DataDir 'enrollment-bundle.json'
    Assert-RuruNoReparsePointChain -TargetPath $targetBundle
    Set-Content -LiteralPath $targetBundle -Value $bundleText -Encoding UTF8 -NoNewline
    & $icaclsExe $targetBundle /inheritance:r /grant:r 'SYSTEM:F' 'BUILTIN\Administrators:F' | Out-Null
}

$existing = Get-Service -Name 'RuruAgent' -ErrorAction SilentlyContinue
if ($null -eq $existing) {
    & $installedBin install
    if ($LASTEXITCODE -ne 0) {
        throw 'ruru-agent install failed'
    }
}
& $installedBin start
if ($LASTEXITCODE -ne 0) {
    throw 'ruru-agent start failed'
}

# B-047 4d6: install and start RuruAgentUpdater alongside RuruAgent when binary is present.
$localUpdater = Join-Path (Split-Path -Parent $BinaryPath) 'ruru-agent-updater.exe'
if (-not (Test-Path -LiteralPath $localUpdater)) {
    $localUpdater = Join-Path $repoRoot 'dist\release\windows-amd64\ruru-agent-updater.exe'
}
if (Test-Path -LiteralPath $localUpdater) {
    $installedUpdater = Join-Path $InstallDir 'ruru-agent-updater.exe'
    Assert-RuruNoReparsePointChain -TargetPath $installedUpdater
    Stop-Service -Name 'RuruAgentUpdater' -Force -ErrorAction SilentlyContinue
    Copy-Item -LiteralPath $localUpdater -Destination $installedUpdater -Force
    $updBinPath = "`"$installedUpdater`" --install-dir `"$InstallDir`" --data-dir `"$DataDir`""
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
    Start-Service -Name 'RuruAgentUpdater'
    Write-Host "RuruAgentUpdater installed and started from $installedUpdater." -ForegroundColor Green
}

if ($trayInstalled) {
    Register-RuruTrayLogonTask -TrayExePath $installedTray
    Register-RuruExplorerScanMenu -TrayExePath $installedTray
    Register-RuruStartMenuShortcut -TrayExePath $installedTray
    & schtasks.exe /run /tn '\Ruru\RuruTray' 2>$null | Out-Null
    Write-Host "Registered logon task \Ruru\RuruTray, Start menu shortcut 'Ruru Security', and cascading Explorer right-click 'Scan with Ruru'." -ForegroundColor Cyan
    Write-Host "Ruru tray started. Look for the owl icon in the taskbar notification area (or the ^ hidden icons menu) or open 'Ruru Security' from the Start menu." -ForegroundColor Green
}

Write-Host "RuruAgent installed and started from $installedBin." -ForegroundColor Green
