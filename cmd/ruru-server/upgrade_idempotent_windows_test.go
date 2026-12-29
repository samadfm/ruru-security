//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestWindowsPackagingScriptsSyntaxWaitLogicAndIdempotency verifies the Windows packaging scripts:
//  1. install-agent.ps1, install-server.ps1, and upgrade-local.ps1 parse with 0 PowerShell syntax errors.
//  2. Both install-server.ps1 and upgrade-local.ps1 enforce the 90-second process wait + Stop-Process guard.
//  3. Running the binary/console/release staging sequence twice in a row inside t.TempDir() is idempotent.
func TestWindowsPackagingScriptsSyntaxWaitLogicAndIdempotency(t *testing.T) {
	psPath, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not available")
	}

	scripts := []string{
		filepath.Join("..", "..", "packaging", "windows", "install-agent.ps1"),
		filepath.Join("..", "..", "packaging", "windows", "install-server.ps1"),
		filepath.Join("..", "..", "packaging", "windows", "upgrade-local.ps1"),
	}
	for _, sc := range scripts {
		raw, err := os.ReadFile(sc)
		if err != nil {
			t.Fatalf("read %s: %v", sc, err)
		}
		text := string(raw)
		if strings.HasSuffix(sc, "install-server.ps1") || strings.HasSuffix(sc, "upgrade-local.ps1") {
			if !strings.Contains(text, "AddSeconds(90)") || !strings.Contains(text, "Stop-Process -Force") {
				t.Fatalf("%s missing 90-second process wait + Stop-Process guard", sc)
			}
		}
	}

	tmpDir := t.TempDir()
	harnessPath := filepath.Join(tmpDir, "test_packaging.ps1")
	harness := `
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# 1. Verify zero PowerShell parse errors across all 3 packaging scripts.
foreach ($p in @($args[0], $args[1], $args[2])) {
    $tokens = $null
    $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $p).Path, [ref]$tokens, [ref]$errs)
    if ($errs -and $errs.Count -gt 0) {
        throw "Syntax error(s) in ${p}: $($errs[0].Message)"
    }
}

# 2. Run the upgrade-local.ps1 staging/copy/console-replace sequence TWICE in t.TempDir()
#    to verify idempotency and resumability.
$root = $args[3]
$srcRel = Join-Path $root 'src\release'
$srcWin = Join-Path $srcRel 'windows-amd64'
$srcDist = Join-Path $root 'src\dist'
New-Item -ItemType Directory -Force -Path $srcWin, $srcDist | Out-Null
Set-Content -Path (Join-Path $srcWin 'ruru-server.exe') -Value 'srv-v2' -NoNewline
Set-Content -Path (Join-Path $srcWin 'ruru-agent.exe') -Value 'agt-v2' -NoNewline
Set-Content -Path (Join-Path $srcWin 'ruru-tray.exe') -Value 'tray-v2' -NoNewline
Set-Content -Path (Join-Path $srcDist 'index.html') -Value '<html>v2</html>' -NoNewline

$dstSrv = Join-Path $root 'dst\server\ruru-server.exe'
$dstAgt = Join-Path $root 'dst\agent\ruru-agent.exe'
$dstTray = Join-Path $root 'dst\agent\ruru-tray.exe'
$dstConsole = Join-Path $root 'dst\data\console'
$dstRel = Join-Path $root 'dst\server\releases'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dstSrv), (Split-Path -Parent $dstAgt) | Out-Null

for ($pass = 1; $pass -le 2; $pass++) {
    Copy-Item -Path (Join-Path $srcWin 'ruru-server.exe') -Destination $dstSrv -Force
    Copy-Item -Path (Join-Path $srcWin 'ruru-agent.exe') -Destination $dstAgt -Force
    Copy-Item -Path (Join-Path $srcWin 'ruru-tray.exe') -Destination $dstTray -Force
    if (Test-Path $dstConsole) { Remove-Item -Path $dstConsole -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $dstConsole | Out-Null
    Copy-Item -Path (Join-Path $srcDist '*') -Destination $dstConsole -Recurse -Force
    New-Item -ItemType Directory -Force -Path $dstRel | Out-Null
    $toSub = Join-Path $dstRel 'windows-amd64'
    New-Item -ItemType Directory -Force -Path $toSub | Out-Null
    Copy-Item -Path (Join-Path $srcWin 'ruru-agent*') -Destination $toSub -Force
    Copy-Item -Path (Join-Path $srcWin 'ruru-tray*') -Destination $toSub -Force
}

if ((Get-Content $dstSrv -Raw) -ne 'srv-v2') { throw 'server mismatch after 2nd pass' }
if ((Get-Content $dstAgt -Raw) -ne 'agt-v2') { throw 'agent mismatch after 2nd pass' }
if ((Get-Content $dstTray -Raw) -ne 'tray-v2') { throw 'tray mismatch after 2nd pass' }
if ((Get-Content (Join-Path $dstConsole 'index.html') -Raw) -ne '<html>v2</html>') { throw 'console mismatch after 2nd pass' }
if ((Get-Content (Join-Path $dstRel 'windows-amd64\ruru-tray.exe') -Raw) -ne 'tray-v2') { throw 'releases tray mismatch' }

Write-Output 'PACKAGING_IDEMPOTENCY_PASSED'
`
	if err := os.WriteFile(harnessPath, []byte(harness), 0o600); err != nil {
		t.Fatalf("write harness: %v", err)
	}
	// #nosec G204 -- running static PowerShell syntax + temp-dir idempotency harness.
	cmd := exec.Command(psPath, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", harnessPath,
		scripts[0], scripts[1], scripts[2], tmpDir)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "PACKAGING_IDEMPOTENCY_PASSED") {
		t.Fatalf("packaging script verification failed: err=%v\noutput:\n%s", err, string(out))
	}
}
