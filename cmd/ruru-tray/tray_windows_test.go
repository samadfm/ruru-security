//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/ruru-security/ruru/internal/ipc"
)

// TestLoadStateHICONAllStatesAndSizes verifies that Windows CreateIconFromResourceEx
// loads every rendered owl icon (green, blue, red x 16, 20, 24, 32 px) cleanly.
func TestLoadStateHICONAllStatesAndSizes(t *testing.T) {
	for _, st := range []ipc.ProtectionState{ipc.StateProtected, ipc.StateScanning, ipc.StateActionNeeded} {
		for _, sz := range IconSizes {
			h, err := loadStateHICON(st, sz)
			if err != nil || h == 0 {
				t.Fatalf("loadStateHICON(%s, %d): h=%v err=%v", st, sz, h, err)
			}
			_, _, _ = procDestroyIcon.Call(uintptr(h))
		}
	}
}

// TestExplorerSubmenuRegistrationPS51UnderHKCU verifies
// runs the exact Register-RuruExplorerScanMenu function from packaging/windows/install-agent.ps1
// under Windows PowerShell 5.1 against HKCU\Software\RuruTest and asserts every
// submenu command value and empty SubCommands are written verbatim.
func TestExplorerSubmenuRegistrationPS51UnderHKCU(t *testing.T) {
	const testBase = `Software\RuruTest`
	const trayPath = `C:\Program Files\Ruru\Agent\ruru-tray.exe`

	t.Cleanup(func() {
		cleanupCmd := exec.Command("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
			`[Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree('Software\RuruTest', $false)`)
		_ = cleanupCmd.Run()
	})

	installScript, err := filepath.Abs(filepath.Join("..", "..", "packaging", "windows", "install-agent.ps1"))
	if err != nil {
		t.Fatalf("resolve install-agent.ps1: %v", err)
	}

	// Parse install-agent.ps1 with the PS 5.1 AST, load ONLY Register-RuruExplorerScanMenu,
	// seed a legacy flat command subkey, and execute it against HKCU\Software\RuruTest.
	psBody := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$tokens = $null; $errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile('%s', [ref]$tokens, [ref]$errs)
if ($errs.Count -gt 0) { throw "Parse errors: $($errs.Count)" }
$fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Register-RuruExplorerScanMenu' }, $true)
if ($null -eq $fn) { throw 'Register-RuruExplorerScanMenu not found' }
Invoke-Expression $fn.Extent.Text
$cu = [Microsoft.Win32.Registry]::CurrentUser
$cu.DeleteSubKeyTree('%s', $false)
$legacy = $cu.CreateSubKey('%s\*\shell\RuruScan\command')
$legacy.SetValue('', 'old-flat-cmd')
$legacy.Close()
Register-RuruExplorerScanMenu -TrayExePath '%s' -RootHive $cu -BasePrefix '%s'
`, installScript, testBase, testBase, trayPath, testBase)

	out, err := exec.Command("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", psBody).CombinedOutput()
	if err != nil {
		t.Fatalf("PowerShell 5.1 Register-RuruExplorerScanMenu failed: %v\n%s", err, string(out))
	}

	targets := []struct {
		sub string
		arg string
	}{
		{`*\shell\RuruScan`, `%1`},
		{`Directory\shell\RuruScan`, `%1`},
		{`Directory\Background\shell\RuruScan`, `%V`},
		{`Drive\shell\RuruScan`, `%1`},
	}

	for _, tg := range targets {
		baseKeyPath := testBase + `\` + tg.sub
		k, err := registry.OpenKey(registry.CURRENT_USER, baseKeyPath, registry.QUERY_VALUE)
		if err != nil {
			t.Fatalf("OpenKey(%s): %v", baseKeyPath, err)
		}
		muiVerb, _, err := k.GetStringValue("MUIVerb")
		if err != nil || muiVerb != "Scan with Ruru" {
			_ = k.Close()
			t.Fatalf("%s MUIVerb = %q (err=%v), want %q", baseKeyPath, muiVerb, err, "Scan with Ruru")
		}
		subCmds, _, err := k.GetStringValue("SubCommands")
		_ = k.Close()
		if err != nil || subCmds != "" {
			t.Fatalf("%s SubCommands = %q (err=%v), want empty string", baseKeyPath, subCmds, err)
		}

		// Legacy flat command key must be removed.
		if leg, err := registry.OpenKey(registry.CURRENT_USER, baseKeyPath+`\command`, registry.QUERY_VALUE); err == nil {
			_ = leg.Close()
			t.Fatalf("%s\\command legacy key still exists", baseKeyPath)
		}

		wantSubs := []struct {
			name  string
			label string
			cmd   string
		}{
			{"01ScanItem", "Scan this item", fmt.Sprintf(`"%s" --scan-path "%s"`, trayPath, tg.arg)},
			{"02QuickScan", "Quick scan", fmt.Sprintf(`"%s" --quick-scan`, trayPath)},
			{"03FullScan", "Full scan", fmt.Sprintf(`"%s" --full-scan`, trayPath)},
		}
		for _, ws := range wantSubs {
			skPath := baseKeyPath + `\shell\` + ws.name
			sk, err := registry.OpenKey(registry.CURRENT_USER, skPath, registry.QUERY_VALUE)
			if err != nil {
				t.Fatalf("OpenKey(%s): %v", skPath, err)
			}
			lbl, _, err := sk.GetStringValue("")
			_ = sk.Close()
			if err != nil || lbl != ws.label {
				t.Fatalf("%s default label = %q (err=%v), want %q", skPath, lbl, err, ws.label)
			}
			ckPath := skPath + `\command`
			ck, err := registry.OpenKey(registry.CURRENT_USER, ckPath, registry.QUERY_VALUE)
			if err != nil {
				t.Fatalf("OpenKey(%s): %v", ckPath, err)
			}
			gotCmd, _, err := ck.GetStringValue("")
			_ = ck.Close()
			if err != nil || gotCmd != ws.cmd {
				t.Fatalf("%s command = %q (err=%v), want %q", ckPath, gotCmd, err, ws.cmd)
			}
		}
	}
}

// TestDecodeCopyDataScanPath verifies G2: WM_COPYDATA scan-path
// decoding rejects null, empty, odd-length, and oversized CbData as well as
// paths that fail shield.ValidateCustomScanPath (UNC, nonexistent), and accepts
// a valid local directory.
func TestDecodeCopyDataScanPath(t *testing.T) {
	validDir := t.TempDir()
	validU16, err := windows.UTF16FromString(validDir)
	if err != nil {
		t.Fatalf("UTF16FromString(validDir): %v", err)
	}
	validBytes := uint32(len(validU16) * 2)

	// Valid local directory succeeds.
	got, ok := decodeCopyDataScanPath(copyDataStruct{
		DwData: copyDataScanPathID,
		CbData: validBytes,
		LpData: uintptr(unsafe.Pointer(&validU16[0])),
	})
	if !ok || !strings.EqualFold(filepath.Clean(got), filepath.Clean(validDir)) {
		t.Fatalf("validDir decode = (%q, %v), want (%q, true)", got, ok, validDir)
	}

	// Null pointer rejected.
	if got, ok := decodeCopyDataScanPath(copyDataStruct{DwData: copyDataScanPathID, CbData: validBytes, LpData: 0}); ok {
		t.Fatalf("null LpData accepted: %q", got)
	}

	// Too small (< 2) rejected.
	if got, ok := decodeCopyDataScanPath(copyDataStruct{DwData: copyDataScanPathID, CbData: 1, LpData: uintptr(unsafe.Pointer(&validU16[0]))}); ok {
		t.Fatalf("CbData=1 accepted: %q", got)
	}

	// Odd CbData (3..4095) rejected without out-of-bounds copy.
	if got, ok := decodeCopyDataScanPath(copyDataStruct{DwData: copyDataScanPathID, CbData: 3, LpData: uintptr(unsafe.Pointer(&validU16[0]))}); ok {
		t.Fatalf("odd CbData=3 accepted: %q", got)
	}
	if validBytes > 2 {
		if got, ok := decodeCopyDataScanPath(copyDataStruct{DwData: copyDataScanPathID, CbData: validBytes - 1, LpData: uintptr(unsafe.Pointer(&validU16[0]))}); ok {
			t.Fatalf("odd CbData=%d accepted: %q", validBytes-1, got)
		}
	}

	// Oversized CbData (> 4096) rejected.
	if got, ok := decodeCopyDataScanPath(copyDataStruct{DwData: copyDataScanPathID, CbData: 4098, LpData: uintptr(unsafe.Pointer(&validU16[0]))}); ok {
		t.Fatalf("oversized CbData=4098 accepted: %q", got)
	}

	// UNC path rejected by ValidateCustomScanPath.
	uncU16, _ := windows.UTF16FromString(`\\evil\share\payload.exe`)
	if got, ok := decodeCopyDataScanPath(copyDataStruct{
		DwData: copyDataScanPathID,
		CbData: uint32(len(uncU16) * 2),
		LpData: uintptr(unsafe.Pointer(&uncU16[0])),
	}); ok {
		t.Fatalf("UNC path accepted: %q", got)
	}

	// Nonexistent local path rejected by ValidateCustomScanPath.
	missingU16, _ := windows.UTF16FromString(filepath.Join(validDir, "does-not-exist.exe"))
	if got, ok := decodeCopyDataScanPath(copyDataStruct{
		DwData: copyDataScanPathID,
		CbData: uint32(len(missingU16) * 2),
		LpData: uintptr(unsafe.Pointer(&missingU16[0])),
	}); ok {
		t.Fatalf("nonexistent path accepted: %q", got)
	}
}

// TestCalculateContentHeight tests the pure calculateContentHeight function
// for various tabs and content counts at 100% DPI (scale factor 1.0).
func TestCalculateContentHeight(t *testing.T) {
	scale := func(base int32) int32 { return base } // 100% DPI

	tests := []struct {
		name         string
		tab          int
		threatCount  int
		historyCount int
		wantExact    int32
	}{
		{
			name:         "Status tab",
			tab:          tabStatus,
			threatCount:  0,
			historyCount: 0,
			wantExact:    296,
		},
		{
			name:         "Scan tab",
			tab:          tabScan,
			threatCount:  0,
			historyCount: 0,
			wantExact:    448,
		},
		{
			name:         "Threats tab empty",
			tab:          tabThreats,
			threatCount:  0,
			historyCount: 0,
			wantExact:    156,
		},
		{
			name:         "Threats tab with 3 threats",
			tab:          tabThreats,
			threatCount:  3,
			historyCount: 0,
			wantExact:    296,
		},
		{
			name:         "Threats tab with 10 threats (capped at 8)",
			tab:          tabThreats,
			threatCount:  10,
			historyCount: 0,
			wantExact:    646,
		},
		{
			name:         "History tab empty",
			tab:          tabHistory,
			threatCount:  0,
			historyCount: 0,
			wantExact:    96,
		},
		{
			name:         "History tab with 5 entries",
			tab:          tabHistory,
			threatCount:  0,
			historyCount: 5,
			wantExact:    176,
		},
		{
			name:         "History tab with 20 entries (capped at 13)",
			tab:          tabHistory,
			threatCount:  0,
			historyCount: 20,
			wantExact:    368,
		},
		{
			name:         "Tools tab",
			tab:          tabTools,
			threatCount:  0,
			historyCount: 0,
			wantExact:    750,
		},
		{
			name:         "Setup tab",
			tab:          tabSetup,
			threatCount:  0,
			historyCount: 0,
			wantExact:    1236,
		},
		{
			name:         "Unknown tab defaults",
			tab:          99,
			threatCount:  0,
			historyCount: 0,
			wantExact:    256,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := calculateContentHeight(tt.tab, tt.threatCount, tt.historyCount, scale)
			if got != tt.wantExact {
				t.Errorf("calculateContentHeight(%d, %d, %d) = %d, want %d", tt.tab, tt.threatCount, tt.historyCount, got, tt.wantExact)
			}
		})
	}
}

// TestCalculateContentHeightDPIScaling tests that content height scales correctly with DPI.
func TestCalculateContentHeightDPIScaling(t *testing.T) {
	// 100% DPI
	scale100 := func(base int32) int32 { return base }
	h100 := calculateContentHeight(tabSetup, 0, 0, scale100)

	// 150% DPI
	scale150 := func(base int32) int32 { return int32(float32(base) * 1.5) }
	h150 := calculateContentHeight(tabSetup, 0, 0, scale150)

	// Height should scale proportionally (allowing for integer rounding)
	expected150 := int32(float32(h100) * 1.5)
	if h150 < expected150-10 || h150 > expected150+10 {
		t.Errorf("DPI scaling: h100=%d, h150=%d, expected~%d", h100, h150, expected150)
	}
}

// TestCalculateContentHeightThreatCap tests that threat display is capped at 8.
func TestCalculateContentHeightThreatCap(t *testing.T) {
	scale := func(base int32) int32 { return base }

	h8 := calculateContentHeight(tabThreats, 8, 0, scale)
	h10 := calculateContentHeight(tabThreats, 10, 0, scale)
	h20 := calculateContentHeight(tabThreats, 20, 0, scale)

	if h8 != h10 || h10 != h20 {
		t.Errorf("Threat cap failed: 8=%d, 10=%d, 20=%d (all should be equal)", h8, h10, h20)
	}
}

// TestCalculateContentHeightHistoryCap tests that history display is capped at 13.
func TestCalculateContentHeightHistoryCap(t *testing.T) {
	scale := func(base int32) int32 { return base }

	h13 := calculateContentHeight(tabHistory, 0, 13, scale)
	h15 := calculateContentHeight(tabHistory, 0, 15, scale)
	h20 := calculateContentHeight(tabHistory, 0, 20, scale)

	if h13 != h15 || h15 != h20 {
		t.Errorf("History cap failed: 13=%d, 15=%d, 20=%d (all should be equal)", h13, h15, h20)
	}
}

// TestCalculateNMax tests the pure calculateNMax function.
func TestCalculateNMax(t *testing.T) {
	tests := []struct {
		name          string
		contentHeight int32
		wantNMax      int32
	}{
		{"content height 0", 0, 0},
		{"content height 1", 1, 0},
		{"content height 100", 100, 99},
		{"content height 1000", 1000, 999},
		{"content height 65535", 65535, 65534},
		{"content height 65536", 65536, 65535},
		{"content height 100000", 100000, 99999},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := calculateNMax(tt.contentHeight)
			if got != tt.wantNMax {
				t.Errorf("calculateNMax(%d) = %d, want %d", tt.contentHeight, got, tt.wantNMax)
			}
		})
	}
}

// TestCalculateScrollMax tests the pure calculateScrollMax function.
func TestCalculateScrollMax(t *testing.T) {
	tests := []struct {
		name          string
		contentHeight int32
		pageHeight    int32
		wantMax       int32
	}{
		{"content taller than page", 1000, 400, 600},
		{"content equal to page", 400, 400, 0},
		{"content shorter than page", 300, 400, 0},
		{"zero content", 0, 400, 0},
		{"zero page", 1000, 0, 1000},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := calculateScrollMax(tt.contentHeight, tt.pageHeight)
			if got != tt.wantMax {
				t.Errorf("calculateScrollMax(%d, %d) = %d, want %d", tt.contentHeight, tt.pageHeight, got, tt.wantMax)
			}
		})
	}
}

// TestClampScrollPos tests the pure clampScrollPos function.
func TestClampScrollPos(t *testing.T) {
	tests := []struct {
		name      string
		pos       int32
		scrollMax int32
		want      int32
	}{
		{"negative pos clamped to 0", -10, 100, 0},
		{"pos within range", 50, 100, 50},
		{"pos at max", 100, 100, 100},
		{"pos over max clamped to max", 150, 100, 100},
		{"zero max, pos clamped to 0", 50, 0, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := clampScrollPos(tt.pos, tt.scrollMax)
			if got != tt.want {
				t.Errorf("clampScrollPos(%d, %d) = %d, want %d", tt.pos, tt.scrollMax, got, tt.want)
			}
		})
	}
}

// TestCalculateThumbTrackPos tests the pure calculateThumbTrackPos function.
func TestCalculateThumbTrackPos(t *testing.T) {
	tests := []struct {
		name    string
		wParam  uintptr
		wantPos int32
	}{
		{"thumb at top", 0x00000000, 0},
		{"thumb at 100", 0x00640000, 100},
		{"thumb at max 65535", 0xFFFF0000, 65535},
		{"mixed wParam with scroll code", 0x12340005, 4660}, // SB_THUMBTRACK=5 in LOWORD, 0x1234 in HIWORD
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := calculateThumbTrackPos(tt.wParam)
			if got != tt.wantPos {
				t.Errorf("calculateThumbTrackPos(%#x) = %d, want %d", tt.wParam, got, tt.wantPos)
			}
		})
	}
}

// TestCalculateMouseWheelNewPos tests the pure calculateMouseWheelNewPos function.
// One notch (120 delta) scrolls by 3 lines (scale(24) * 3).
func TestCalculateMouseWheelNewPos(t *testing.T) {
	scale100 := func(base int32) int32 { return base }

	// Scroll down 3 lines (one negative notch).
	got := calculateMouseWheelNewPos(-120, 0, 1000, scale100)
	if got != 72 {
		t.Errorf("negative notch: got %d, want 72", got)
	}

	// Scroll up 3 lines (one positive notch).
	got = calculateMouseWheelNewPos(120, 100, 1000, scale100)
	if got != 28 {
		t.Errorf("positive notch: got %d, want 28", got)
	}

	// Scroll down multiple notches.
	got = calculateMouseWheelNewPos(-360, 0, 1000, scale100)
	if got != 216 {
		t.Errorf("3 notches down: got %d, want 216", got)
	}

	// Clamp at 0: scroll up (positive delta) from near 0.
	got = calculateMouseWheelNewPos(120, 10, 1000, scale100)
	if got != 0 {
		t.Errorf("clamp at 0: got %d, want 0", got)
	}

	// Clamp at scrollMax: scroll down (negative delta) near max.
	got = calculateMouseWheelNewPos(-120, 950, 1000, scale100)
	if got != 1000 {
		t.Errorf("clamp at scrollMax: got %d, want 1000", got)
	}

	// Zero delta is a no-op.
	got = calculateMouseWheelNewPos(0, 50, 1000, scale100)
	if got != 50 {
		t.Errorf("zero delta: got %d, want 50", got)
	}

	// DPI scaling: 150% -> step = 36 * 3 = 108 per notch.
	scale150 := func(base int32) int32 { return int32(float32(base) * 1.5) }
	got = calculateMouseWheelNewPos(-120, 0, 1000, scale150)
	if got != 108 {
		t.Errorf("150%% DPI notch: got %d, want 108", got)
	}
}

// TestCalculateKeyScrollNewPos tests the pure calculateKeyScrollNewPos function.
func TestCalculateKeyScrollNewPos(t *testing.T) {
	scale100 := func(base int32) int32 { return base }

	tests := []struct {
		name        string
		vkey        int32
		scrollPos   int32
		scrollMax   int32
		scrollPage  int32
		wantPos     int32
		wantHandled bool
	}{
		{"PageUp", vkPrior, 500, 1000, 400, 100, true},
		{"PageDown", vkNext, 100, 1000, 400, 500, true},
		{"Home", vkHome, 500, 1000, 400, 0, true},
		{"End", vkEnd, 100, 1000, 400, 1000, true},
		{"Up", vkUp, 100, 1000, 400, 76, true},
		{"Down", vkDown, 100, 1000, 400, 124, true},
		{"Unknown key", 0x41, 100, 1000, 400, 0, false}, // 'A' key
		{"PageUp clamps at 0", vkPrior, 100, 1000, 400, 0, true},
		{"PageDown clamps at max", vkNext, 900, 1000, 400, 1000, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, handled := calculateKeyScrollNewPos(tt.vkey, tt.scrollPos, tt.scrollMax, tt.scrollPage, scale100)
			if handled != tt.wantHandled {
				t.Errorf("handled = %v, want %v", handled, tt.wantHandled)
			}
			if handled && got != tt.wantPos {
				t.Errorf("pos = %d, want %d", got, tt.wantPos)
			}
		})
	}
}

// TestCalculateScrollStep tests the pure calculateScrollStep function.
func TestCalculateScrollStep(t *testing.T) {
	scale100 := func(base int32) int32 { return base }
	step100 := calculateScrollStep(scale100)
	if step100 != 24 {
		t.Errorf("calculateScrollStep at 100%% = %d, want 24", step100)
	}

	scale150 := func(base int32) int32 { return int32(float32(base) * 1.5) }
	step150 := calculateScrollStep(scale150)
	if step150 != 36 {
		t.Errorf("calculateScrollStep at 150%% = %d, want 36", step150)
	}

	scale200 := func(base int32) int32 { return base * 2 }
	step200 := calculateScrollStep(scale200)
	if step200 != 48 {
		t.Errorf("calculateScrollStep at 200%% = %d, want 48", step200)
	}
}

// TestSafeGoPanicRecovery tests that safeGo recovers from panics,
// writes to the crash log, and does not crash the test process.
func TestSafeGoPanicRecovery(t *testing.T) {
	tempDir := t.TempDir()

	// Override the crash log directory for this test.
	origLogDir := trayCrashLogDir
	trayCrashLogDir = tempDir
	t.Cleanup(func() { trayCrashLogDir = origLogDir })

	logPath := filepath.Join(tempDir, "ruru-tray-crash.log")

	// Call safeGo with a panicking function.
	safeGo("testPanic", func() {
		panic("intentional panic for test")
	})

	// Give the goroutine time to run and write the log.
	time.Sleep(100 * time.Millisecond)

	// Verify the log file was created and contains the panic info.
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("failed to read crash log: %v", err)
	}
	logContent := string(data)
	if !strings.Contains(logContent, "PANIC in testPanic") {
		t.Errorf("log missing panic marker: %q", logContent)
	}
	if !strings.Contains(logContent, "intentional panic for test") {
		t.Errorf("log missing panic message: %q", logContent)
	}
	if !strings.Contains(logContent, "stack") {
		t.Errorf("log missing stack trace: %q", logContent)
	}

	// Verify multiple panics are all logged.
	safeGo("testPanic2", func() {
		panic("second panic")
	})
	time.Sleep(100 * time.Millisecond)

	data2, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("failed to read crash log after second panic: %v", err)
	}
	logContent2 := string(data2)
	if !strings.Contains(logContent2, "PANIC in testPanic2") {
		t.Errorf("log missing second panic marker: %q", logContent2)
	}
	if !strings.Contains(logContent2, "second panic") {
		t.Errorf("log missing second panic message: %q", logContent2)
	}
}

// TestSafeGoNoPanic tests that safeGo runs normally when there is no panic.
func TestSafeGoNoPanic(t *testing.T) {
	done := make(chan struct{})
	safeGo("testNoPanic", func() {
		close(done)
	})
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("safeGo did not execute the function")
	}
}

// TestIsWindowValid tests the isWindowValid helper.
func TestIsWindowValid(t *testing.T) {
	// 0 handle should be invalid.
	if isWindowValid(0) {
		t.Error("isWindowValid(0) should return false")
	}

	// Non-zero invalid handle should be invalid.
	// We can't easily test a valid handle without creating a real window,
	// but we can verify the function doesn't panic.
	_ = isWindowValid(windows.Handle(0x12345678))
}

// TestComputeContentLayout tests the computeContentLayout pure function
// for various window sizes, tabs, and scroll positions.
func TestComputeContentLayout(t *testing.T) {
	scale100 := func(base int32) int32 { return base }

	tests := []struct {
		name          string
		winWidth      int32
		winHeight     int32
		tab           int
		contentHeight int32
		scrollPos     int32
		// Expected values
		wantContentX        int32
		wantContentY        int32
		wantContentW        int32
		wantContentH        int32
		wantScrollMax       int32
		wantScrollPage      int32
		wantBtnScanActionsY int32
		wantBtnToolsStartY  int32
		wantBtnToolsGapY    int32
	}{
		{
			name:                "Setup tab, normal window, scroll 0",
			winWidth:            720,
			winHeight:           540,
			tab:                 tabSetup,
			contentHeight:       1204, // from calculateContentHeight
			scrollPos:           0,
			wantContentX:        178, // sidebarW(166) + 12
			wantContentY:        86,  // headerH(72) + 14
			wantContentW:        530, // 720 - 166 - 24
			wantContentH:        438, // 540 - 86 - 16
			wantScrollMax:       766, // 1204 - 438
			wantScrollPage:      438,
			wantBtnScanActionsY: 24,
			wantBtnToolsStartY:  24,
			wantBtnToolsGapY:    44,
		},
		{
			name:                "Setup tab, normal window, mid scroll",
			winWidth:            720,
			winHeight:           540,
			tab:                 tabSetup,
			contentHeight:       1204,
			scrollPos:           300,
			wantContentX:        178,
			wantContentY:        86,
			wantContentW:        530,
			wantContentH:        438,
			wantScrollMax:       766,
			wantScrollPage:      438,
			wantBtnScanActionsY: 24,
			wantBtnToolsStartY:  24,
			wantBtnToolsGapY:    44,
		},
		{
			name:                "Setup tab, normal window, max scroll",
			winWidth:            720,
			winHeight:           540,
			tab:                 tabSetup,
			contentHeight:       1204,
			scrollPos:           1000, // will be clamped to scrollMax
			wantContentX:        178,
			wantContentY:        86,
			wantContentW:        530,
			wantContentH:        438,
			wantScrollMax:       766,
			wantScrollPage:      438,
			wantBtnScanActionsY: 24,
			wantBtnToolsStartY:  24,
			wantBtnToolsGapY:    44,
		},
		{
			name:                "Tools tab, small window",
			winWidth:            560, // minWinWidth
			winHeight:           420, // minWinHeight
			tab:                 tabTools,
			contentHeight:       1064,
			scrollPos:           0,
			wantContentX:        178,
			wantContentY:        86,
			wantContentW:        370, // 560 - 166 - 24
			wantContentH:        318, // 420 - 86 - 16
			wantScrollMax:       746, // 1064 - 318
			wantScrollPage:      318,
			wantBtnScanActionsY: 24,
			wantBtnToolsStartY:  24,
			wantBtnToolsGapY:    44,
		},
		{
			name:                "Scan tab, large window",
			winWidth:            1200, // maxWinWidth
			winHeight:           900,  // maxWinHeight
			tab:                 tabScan,
			contentHeight:       416,
			scrollPos:           0,
			wantContentX:        178,
			wantContentY:        86,
			wantContentW:        1010, // 1200 - 166 - 24
			wantContentH:        798,  // 900 - 86 - 16
			wantScrollMax:       0,    // content fits
			wantScrollPage:      798,
			wantBtnScanActionsY: 24,
			wantBtnToolsStartY:  24,
			wantBtnToolsGapY:    44,
		},
		{
			name:                "Threats tab with threats, scroll at max",
			winWidth:            720,
			winHeight:           540,
			tab:                 tabThreats,
			contentHeight:       646, // 8 threats capped
			scrollPos:           646, // will be clamped
			wantContentX:        178,
			wantContentY:        86,
			wantContentW:        530,
			wantContentH:        438,
			wantScrollMax:       208, // 646 - 438
			wantScrollPage:      438,
			wantBtnScanActionsY: 24,
			wantBtnToolsStartY:  24,
			wantBtnToolsGapY:    44,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			layout := computeContentLayout(tt.winWidth, tt.winHeight, scale100, tt.tab, tt.contentHeight, tt.scrollPos)

			if layout.contentX != tt.wantContentX {
				t.Errorf("contentX = %d, want %d", layout.contentX, tt.wantContentX)
			}
			if layout.contentY != tt.wantContentY {
				t.Errorf("contentY = %d, want %d", layout.contentY, tt.wantContentY)
			}
			if layout.contentW != tt.wantContentW {
				t.Errorf("contentW = %d, want %d", layout.contentW, tt.wantContentW)
			}
			if layout.contentH != tt.wantContentH {
				t.Errorf("contentH = %d, want %d", layout.contentH, tt.wantContentH)
			}
			if layout.scrollMax != tt.wantScrollMax {
				t.Errorf("scrollMax = %d, want %d", layout.scrollMax, tt.wantScrollMax)
			}
			if layout.scrollPage != tt.wantScrollPage {
				t.Errorf("scrollPage = %d, want %d", layout.scrollPage, tt.wantScrollPage)
			}
			if layout.btnScanActionsY != tt.wantBtnScanActionsY {
				t.Errorf("btnScanActionsY = %d, want %d", layout.btnScanActionsY, tt.wantBtnScanActionsY)
			}
			if layout.btnToolsStartY != tt.wantBtnToolsStartY {
				t.Errorf("btnToolsStartY = %d, want %d", layout.btnToolsStartY, tt.wantBtnToolsStartY)
			}
			if layout.btnToolsGapY != tt.wantBtnToolsGapY {
				t.Errorf("btnToolsGapY = %d, want %d", layout.btnToolsGapY, tt.wantBtnToolsGapY)
			}
			// Verify scrollPos is clamped
			if layout.scrollPos != clampScrollPos(tt.scrollPos, tt.wantScrollMax) {
				t.Errorf("scrollPos = %d, want clamped %d", layout.scrollPos, clampScrollPos(tt.scrollPos, tt.wantScrollMax))
			}
		})
	}
}

// TestSetupDetailButtonVisible verifies the Setup "Open detail" button is
// positioned within the visible content area (near the top, below the title)
// so it can be clicked. Previously it was placed at contentHeight - 60 which
// put it below the viewport when content was taller than the window, making
// it hidden and unclickable.
func TestSetupDetailButtonVisible(t *testing.T) {
	scale100 := func(base int32) int32 { return base }

	// Normal window: content area starts at contentY=86, viewport height 438.
	layout := computeContentLayout(720, 540, scale100, tabSetup, 1204, 0)
	if layout.btnSetupDetailY != 24 {
		t.Errorf("btnSetupDetailY = %d, want 24 (visible near top)", layout.btnSetupDetailY)
	}

	// Button screen rect at scrollPos 0 must be within the content viewport.
	_, screenY, _, screenH := layout.buttonScreenRect(0, layout.btnSetupDetailY, 220, 34)
	if screenH == 0 {
		t.Errorf("Setup detail button is hidden at scrollPos 0; contentY=%d contentBottom=%d btnY=%d",
			layout.contentY, layout.contentBottom, layout.btnSetupDetailY)
	}
	if screenY < layout.contentY || screenY+screenH > layout.contentBottom {
		t.Errorf("Setup detail button outside content rect: y=%d h=%d contentY=%d contentBottom=%d",
			screenY, screenH, layout.contentY, layout.contentBottom)
	}
}

// TestContentLayoutButtonScreenRect tests the buttonScreenRect method
// for various button positions relative to scroll and content rect.
func TestContentLayoutButtonScreenRect(t *testing.T) {
	scale100 := func(base int32) int32 { return base }

	tests := []struct {
		name       string
		btnRelX    int32
		btnRelY    int32
		btnW       int32
		btnH       int32
		scrollPos  int32
		wantX      int32
		wantY      int32
		wantW      int32
		wantH      int32
		wantHidden bool
	}{
		{
			name:       "Button at top of content, scroll 0, fully visible",
			btnRelX:    0,
			btnRelY:    24,
			btnW:       124,
			btnH:       34,
			scrollPos:  0,
			wantX:      178, // contentX + 0
			wantY:      110, // contentY + 24 - 0
			wantW:      124,
			wantH:      34,
			wantHidden: false,
		},
		{
			name:       "Button at top of content, scroll 100, moved up",
			btnRelX:    0,
			btnRelY:    24,
			btnW:       124,
			btnH:       34,
			scrollPos:  100,
			wantX:      178,
			wantY:      10, // contentY + 24 - 100 = 10 (above contentY=86, will be clipped)
			wantW:      124,
			wantH:      24,   // clipped: 34 - (86-10) = 24? Actually btnTop=10, contentTop=86, so clippedH = 10+34-86 = -42? Wait, btnBottom = 10+34=44, contentTop=86, btnBottom < contentTop -> hidden
			wantHidden: true, // button completely above content area
		},
		{
			name:       "Button in middle of content, scroll 0, fully visible",
			btnRelX:    0,
			btnRelY:    200,
			btnW:       150,
			btnH:       34,
			scrollPos:  0,
			wantX:      178,
			wantY:      286, // 86 + 200
			wantW:      150,
			wantH:      34,
			wantHidden: false,
		},
		{
			name:       "Button at bottom of content, scroll 0, fully visible",
			btnRelX:    0,
			btnRelY:    400,
			btnW:       220,
			btnH:       34,
			scrollPos:  0,
			wantX:      178,
			wantY:      486, // 86 + 400
			wantW:      220,
			wantH:      34,
			wantHidden: false,
		},
		{
			name:       "Button at bottom of content, scroll max, moved up into view",
			btnRelX:    0,
			btnRelY:    1144, // near bottom of 1204 content height
			btnW:       220,
			btnH:       34,
			scrollPos:  766, // scrollMax
			wantX:      178,
			wantY:      464, // 86 + 1144 - 766 = 464 (within contentBottom=524)
			wantW:      220,
			wantH:      34,
			wantHidden: false,
		},
		{
			name:       "Button below content bottom, scroll 0, hidden",
			btnRelX:    0,
			btnRelY:    1300,
			btnW:       220,
			btnH:       34,
			scrollPos:  0,
			wantX:      0,
			wantY:      0,
			wantW:      0,
			wantH:      0,
			wantHidden: true,
		},
		{
			name:       "Button partially clipped at top, scroll 50",
			btnRelX:    0,
			btnRelY:    100,
			btnW:       150,
			btnH:       34,
			scrollPos:  50,
			wantX:      178,
			wantY:      136, // 86 + 100 - 50 = 136
			wantW:      150,
			wantH:      34,
			wantHidden: false,
		},
		{
			name:       "Button partially clipped at bottom, scroll 0",
			btnRelX:    0,
			btnRelY:    420, // btnBottom = 86+420+34 = 540, contentBottom = 524
			btnW:       150,
			btnH:       34,
			scrollPos:  0,
			wantX:      178,
			wantY:      506, // 86 + 420 = 506
			wantW:      150,
			wantH:      18, // clipped: contentBottom(524) - btnTop(506) = 18
			wantHidden: false,
		},
		{
			name:       "Button horizontally clipped at right edge",
			btnRelX:    500, // contentX=178, contentW=530, so right edge at 708, window=720
			btnRelY:    100,
			btnW:       100,
			btnH:       34,
			scrollPos:  0,
			wantX:      678, // 178 + 500
			wantY:      186, // 86 + 100
			wantW:      30,  // clipped: contentX+contentW(708) - 678 = 30
			wantH:      34,
			wantHidden: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create layout with the test's scrollPos
			layout := computeContentLayout(720, 540, scale100, tabSetup, 1204, tt.scrollPos)
			x, y, w, h := layout.buttonScreenRect(tt.btnRelX, tt.btnRelY, tt.btnW, tt.btnH)

			if tt.wantHidden {
				if w != 0 || h != 0 {
					t.Errorf("expected hidden (0,0,0,0), got (%d,%d,%d,%d)", x, y, w, h)
				}
				return
			}

			if x != tt.wantX {
				t.Errorf("x = %d, want %d", x, tt.wantX)
			}
			if y != tt.wantY {
				t.Errorf("y = %d, want %d", y, tt.wantY)
			}
			if w != tt.wantW {
				t.Errorf("w = %d, want %d", w, tt.wantW)
			}
			if h != tt.wantH {
				t.Errorf("h = %d, want %d", h, tt.wantH)
			}
		})
	}
}

// TestContentLayoutDPIScaling tests that layout scales correctly with DPI.
func TestContentLayoutDPIScaling(t *testing.T) {
	scale100 := func(base int32) int32 { return base }
	scale150 := func(base int32) int32 { return int32(float32(base) * 1.5) }

	layout100 := computeContentLayout(720, 540, scale100, tabSetup, 1204, 0)
	layout150 := computeContentLayout(1080, 810, scale150, tabSetup, 1806, 0) // 1204 * 1.5 = 1806

	// All dimensions should scale by 1.5 (allowing for integer rounding)
	checkScale := func(name string, v100, v150 int32) {
		expected := int32(float32(v100) * 1.5)
		if v150 < expected-2 || v150 > expected+2 {
			t.Errorf("%s: 100%%=%d, 150%%=%d, expected~%d", name, v100, v150, expected)
		}
	}

	checkScale("contentX", layout100.contentX, layout150.contentX)
	checkScale("contentY", layout100.contentY, layout150.contentY)
	checkScale("contentW", layout100.contentW, layout150.contentW)
	checkScale("contentH", layout100.contentH, layout150.contentH)
	checkScale("scrollMax", layout100.scrollMax, layout150.scrollMax)
	checkScale("scrollPage", layout100.scrollPage, layout150.scrollPage)
	checkScale("btnScanActionsY", layout100.btnScanActionsY, layout150.btnScanActionsY)
	checkScale("btnToolsStartY", layout100.btnToolsStartY, layout150.btnToolsStartY)
	checkScale("btnToolsGapY", layout100.btnToolsGapY, layout150.btnToolsGapY)
}

// TestVisibleButtonsForTab verifies the pure per-tab button visibility decision
// from visibleButtonsForTab. A Tools button must never be visible on the Setup,
// Scan, Status, Detections or History tabs, and Status, Detections and History
// must show no tab-specific buttons at all. The Cancel button is absent on the
// Scan tab with no active scan and present while a scan is active.
func TestVisibleButtonsForTab(t *testing.T) {
	tools := []uintptr{
		cmdIDQuarantine, cmdIDRestore, cmdIDDelete, cmdIDProcessDetail,
		cmdIDNetworkDetail, cmdIDScheduler, cmdIDSubmitSample, cmdIDDiskCleanup,
	}

	// Status, Detections and History: no tab-specific buttons.
	noButtons := []int{tabStatus, tabThreats, tabHistory}
	for _, tab := range noButtons {
		visible := visibleButtonsForTab(tab, false)
		if len(visible) != 0 {
			t.Fatalf("tab %d must show no tab-specific buttons, got %d", tab, len(visible))
		}
		for _, cmd := range tools {
			if visible[cmd] {
				t.Fatalf("Tools button %d visible on tab %d", cmd, tab)
			}
		}
	}

	// Setup tab: only its own button, no Tools buttons.
	setupVisible := visibleButtonsForTab(tabSetup, false)
	if _, ok := setupVisible[cmdIDSetupDetail]; !ok {
		t.Fatalf("Setup tab must show the Setup detail button")
	}
	for _, cmd := range tools {
		if setupVisible[cmd] {
			t.Fatalf("Tools button %d visible on Setup tab", cmd)
		}
	}

	// Scan tab: only scan buttons. Cancel is absent with no active scan.
	scanVisible := visibleButtonsForTab(tabScan, false)
	for _, cmd := range []uintptr{cmdIDQuickScan, cmdIDFullScan, cmdIDUpdateSigs} {
		if !scanVisible[cmd] {
			t.Fatalf("Scan tab must show button %d", cmd)
		}
	}
	if scanVisible[cmdIDCancelScan] {
		t.Fatalf("Cancel button must not be visible on Scan tab with no active scan")
	}

	// Scan tab with an active scan: scan buttons plus Cancel.
	scanVisibleScanning := visibleButtonsForTab(tabScan, true)
	for _, cmd := range []uintptr{cmdIDQuickScan, cmdIDFullScan, cmdIDUpdateSigs, cmdIDCancelScan} {
		if !scanVisibleScanning[cmd] {
			t.Fatalf("Scan tab must show button %d while a scan is active", cmd)
		}
	}
	for _, cmd := range tools {
		if scanVisibleScanning[cmd] {
			t.Fatalf("Tools button %d visible on Scan tab while scanning", cmd)
		}
	}

	// Tools tab: all Tools buttons.
	toolsVisible := visibleButtonsForTab(tabTools, false)
	for _, cmd := range tools {
		if !toolsVisible[cmd] {
			t.Fatalf("Tools tab must show button %d", cmd)
		}
	}

	// Threat detail tab: only detail buttons, no Tools buttons.
	detailVisible := visibleButtonsForTab(tabThreatDetail, false)
	if _, ok := detailVisible[cmdIDThreatDetail]; !ok {
		t.Fatalf("Threat detail tab must show the Back button")
	}
	if _, ok := detailVisible[cmdIDThreatRemove]; !ok {
		t.Fatalf("Threat detail tab must show the Remove button")
	}
	for _, cmd := range tools {
		if detailVisible[cmd] {
			t.Fatalf("Tools button %d visible on Threat detail tab", cmd)
		}
	}
}
