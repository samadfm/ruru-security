// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"encoding/binary"
	"go/parser"
	"go/token"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/ipc"
)

// TestStateICOContainsAll4SizesAndDistinctColors verifies that all 3 protection
// states produce valid multi-resolution ICO files at 16, 20, 24, and 32 px.
func TestStateICOContainsAll4SizesAndDistinctColors(t *testing.T) {
	states := []ipc.ProtectionState{
		ipc.StateProtected,
		ipc.StateScanning,
		ipc.StateActionNeeded,
	}
	icos := make(map[ipc.ProtectionState][]byte, len(states))

	for _, st := range states {
		raw, err := BuildStateICO(st)
		if err != nil {
			t.Fatalf("BuildStateICO(%s): %v", st, err)
		}
		icos[st] = raw

		if len(raw) < 6+16*len(IconSizes) {
			t.Fatalf("ICO(%s) too short: %d bytes", st, len(raw))
		}
		reserved := binary.LittleEndian.Uint16(raw[0:2])
		icoType := binary.LittleEndian.Uint16(raw[2:4])
		count := binary.LittleEndian.Uint16(raw[4:6])
		if reserved != 0 || icoType != 1 || int(count) != len(IconSizes) {
			t.Fatalf("ICO(%s) bad header: reserved=%d type=%d count=%d", st, reserved, icoType, count)
		}
		for i, wantSize := range IconSizes {
			entry := raw[6+i*16 : 6+(i+1)*16]
			w := int(entry[0])
			h := int(entry[1])
			frameLen := binary.LittleEndian.Uint32(entry[8:12])
			frameOff := binary.LittleEndian.Uint32(entry[12:16])
			if w != wantSize || h != wantSize {
				t.Fatalf("ICO(%s) entry %d size=%dx%d, want %dx%d", st, i, w, h, wantSize, wantSize)
			}
			if int(frameOff+frameLen) > len(raw) {
				t.Fatalf("ICO(%s) entry %d out of bounds", st, i)
			}
			img, err := png.Decode(bytes.NewReader(raw[frameOff : frameOff+frameLen]))
			if err != nil {
				t.Fatalf("ICO(%s) entry %d invalid PNG: %v", st, i, err)
			}
			if img.Bounds().Dx() != wantSize || img.Bounds().Dy() != wantSize {
				t.Fatalf("ICO(%s) entry %d decoded PNG %dx%d, want %dx%d", st, i, img.Bounds().Dx(), img.Bounds().Dy(), wantSize, wantSize)
			}
		}
	}

	if bytes.Equal(icos[ipc.StateProtected], icos[ipc.StateScanning]) ||
		bytes.Equal(icos[ipc.StateProtected], icos[ipc.StateActionNeeded]) ||
		bytes.Equal(icos[ipc.StateScanning], icos[ipc.StateActionNeeded]) {
		t.Fatal("protection state ICOs must be visually distinct")
	}
}

func TestTooltipAndAboutFormatting(t *testing.T) {
	now := time.Date(2026, 12, 2, 13, 45, 0, 0, time.UTC)
	st := ipc.SystemStatus{
		Version:          "0.1.0-dev",
		State:            ipc.StateProtected,
		PostureScore:     92,
		HasPostureScore:  true,
		LastCheckIn:      now.Add(-2 * time.Minute).Format(time.RFC3339),
		DefenderState:    "On (Tamper protected)",
		DefenderRealTime: true,
		DefenderTamper:   true,
		ConsoleURL:       "https://sam-pc:9443",
		SupportName:      "Acme IT Support",
		SupportPhone:     "+64 9 555 0100",
		SupportURL:       "https://support.acme.co.nz",
	}
	tip := FormatTooltip(st, now)
	if len([]rune(tip)) > MaxTooltipRunes {
		t.Fatalf("tooltip exceeds %d runes: %d (%q)", MaxTooltipRunes, len([]rune(tip)), tip)
	}
	for _, want := range []string{"Ruru", "Protected", "2m ago"} {
		if !strings.Contains(tip, want) {
			t.Errorf("tooltip missing %q: %q", want, tip)
		}
	}
	// Item 1: no posture score or console URL in tooltip.
	for _, forbid := range []string{"92/100", "score", "sam-pc:9443", "ADR-041", "Tier 1"} {
		if strings.Contains(strings.ToLower(tip), strings.ToLower(forbid)) {
			t.Errorf("tooltip must not contain %q: %q", forbid, tip)
		}
	}

	// Scanning state tooltip.
	scanTip := FormatTooltip(ipc.SystemStatus{
		State:      ipc.StateScanning,
		ActiveScan: &ipc.ScanProgress{ScanType: "quick"},
	}, now)
	if !strings.Contains(scanTip, "Scanning") {
		t.Fatalf("expected Scanning in tooltip: %q", scanTip)
	}
	updTip := FormatTooltip(ipc.SystemStatus{
		State:      ipc.StateScanning,
		ActiveScan: &ipc.ScanProgress{ScanType: "signature_update"},
	}, now)
	if !strings.Contains(updTip, "Updating") {
		t.Fatalf("expected Updating in tooltip: %q", updTip)
	}

	// Action needed tooltip (restart required).
	actionTip := FormatTooltip(ipc.SystemStatus{
		State:           ipc.StateActionNeeded,
		RestartRequired: true,
	}, now)
	if !strings.Contains(actionTip, "Action needed") || !strings.Contains(actionTip, "Restart") {
		t.Fatalf("bad action needed tooltip: %q", actionTip)
	}

	// About dialog: engine line once here + MSP support details, no posture score or jargon.
	about := FormatAboutText(st, now)
	for _, want := range []string{"Powered by Microsoft Defender with Ruru reporting", "Acme IT Support", "+64 9 555 0100", "https://support.acme.co.nz"} {
		if !strings.Contains(about, want) {
			t.Fatalf("about missing %q: %q", want, about)
		}
	}
	for _, forbid := range []string{"92 / 100", "Posture score", "Tier 1", "ADR-041", "Open Ruru console", "sam-pc:9443"} {
		if strings.Contains(about, forbid) {
			t.Fatalf("about must not contain %q: %q", forbid, about)
		}
	}

	// Verify --scan-path and --write-ico CLI parsing and USB drive mask decoding.
	sp, ico := ParseTrayCLIArgs([]string{"--scan-path", `E:\Downloads\test.exe`})
	if sp != `E:\Downloads\test.exe` || ico != "" {
		t.Fatalf("ParseTrayCLIArgs(--scan-path) = (%q, %q)", sp, ico)
	}
	sp2, ico2 := ParseTrayCLIArgs([]string{"--write-ico=C:\\Program Files\\Ruru\\Agent\\ruru-owl.ico"})
	if sp2 != "" || !strings.HasSuffix(ico2, "ruru-owl.ico") {
		t.Fatalf("ParseTrayCLIArgs(--write-ico) = (%q, %q)", sp2, ico2)
	}
	if got := DriveLetterFromUnitMask(1 << 4); got != `E:\` {
		t.Fatalf("DriveLetterFromUnitMask(E:) = %q, want E:\\", got)
	}

	// Verify Status, Scan, and Detections tab lines have no posture score, no ADR/Tier jargon, and do not repeat the About engine line.
	statusLines := strings.Join(FormatStatusPageLines(st, now), "\n")
	for _, forbid := range []string{"92 / 100", "Posture Score", "Powered by Microsoft Defender", "ADR-041", "Tier 1"} {
		if strings.Contains(statusLines, forbid) {
			t.Fatalf("status lines must not contain %q: %s", forbid, statusLines)
		}
	}
	scanLines := strings.Join(FormatScanPageLines(st, "Queued", now), "\n")
	for _, forbid := range []string{"Powered by Microsoft Defender", "telemetry reporting", "ADR-041", "Tier 1"} {
		if strings.Contains(scanLines, forbid) {
			t.Fatalf("scan lines must not contain %q: %s", forbid, scanLines)
		}
	}
	threatLines := strings.Join(FormatThreatsPageLines(st), "\n")
	for _, forbid := range []string{"ADR-041", "Tier 1", "Ruru console"} {
		if strings.Contains(threatLines, forbid) {
			t.Fatalf("detections lines must not contain %q: %s", forbid, threatLines)
		}
	}
	if !strings.Contains(threatLines, "No threats detected") {
		t.Fatalf("detections empty state missing clean message: %s", threatLines)
	}

	// Verify 3-state ComputeTrayState: blocked threat keeps tray green when Defender real-time
	// protection is known and on, unless restart, manual steps, or isolation is required.
	if got := ipc.ComputeTrayState(false, false, false, false, true, true); got != ipc.StateProtected {
		t.Fatalf("ComputeTrayState(healthy) = %s, want protected", got)
	}
	if got := ipc.ComputeTrayState(true, false, false, false, true, true); got != ipc.StateScanning {
		t.Fatalf("ComputeTrayState(scanning, healthy) = %s, want scanning", got)
	}
	if got := ipc.ComputeTrayState(false, true, false, false, true, true); got != ipc.StateActionNeeded {
		t.Fatalf("ComputeTrayState(restart) = %s, want action_needed", got)
	}
	if got := ipc.ComputeTrayState(false, false, true, false, true, true); got != ipc.StateActionNeeded {
		t.Fatalf("ComputeTrayState(manual) = %s, want action_needed", got)
	}
	if got := ipc.ComputeTrayState(true, false, false, true, true, true); got != ipc.StateActionNeeded {
		t.Fatalf("ComputeTrayState(isolated) = %s, want action_needed", got)
	}
	// G1: Defender real-time off or unknown must never show green Protected.
	if got := ipc.ComputeTrayState(false, false, false, false, true, false); got != ipc.StateActionNeeded {
		t.Fatalf("ComputeTrayState(defender real-time off) = %s, want action_needed", got)
	}
	if got := ipc.ComputeTrayState(true, false, false, false, true, false); got != ipc.StateActionNeeded {
		t.Fatalf("ComputeTrayState(scanning + defender real-time off) = %s, want action_needed", got)
	}
	if got := ipc.ComputeTrayState(false, false, false, false, false, false); got != ipc.StateActionNeeded {
		t.Fatalf("ComputeTrayState(defender unknown) = %s, want action_needed", got)
	}
	if got := ipc.ComputeTrayState(true, false, false, false, false, true); got != ipc.StateActionNeeded {
		t.Fatalf("ComputeTrayState(scanning + defender unknown) = %s, want action_needed", got)
	}
	if reason := ActionNeededReason(ipc.SystemStatus{State: ipc.StateActionNeeded, DefenderState: "Off"}); !strings.Contains(reason, "turned off") {
		t.Fatalf("G1 real-time off reason = %q, want turned off message", reason)
	}
	if reason := ActionNeededReason(ipc.SystemStatus{State: ipc.StateActionNeeded, DefenderState: "Unknown"}); !strings.Contains(reason, "could not be verified") {
		t.Fatalf("G1 unknown Defender reason = %q, want verification message", reason)
	}

	// F2: empty support fields show "Contact your IT provider" with no placeholder phone/URL.
	emptyAbout := FormatAboutText(ipc.SystemStatus{State: ipc.StateProtected}, now)
	if !strings.Contains(emptyAbout, "Contact your IT provider") {
		t.Fatalf("F2 empty about missing fallback line: %q", emptyAbout)
	}
	if strings.Contains(emptyAbout, "Phone:") || strings.Contains(emptyAbout, "Web:") || strings.Contains(emptyAbout, "example.co.nz") {
		t.Fatalf("F2 empty about must not contain placeholder phone or URL: %q", emptyAbout)
	}

	// F3: ManualStepsRequired shows its own distinct message.
	manualReason := ActionNeededReason(ipc.SystemStatus{State: ipc.StateActionNeeded, ManualStepsRequired: true})
	if !strings.Contains(manualReason, "Manual remediation") {
		t.Fatalf("F3 unexpected manual steps reason: %q", manualReason)
	}

	// F1 & F4: missing severity/action displays "Not reported"; sorted by parsed UTC time; invalid timestamps dropped.
	detLines := FormatThreatsPageLines(ipc.SystemStatus{
		Threats: []ipc.ThreatDetection{
			{DetectedAt: "2026-12-02T07:00:00+13:00", ThreatName: "OlderThreat"},
			{DetectedAt: "not-a-timestamp", ThreatName: "InvalidTimeThreat"},
			{DetectedAt: "2026-12-02T05:00:00Z", ThreatName: "NewerThreat"},
		},
	})
	joinedDet := strings.Join(detLines, "\n")
	if strings.Contains(joinedDet, "InvalidTimeThreat") {
		t.Fatalf("F4 invalid timestamp detection must be dropped: %s", joinedDet)
	}
	if !strings.Contains(joinedDet, "[Not reported] | Not reported") {
		t.Fatalf("F1 missing severity/action must display Not reported: %s", joinedDet)
	}
	if strings.Index(joinedDet, "NewerThreat") > strings.Index(joinedDet, "OlderThreat") {
		t.Fatalf("F4 detections must be sorted newest UTC first: %s", joinedDet)
	}

	// Item 2: verify live elapsed time, cooldown only after completion, and no unreported Items Scanned: 0.
	activeSt := ipc.SystemStatus{
		State: ipc.StateScanning,
		ActiveScan: &ipc.ScanProgress{
			ScanID:    "s1",
			ScanType:  "quick",
			StartedAt: now.Add(-75 * time.Second).Format(time.RFC3339),
			Phase:     "Scanning common locations...",
		},
		Cooldowns: map[string]string{"quick": now.Add(5 * time.Minute).Format(time.RFC3339)},
	}
	activeLines := strings.Join(FormatScanPageLines(activeSt, "", now), "\n")
	if !strings.Contains(activeLines, "1m 15s") || !strings.Contains(activeLines, "Scanning common locations") {
		t.Fatalf("active scan lines missing elapsed/phase: %s", activeLines)
	}
	if strings.Contains(activeLines, "Cooldown:") {
		t.Fatalf("cooldown must NOT be shown while scan is running: %s", activeLines)
	}

	doneSt := ipc.SystemStatus{
		State:     ipc.StateProtected,
		Cooldowns: map[string]string{"quick": now.Add(5 * time.Minute).Format(time.RFC3339)},
		LastScan: &ipc.ScanResult{
			ScanID:       "s1",
			ScanType:     "quick",
			Outcome:      "clean",
			DurationSec:  42,
			ItemsScanned: 0,
			ItemsKnown:   false,
			ThreatsFound: 0,
			ActionTaken:  "No threats found",
			FinishedAt:   now.Add(-10 * time.Second).Format(time.RFC3339),
		},
	}
	doneLines := strings.Join(FormatScanPageLines(doneSt, "", now), "\n")
	if !strings.Contains(doneLines, "Cooldown:") || !strings.Contains(doneLines, "42s") {
		t.Fatalf("completed scan lines missing cooldown or duration: %s", doneLines)
	}
	// Item 4: verify --quick-scan, --full-scan, --show CLI parsing.
	qOpts := ParseTrayCLIOptions([]string{"--quick-scan"})
	if !qOpts.QuickScan || qOpts.FullScan || qOpts.ShowWindow {
		t.Fatalf("ParseTrayCLIOptions(--quick-scan) = %+v", qOpts)
	}
	fOpts := ParseTrayCLIOptions([]string{"--full-scan", "--show"})
	if !fOpts.FullScan || !fOpts.ShowWindow || fOpts.QuickScan {
		t.Fatalf("ParseTrayCLIOptions(--full-scan --show) = %+v", fOpts)
	}

	// Item 3: verify History tab formatting (empty and populated).
	emptyHist := strings.Join(FormatHistoryPageLines(ipc.SystemStatus{}, now), "\n")
	if !strings.Contains(emptyHist, "last 30 days") {
		t.Fatalf("empty history missing 30-day message: %s", emptyHist)
	}
	popHist := strings.Join(FormatHistoryPageLines(ipc.SystemStatus{
		History: []ipc.HistoryEvent{
			{Timestamp: now.Add(-15 * time.Minute).Format(time.RFC3339), EventID: 1001, Kind: "scan", Summary: "Quick scan completed (1m 24s)"},
			{Timestamp: now.Add(-2 * time.Hour).Format(time.RFC3339), EventID: 2000, Kind: "signature_update", Summary: "Signatures updated to 1.421.105.0"},
		},
	}, now), "\n")
	if !strings.Contains(popHist, "Quick scan completed") || !strings.Contains(popHist, "1.421.105.0") {
		t.Fatalf("populated history missing expected entries: %s", popHist)
	}
}

// TestPackagingScriptsNoRegistryWildcardPath enforces no script under
// packaging/windows/*.ps1 may pass a Registry:: path containing a literal '*'
// to -Path (which triggers slow/dangerous PowerShell wildcard expansion across
// every HKCR file extension). Also verifies cascading submenu entries exist.
func TestPackagingScriptsNoRegistryWildcardPath(t *testing.T) {
	start := time.Now()
	packDir := filepath.Join("..", "..", "packaging", "windows")
	entries, err := os.ReadDir(packDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", packDir, err)
	}
	checked := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".ps1") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(packDir, e.Name()))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", e.Name(), err)
		}
		checked++
		content := string(raw)
		for lineNo, line := range strings.Split(content, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			// Fail on any -Path referencing Registry:: with a literal '*'.
			if strings.Contains(trimmed, "-Path") && strings.Contains(trimmed, "Registry::") && strings.Contains(trimmed, "*") {
				t.Errorf("%s:%d uses -Path with '*' under Registry:: %s", e.Name(), lineNo+1, trimmed)
			}
			// Also fail on Set-ItemProperty -Path ... $t.Key when Registry::*\shell is in the same script.
			if strings.Contains(trimmed, "Set-ItemProperty -Path") && strings.Contains(content, `Classes\*\shell`) {
				t.Errorf("%s:%d uses Set-ItemProperty -Path instead of -LiteralPath %s", e.Name(), lineNo+1, trimmed)
			}
		}
		if e.Name() == "install-agent.ps1" || e.Name() == "upgrade-local.ps1" {
			for _, want := range []string{"Scan with Ruru", "Scan this item", "Quick scan", "Full scan", "SubCommands", "Ruru Security.lnk", "schtasks.exe /run"} {
				if !strings.Contains(content, want) {
					t.Errorf("%s missing expected Item 4 entry %q", e.Name(), want)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("expected at least 1 .ps1 file in packaging/windows")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("packaging static check took %v (> 5s)", elapsed)
	}
}

// TestTrayAppHasNoExecOrNetworkImports enforces by static AST check:
// cmd/ruru-tray must never import os/exec, net, net/http, or crypto/tls.
func TestTrayAppHasNoExecOrNetworkImports(t *testing.T) {
	forbidden := map[string]bool{
		"os/exec":    true,
		"net":        true,
		"net/http":   true,
		"net/url":    true,
		"crypto/tls": true,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Clean(e.Name()), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", e.Name(), err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if forbidden[path] {
				t.Fatalf("SECURITY VIOLATION: %s imports forbidden package %q (tray must have no exec or network)", e.Name(), path)
			}
		}
	}
}

// TestFormatThreatActionSentence tests the FormatThreatActionSentence function
// for various ActionTaken values from Microsoft Defender.
func TestFormatThreatActionSentence(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"remove", "Removed", "Removed by Defender"},
		{"remove lower", "remove", "Removed by Defender"},
		{"clean", "Cleaned", "Removed by Defender"},
		{"clean lower", "clean", "Removed by Defender"},
		{"quarantine", "Quarantined", "Quarantined by Defender"},
		{"quarantine lower", "quarantine", "Quarantined by Defender"},
		{"block", "Blocked", "Blocked by Defender"},
		{"block lower", "block", "Blocked by Defender"},
		{"allow", "Allowed", "Allowed - no action taken"},
		{"allow lower", "allow", "Allowed - no action taken"},
		{"pending", "Pending", "Pending - awaiting action"},
		{"pending lower", "pending", "Pending - awaiting action"},
		{"detect only", "Detected", "Detected - no automatic action taken"},
		{"detect only lower", "detected", "Detected - no automatic action taken"},
		{"unknown", "Unknown action", "State unknown"},
		{"empty", "", "State unknown"},
		{"whitespace", "   ", "State unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FormatThreatActionSentence(tt.input)
			if got != tt.expected {
				t.Errorf("FormatThreatActionSentence(%q) = %q, want %q", tt.input, got, tt.expected)
			}
		})
	}
}

// TestFormatDetectionTimeLocal tests the FormatDetectionTimeLocal function
// for various RFC3339 timestamp formats.
func TestFormatDetectionTimeLocal(t *testing.T) {
	// Use a fixed time for consistent testing.
	// Note: This test depends on the local timezone of the test machine.
	// We test that the format is correct and parsing works.

	tests := []struct {
		name  string
		input string
		// We can't easily assert exact output due to timezone differences,
		// but we can verify it parses and returns a non-error string.
		wantNotError bool
	}{
		{"RFC3339 UTC", "2026-12-18T14:30:00Z", true},
		{"RFC3339 with offset", "2026-12-18T14:30:00+13:00", true},
		{"RFC3339 nano", "2026-12-18T14:30:00.123456789Z", true},
		{"empty", "", false},
		{"invalid", "not-a-timestamp", false},
		{"whitespace", "   ", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FormatDetectionTimeLocal(tt.input)
			if tt.wantNotError {
				if got == "Invalid time" || got == "Unknown time" {
					t.Errorf("FormatDetectionTimeLocal(%q) = %q, expected valid time", tt.input, got)
				}
				// Verify it contains expected format parts (month name, day, year, time)
				if !strings.Contains(got, "2026") {
					t.Errorf("FormatDetectionTimeLocal(%q) = %q, expected year 2026", tt.input, got)
				}
			} else {
				if got != "Unknown time" && got != "Invalid time" {
					t.Errorf("FormatDetectionTimeLocal(%q) = %q, expected error message", tt.input, got)
				}
			}
		})
	}
}
