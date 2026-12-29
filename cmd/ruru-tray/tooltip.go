// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/ipc"
)

// Version is the Ruru Tray application version.
const Version = "0.1.0-dev"

// MaxTooltipRunes is the Win32 NOTIFYICONDATAW.szTip ceiling (128 UTF-16 units incl. NUL).
const MaxTooltipRunes = 127

// StateLabel returns the plain-English end-user protection state label.
// Only 3 user-facing states exist: Protected (green), Scanning / Updating (blue),
// and Action needed (red).
func StateLabel(st ipc.ProtectionState) string {
	switch st {
	case ipc.StateProtected:
		return "Protected"
	case ipc.StateScanning:
		return "Scanning"
	default:
		return "Action needed"
	}
}

// StateLabelForStatus returns "Updating" when a signature update is active,
// otherwise the standard 3-state label.
func StateLabelForStatus(st ipc.SystemStatus) string {
	if st.State == ipc.StateScanning && st.ActiveScan != nil && st.ActiveScan.ScanType == "signature_update" {
		return "Updating"
	}
	return StateLabel(st.State)
}

// ActionNeededReason returns the plain-English reason why user action is required,
// or an empty string when no user action is needed.
func ActionNeededReason(st ipc.SystemStatus) string {
	switch {
	case st.IsolatedByIT:
		return "Device isolated by your IT team. Contact support."
	case st.RestartRequired:
		return "Restart your PC to finish threat removal."
	case st.ManualStepsRequired:
		return "Manual remediation steps required. Contact your IT provider."
	case st.State == ipc.StateUnreachable || st.State == "":
		return "Protection service is not running."
	case st.State == ipc.StateActionNeeded && st.DefenderState == "Off":
		return "Real-time protection is turned off. Contact your IT provider."
	case st.State == ipc.StateActionNeeded && (st.DefenderState == "Unknown" || !st.DefenderRealTime):
		return "Real-time protection status could not be verified. Contact your IT provider."
	default:
		return ""
	}
}

// FormatRelativeTime turns an RFC3339 timestamp into a short relative string.
func FormatRelativeTime(rfc3339 string, now time.Time) string {
	if strings.TrimSpace(rfc3339) == "" {
		return "none"
	}
	ts, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		return "unknown"
	}
	d := now.Sub(ts)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

// FormatTooltip builds the concise hover text for the Windows notification icon
// using the 3 user-facing states without posture scores or internal jargon (<= 127 chars).
func FormatTooltip(st ipc.SystemStatus, now time.Time) string {
	var line1, line2 string
	switch st.State {
	case ipc.StateScanning:
		if st.ActiveScan != nil && st.ActiveScan.ScanType == "signature_update" {
			line1 = "Ruru: Updating"
			line2 = "Updating protection signatures..."
		} else {
			line1 = "Ruru: Scanning"
			line2 = "Scan in progress..."
		}
	case ipc.StateProtected:
		defPart := strings.TrimSpace(st.DefenderState)
		if defPart == "" {
			defPart = "On"
		}
		line1 = "Ruru: Protected"
		line2 = fmt.Sprintf("Protection: %s | Sync: %s", defPart, FormatRelativeTime(st.LastCheckIn, now))
	default:
		line1 = "Ruru: Action needed"
		reason := ActionNeededReason(st)
		if reason == "" {
			reason = "Open Ruru for details"
		}
		line2 = reason
	}

	tip := line1 + "\n" + line2
	runes := []rune(tip)
	if len(runes) > MaxTooltipRunes {
		return string(runes[:MaxTooltipRunes])
	}
	return tip
}

// FormatAboutText builds the About dialog text for Ruru Security Tray.
// The engine attribution line appears once here. Support contact details only
// appear when provided by Client policy; otherwise shows "Contact your IT provider"
// with no placeholder phone or URL. MSP branding is shown when available.
func FormatAboutText(st ipc.SystemStatus, now time.Time) string {
	ver := st.Version
	if ver == "" {
		ver = Version
	}
	checkIn := "Not synced yet"
	if st.LastCheckIn != "" {
		checkIn = fmt.Sprintf("%s (%s)", FormatRelativeTime(st.LastCheckIn, now), st.LastCheckIn)
	}
	supportName := strings.TrimSpace(st.SupportName)
	supportPhone := strings.TrimSpace(st.SupportPhone)
	supportURL := strings.TrimSpace(st.SupportURL)
	mspName := strings.TrimSpace(st.MSPName)
	mspColour := strings.TrimSpace(st.MSPColour)

	var supportLines []string
	if supportName == "" && supportPhone == "" && supportURL == "" {
		supportLines = append(supportLines, "Contact your IT provider")
	} else {
		if supportName != "" {
			supportLines = append(supportLines, supportName)
		}
		if supportPhone != "" {
			supportLines = append(supportLines, "Phone: "+supportPhone)
		}
		if supportURL != "" {
			supportLines = append(supportLines, "Web: "+supportURL)
		}
	}

	var brandingLines []string
	if mspName != "" {
		brandingLines = append(brandingLines, mspName)
		if mspColour != "" {
			brandingLines = append(brandingLines, "Brand colour: "+mspColour)
		}
	}

	sections := []string{
		fmt.Sprintf("Ruru Security\nVersion: %s\nStatus: %s\nLast sync: %s", ver, StateLabelForStatus(st), checkIn),
	}
	if len(brandingLines) > 0 {
		sections = append(sections, "\n"+strings.Join(brandingLines, "\n"))
	}
	sections = append(sections, "\nPowered by Microsoft Defender with Ruru reporting.\n\nIT Support\n"+strings.Join(supportLines, "\n"))

	return strings.Join(sections, "\n")
}

// TrayCLIOptions holds parsed command-line flags for ruru-tray.exe.
type TrayCLIOptions struct {
	ScanPath     string
	WriteIcoPath string
	QuickScan    bool
	FullScan     bool
	ShowWindow   bool
}

// ParseTrayCLIOptions parses --scan-path, --quick-scan, --full-scan, --show, and --write-ico flags.
func ParseTrayCLIOptions(args []string) TrayCLIOptions {
	var opts TrayCLIOptions
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--scan-path":
			if i+1 < len(args) {
				opts.ScanPath = strings.TrimSpace(args[i+1])
				i++
			}
		case "--write-ico":
			if i+1 < len(args) {
				opts.WriteIcoPath = strings.TrimSpace(args[i+1])
				i++
			}
		case "--quick-scan":
			opts.QuickScan = true
		case "--full-scan":
			opts.FullScan = true
		case "--show":
			opts.ShowWindow = true
		default:
			if strings.HasPrefix(args[i], "--scan-path=") {
				opts.ScanPath = strings.TrimSpace(strings.TrimPrefix(args[i], "--scan-path="))
			} else if strings.HasPrefix(args[i], "--write-ico=") {
				opts.WriteIcoPath = strings.TrimSpace(strings.TrimPrefix(args[i], "--write-ico="))
			}
		}
	}
	return opts
}

// ParseTrayCLIArgs parses optional --scan-path or --write-ico arguments cleanly.
func ParseTrayCLIArgs(args []string) (scanPath string, writeIcoPath string) {
	opts := ParseTrayCLIOptions(args)
	return opts.ScanPath, opts.WriteIcoPath
}

// DriveLetterFromUnitMask returns the first drive root (for example "E:\")
// encoded in a Win32 DEV_BROADCAST_VOLUME dbcv_unitmask bitmask.
func DriveLetterFromUnitMask(mask uint32) string {
	for i := 0; i < 26; i++ {
		if (mask & (1 << uint(i))) != 0 {
			return fmt.Sprintf("%c:\\", 'A'+i)
		}
	}
	return ""
}

// FormatStatusPageLines builds the structured text lines for the Status tab.
func FormatStatusPageLines(st ipc.SystemStatus, now time.Time) []string {
	def := st.DefenderState
	if def == "" {
		def = "Unknown"
	}
	engine := st.EngineVersion
	if engine == "" {
		engine = "Pending"
	}
	sigVer := st.SignatureVersion
	if sigVer == "" {
		sigVer = "Pending"
	}
	sigAge := fmt.Sprintf("%d day(s)", st.DefenderSigAge)
	lastScan := "No scan recorded"
	if st.LastScan != nil {
		lastScan = fmt.Sprintf("%s (%s, %s)", st.LastScan.ScanType, st.LastScan.Outcome, FormatRelativeTime(st.LastScan.FinishedAt, now))
	}
	lastSync := "Not synced yet"
	if st.LastCheckIn != "" {
		lastSync = fmt.Sprintf("%s (%s)", FormatRelativeTime(st.LastCheckIn, now), st.LastCheckIn)
	}
	lines := []string{
		fmt.Sprintf("Protection State:   %s", StateLabelForStatus(st)),
	}
	if reason := ActionNeededReason(st); reason != "" {
		lines = append(lines, fmt.Sprintf("Action Needed:      %s", reason))
	}
	lines = append(lines,
		fmt.Sprintf("Real-Time Guard:    %s", def),
		fmt.Sprintf("Engine Version:     %s", engine),
		fmt.Sprintf("Signatures:         %s (age: %s)", sigVer, sigAge),
		fmt.Sprintf("Last Scan:          %s", lastScan),
		fmt.Sprintf("Last Server Sync:   %s", lastSync),
	)
	return lines
}

// FormatElapsed returns a live human elapsed timer ("0m 14s") from an RFC3339 start time.
func FormatElapsed(startedAt string, now time.Time) string {
	ts, err := time.Parse(time.RFC3339, strings.TrimSpace(startedAt))
	if err != nil {
		return "0s"
	}
	sec := int(now.Sub(ts).Seconds())
	if sec < 0 {
		sec = 0
	}
	return formatDurationSec(sec)
}

func formatDurationSec(sec int) string {
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	m := sec / 60
	s := sec % 60
	if m < 60 {
		return fmt.Sprintf("%dm %02ds", m, s)
	}
	h := m / 60
	m = m % 60
	return fmt.Sprintf("%dh %02dm %02ds", h, m, s)
}

// FormatScanPageLines builds live scan progress, post-completion cooldowns, and
// honest last scan result lines for the Scan tab (never showing unreported item counts).
func FormatScanPageLines(st ipc.SystemStatus, feedback string, now time.Time) []string {
	var lines []string
	if st.ActiveScan != nil {
		target := "This PC"
		if st.ActiveScan.Target != "" {
			target = st.ActiveScan.Target
		}
		phase := st.ActiveScan.Phase
		if phase == "" {
			phase = "Running..."
		}
		lines = append(lines,
			fmt.Sprintf("ACTIVE SCAN: %s (%s)", strings.ToUpper(st.ActiveScan.ScanType), target),
			fmt.Sprintf("Phase:    %s", phase),
			fmt.Sprintf("Elapsed:  %s", FormatElapsed(st.ActiveScan.StartedAt, now)),
		)
	} else {
		lines = append(lines, "Scanner Status: Idle (ready)")
		// Cooldown countdowns are shown ONLY after completion when no scan is running.
		if len(st.Cooldowns) > 0 {
			var cdParts []string
			for _, pair := range []struct{ key, label string }{
				{"quick", "Quick scan"},
				{"full", "Full scan"},
				{"signature_update", "Update"},
			} {
				raw, ok := st.Cooldowns[pair.key]
				if !ok || raw == "" {
					continue
				}
				ts, err := time.Parse(time.RFC3339, raw)
				if err != nil || !ts.After(now) {
					continue
				}
				rem := int(ts.Sub(now).Seconds())
				if rem > 0 {
					cdParts = append(cdParts, fmt.Sprintf("%s in %s", pair.label, formatDurationSec(rem)))
				}
			}
			if len(cdParts) > 0 {
				lines = append(lines, "Cooldown: "+strings.Join(cdParts, " | "))
			}
		}
	}
	if feedback != "" {
		lines = append(lines, fmt.Sprintf("Notice: %s", feedback))
	}
	if st.LastScan != nil {
		target := "This PC"
		if st.LastScan.Target != "" {
			target = st.LastScan.Target
		}
		lines = append(lines,
			"",
			"LAST SCAN RESULT",
			fmt.Sprintf("Type / Target:  %s (%s)", st.LastScan.ScanType, target),
			fmt.Sprintf("Outcome:        %s | Duration: %s", st.LastScan.Outcome, formatDurationSec(st.LastScan.DurationSec)),
		)
		if st.LastScan.ItemsKnown {
			lines = append(lines, fmt.Sprintf("Items Scanned:  %d", st.LastScan.ItemsScanned))
		}
		lines = append(lines,
			fmt.Sprintf("Threats Found:  %d", st.LastScan.ThreatsFound),
			fmt.Sprintf("Action Taken:   %s", st.LastScan.ActionTaken),
			fmt.Sprintf("Finished:       %s", FormatRelativeTime(st.LastScan.FinishedAt, now)),
		)
		maxDets := len(st.LastScan.Detections)
		if maxDets > 3 {
			maxDets = 3
		}
		for i := 0; i < maxDets; i++ {
			d := st.LastScan.Detections[i]
			p := d.ResourcePath
			if len(p) > 48 {
				p = "..." + p[len(p)-45:]
			}
			lines = append(lines, fmt.Sprintf("  - %s (%s) %s", d.ThreatName, d.ActionTaken, p))
		}
	}
	return lines
}

// FormatThreatsPageLines formats recent threat detections for the Detections tab.
func FormatThreatsPageLines(st ipc.SystemStatus) []string {
	lines := []string{
		"Recent Detections",
		"",
	}
	if len(st.Threats) == 0 {
		lines = append(lines,
			"No threats detected. Your device is clean.",
			"",
			"Security policies and exclusions are managed by your IT team.",
		)
		return lines
	}
	// F4: sort detections newest-first by parsed UTC timestamp.
	sorted := make([]ipc.ThreatDetection, 0, len(st.Threats))
	for _, d := range st.Threats {
		if ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(d.DetectedAt)); err == nil {
			d.DetectedAt = ts.UTC().Format(time.RFC3339)
			sorted = append(sorted, d)
		} else if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(d.DetectedAt)); err == nil {
			d.DetectedAt = ts.UTC().Format(time.RFC3339)
			sorted = append(sorted, d)
		}
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		ti, _ := time.Parse(time.RFC3339, sorted[i].DetectedAt)
		tj, _ := time.Parse(time.RFC3339, sorted[j].DetectedAt)
		return ti.After(tj)
	})
	maxShow := len(sorted)
	if maxShow > 8 {
		maxShow = 8
	}
	for i := 0; i < maxShow; i++ {
		d := sorted[i]
		sev := strings.TrimSpace(d.Severity)
		if sev == "" {
			sev = "Not reported"
		}
		act := strings.TrimSpace(d.ActionTaken)
		if act == "" {
			act = "Not reported"
		}
		path := d.ResourcePath
		if len(path) > 64 {
			path = "..." + path[len(path)-61:]
		}
		lines = append(lines, fmt.Sprintf("%d. %s [%s] | %s | %s", i+1, d.ThreatName, sev, act, d.DetectedAt))
		if path != "" {
			lines = append(lines, "   Path: "+path)
		}
	}
	lines = append(lines, "", "Threat remediation and exclusions are managed by your IT team.")
	return lines
}

// FormatThreatActionSentence converts the raw ActionTaken string from Defender
// into a plain-English sentence with the current state first.
// Returns a sentence like "Removed by Defender" or "Quarantined by Defender" or "Active - no action taken".
func FormatThreatActionSentence(actionTaken string) string {
	act := strings.TrimSpace(strings.ToLower(actionTaken))
	switch {
	case strings.Contains(act, "remove") || strings.Contains(act, "clean"):
		return "Removed by Defender"
	case strings.Contains(act, "quarantine"):
		return "Quarantined by Defender"
	case strings.Contains(act, "block"):
		return "Blocked by Defender"
	case strings.Contains(act, "allow"):
		return "Allowed - no action taken"
	case strings.Contains(act, "pending"):
		return "Pending - awaiting action"
	case strings.Contains(act, "detect") && !strings.Contains(act, "block") && !strings.Contains(act, "remove") && !strings.Contains(act, "quarantine"):
		return "Detected - no automatic action taken"
	default:
		return "State unknown"
	}
}

// FormatDetectionTimeLocal formats an RFC3339 timestamp into a short local time string
// that fits in the detail card, e.g. "Dec 18, 2026 2:30 PM".
func FormatDetectionTimeLocal(rfc3339 string) string {
	if strings.TrimSpace(rfc3339) == "" {
		return "Unknown time"
	}
	ts, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		ts, err = time.Parse(time.RFC3339Nano, rfc3339)
		if err != nil {
			return "Invalid time"
		}
	}
	local := ts.Local()
	return local.Format("Jan 2, 2006 3:04 PM")
}

// FormatHistoryPageLines formats the 30-day scan and signature update history for the History tab.
func FormatHistoryPageLines(st ipc.SystemStatus, now time.Time) []string {
	lines := []string{
		"Scans and Signature Updates (last 30 days)",
		"",
	}
	if len(st.History) == 0 {
		lines = append(lines, "No scans or signature updates recorded in the last 30 days.")
		return lines
	}
	maxShow := len(st.History)
	if maxShow > 13 {
		maxShow = 13
	}
	for i := 0; i < maxShow; i++ {
		ev := st.History[i]
		when := FormatRelativeTime(ev.Timestamp, now)
		lines = append(lines, fmt.Sprintf("%-10s  %s", when, ev.Summary))
	}
	return lines
}
