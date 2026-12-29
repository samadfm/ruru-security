// SPDX-License-Identifier: AGPL-3.0-only
package shield

import (
	"encoding/xml"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/ipc"
)

const (
	// DefenderOperationalChannel is the Windows Event Log channel for Microsoft Defender.
	DefenderOperationalChannel = "Microsoft-Windows-Windows Defender/Operational"

	// MaxDefenderDetections bounds the number of threat detections retained from logs.
	MaxDefenderDetections = 50
	// MaxDefenderHistory bounds the number of 30-day scan/update history events retained.
	MaxDefenderHistory = 100
)

// DefenderLogSnapshot holds parsed detections, 30-day scan/update history, and
// whether Defender reported that a restart is required to complete remediation.
type DefenderLogSnapshot struct {
	Detections      []ipc.ThreatDetection
	History         []ipc.HistoryEvent
	RestartRequired bool
}

// RawEventXML models the standard Windows Event Log XML schema returned by EvtRender.
type rawEventXML struct {
	XMLName xml.Name `xml:"Event"`
	System  struct {
		EventID     uint32 `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

// ParsedDefenderEvent is a single normalized event from the Defender Operational log.
type ParsedDefenderEvent struct {
	EventID   uint32
	Timestamp string
	Fields    map[string]string
}

// ParseDefenderEventXML parses a single EvtRenderEventXml document from
// Microsoft-Windows-Windows Defender/Operational.
func ParseDefenderEventXML(xmlText string) (ParsedDefenderEvent, error) {
	var ev rawEventXML
	if err := xml.Unmarshal([]byte(xmlText), &ev); err != nil {
		return ParsedDefenderEvent{}, err
	}
	ts := normalizeEventTime(ev.System.TimeCreated.SystemTime)
	fields := make(map[string]string, len(ev.EventData.Data))
	for _, d := range ev.EventData.Data {
		name := strings.TrimSpace(d.Name)
		if name == "" {
			continue
		}
		fields[name] = sanitizeEventText(d.Value, 512)
	}
	return ParsedDefenderEvent{
		EventID:   ev.System.EventID,
		Timestamp: ts,
		Fields:    fields,
	}, nil
}

// BuildDefenderLogSnapshot turns a reverse-chronological slice of parsed Defender
// Operational events (1000, 1001, 1002, 1116, 1117, 2000, 2001) into sanitized
// Detections, History, and RestartRequired state.
func BuildDefenderLogSnapshot(events []ParsedDefenderEvent) DefenderLogSnapshot {
	var snap DefenderLogSnapshot
	seenDet := make(map[string]int) // dedupe key -> index in snap.Detections

	for _, ev := range events {
		switch ev.EventID {
		case 1116, 1117:
			// F4: require valid RFC3339 timestamp normalized to UTC; drop unparseable rows.
			detTime, ok := parseEventTimeUTC(ev.Timestamp)
			if !ok {
				continue
			}
			normTS := detTime.Format(time.RFC3339)

			name := firstNonEmpty(ev.Fields["Threat Name"], ev.Fields["Name"])
			name = sanitizeEventText(name, 160)
			if name == "" {
				continue
			}
			path := sanitizeEventText(firstNonEmpty(ev.Fields["Path"], ev.Fields["Resources"]), 512)
			// F1: never invent Severity or ActionTaken when Defender did not report them.
			sev := sanitizeEventText(firstNonEmpty(ev.Fields["Severity Name"], ev.Fields["Severity"]), 32)
			action := sanitizeEventText(firstNonEmpty(ev.Fields["Action Name"], ev.Fields["Action"]), 96)

			// Check if Defender indicates reboot is required to complete remediation.
			lowerAct := strings.ToLower(action + " " + ev.Fields["Additional Actions String"] + " " + ev.Fields["Error Description"])
			if strings.Contains(lowerAct, "reboot") || strings.Contains(lowerAct, "restart") {
				snap.RestartRequired = true
			}

			key := strings.ToLower(name + "|" + path)
			if idx, ok := seenDet[key]; ok {
				// Merge 1117 remediation action or severity onto existing 1116 detection.
				if action != "" && snap.Detections[idx].ActionTaken == "" {
					snap.Detections[idx].ActionTaken = action
				}
				if sev != "" && snap.Detections[idx].Severity == "" {
					snap.Detections[idx].Severity = sev
				}
				continue
			}
			if len(snap.Detections) < MaxDefenderDetections {
				seenDet[key] = len(snap.Detections)
				snap.Detections = append(snap.Detections, ipc.ThreatDetection{
					DetectedAt:   normTS,
					ThreatName:   name,
					ResourcePath: path,
					ActionTaken:  action,
					Severity:     sev,
				})
			}

		case 1000:
			if len(snap.History) < MaxDefenderHistory {
				scanType := normalizeScanTypeLabel(firstNonEmpty(ev.Fields["Scan Parameters"], ev.Fields["Scan Type"]))
				snap.History = append(snap.History, ipc.HistoryEvent{
					Timestamp: ev.Timestamp,
					EventID:   1000,
					Kind:      "scan",
					ScanType:  scanType,
					Outcome:   "started",
					Summary:   fmt.Sprintf("%s scan started", scanType),
				})
			}
		case 1001:
			if len(snap.History) < MaxDefenderHistory {
				scanType := normalizeScanTypeLabel(firstNonEmpty(ev.Fields["Scan Parameters"], ev.Fields["Scan Type"]))
				durSec := parseDefenderDurationSec(ev.Fields["Scan Time"])
				summary := fmt.Sprintf("%s scan completed", scanType)
				if durSec > 0 {
					summary = fmt.Sprintf("%s scan completed (%s)", scanType, formatShortDuration(durSec))
				}
				snap.History = append(snap.History, ipc.HistoryEvent{
					Timestamp:   ev.Timestamp,
					EventID:     1001,
					Kind:        "scan",
					ScanType:    scanType,
					Outcome:     "completed",
					DurationSec: durSec,
					Summary:     summary,
				})
			}
		case 1002:
			if len(snap.History) < MaxDefenderHistory {
				scanType := normalizeScanTypeLabel(firstNonEmpty(ev.Fields["Scan Parameters"], ev.Fields["Scan Type"]))
				snap.History = append(snap.History, ipc.HistoryEvent{
					Timestamp: ev.Timestamp,
					EventID:   1002,
					Kind:      "scan",
					ScanType:  scanType,
					Outcome:   "stopped",
					Summary:   fmt.Sprintf("%s scan stopped before completion", scanType),
				})
			}
		case 2000:
			if len(snap.History) < MaxDefenderHistory {
				ver := sanitizeEventText(firstNonEmpty(
					ev.Fields["Current security intelligence Version"],
					ev.Fields["Current signature version"],
				), 64)
				summary := "Security intelligence updated"
				if ver != "" {
					summary = fmt.Sprintf("Signatures updated to %s", ver)
				}
				snap.History = append(snap.History, ipc.HistoryEvent{
					Timestamp: ev.Timestamp,
					EventID:   2000,
					Kind:      "signature_update",
					Outcome:   "updated",
					Summary:   summary,
				})
			}
		case 2001:
			if len(snap.History) < MaxDefenderHistory {
				snap.History = append(snap.History, ipc.HistoryEvent{
					Timestamp: ev.Timestamp,
					EventID:   2001,
					Kind:      "signature_update",
					Outcome:   "failed",
					Summary:   "Signature update failed",
				})
			}
		}
	}
	// F4: sort detections newest first by parsed UTC timestamp.
	sort.SliceStable(snap.Detections, func(i, j int) bool {
		ti, _ := parseEventTimeUTC(snap.Detections[i].DetectedAt)
		tj, _ := parseEventTimeUTC(snap.Detections[j].DetectedAt)
		return ti.After(tj)
	})
	return snap
}

func parseEventTimeUTC(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.9999999Z"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func normalizeEventTime(raw string) string {
	if t, ok := parseEventTimeUTC(raw); ok {
		return t.Format(time.RFC3339)
	}
	return ""
}

func sanitizeEventText(s string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.TrimSpace(s) {
		if r < 0x20 || r == 0x7f {
			if r == '\t' || r == '\n' || r == '\r' {
				b.WriteByte(' ')
			}
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	runes := []rune(out)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func normalizeScanTypeLabel(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(lower, "quick"):
		return "Quick"
	case strings.Contains(lower, "full"):
		return "Full"
	case strings.Contains(lower, "custom"):
		return "Custom"
	default:
		if raw == "" {
			return "Defender"
		}
		return sanitizeEventText(raw, 32)
	}
}

// parseDefenderDurationSec parses Defender's "H:MM:SS" or "MM:SS" Scan Time field.
func parseDefenderDurationSec(raw string) int {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) == 3 {
		h, e1 := strconv.Atoi(parts[0])
		m, e2 := strconv.Atoi(parts[1])
		s, e3 := strconv.Atoi(parts[2])
		if e1 == nil && e2 == nil && e3 == nil && h >= 0 && m >= 0 && s >= 0 {
			return h*3600 + m*60 + s
		}
	} else if len(parts) == 2 {
		m, e1 := strconv.Atoi(parts[0])
		s, e2 := strconv.Atoi(parts[1])
		if e1 == nil && e2 == nil && m >= 0 && s >= 0 {
			return m*60 + s
		}
	}
	return 0
}

func formatShortDuration(sec int) string {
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
	return fmt.Sprintf("%dh %02dm", h, m)
}
