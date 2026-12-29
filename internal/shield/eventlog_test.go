// SPDX-License-Identifier: AGPL-3.0-only
package shield

import (
	"testing"
)

func TestParseDefenderOperationalEventsAndSnapshot(t *testing.T) {
	xml1117 := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
		<System>
			<EventID>1117</EventID>
			<TimeCreated SystemTime="2026-12-02T07:10:05.1234567Z"/>
		</System>
		<EventData>
			<Data Name="Threat Name">Virus:DOS/EICAR_Test_File</Data>
			<Data Name="Severity Name">Severe</Data>
			<Data Name="Path">file:_C:\Users\Sam\Downloads\eicar.com</Data>
			<Data Name="Action Name">Quarantine</Data>
		</EventData>
	</Event>`

	xml1116 := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
		<System>
			<EventID>1116</EventID>
			<TimeCreated SystemTime="2026-12-02T07:10:04.0000000Z"/>
		</System>
		<EventData>
			<Data Name="Threat Name">Virus:DOS/EICAR_Test_File</Data>
			<Data Name="Severity Name">Severe</Data>
			<Data Name="Path">file:_C:\Users\Sam\Downloads\eicar.com</Data>
		</EventData>
	</Event>`

	xml1001 := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
		<System>
			<EventID>1001</EventID>
			<TimeCreated SystemTime="2026-12-02T07:05:00Z"/>
		</System>
		<EventData>
			<Data Name="Scan Parameters">Quick Scan</Data>
			<Data Name="Scan Time">0:01:24</Data>
		</EventData>
	</Event>`

	xml2000 := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
		<System>
			<EventID>2000</EventID>
			<TimeCreated SystemTime="2026-12-02T06:00:00Z"/>
		</System>
		<EventData>
			<Data Name="Current security intelligence Version">1.421.105.0</Data>
		</EventData>
	</Event>`

	var parsed []ParsedDefenderEvent
	for _, raw := range []string{xml1117, xml1116, xml1001, xml2000} {
		ev, err := ParseDefenderEventXML(raw)
		if err != nil {
			t.Fatalf("ParseDefenderEventXML: %v", err)
		}
		parsed = append(parsed, ev)
	}

	snap := BuildDefenderLogSnapshot(parsed)
	if snap.RestartRequired {
		t.Fatal("expected RestartRequired=false for clean quarantine")
	}
	if len(snap.Detections) != 1 {
		t.Fatalf("expected 1 deduplicated detection, got %d", len(snap.Detections))
	}
	d := snap.Detections[0]
	if d.ThreatName != "Virus:DOS/EICAR_Test_File" || d.ActionTaken != "Quarantine" || d.Severity != "Severe" {
		t.Fatalf("unexpected detection: %+v", d)
	}
	if len(snap.History) != 2 {
		t.Fatalf("expected 2 history entries (1001, 2000), got %d", len(snap.History))
	}
	if snap.History[0].EventID != 1001 || snap.History[0].DurationSec != 84 {
		t.Fatalf("unexpected scan history entry: %+v", snap.History[0])
	}
	if snap.History[1].EventID != 2000 || snap.History[1].Kind != "signature_update" {
		t.Fatalf("unexpected signature history entry: %+v", snap.History[1])
	}

	// F1 & F4: missing severity/action stays empty (never invented), invalid timestamp dropped, sorted newest UTC first.
	missingFieldsXML := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
		<System><EventID>1116</EventID><TimeCreated SystemTime="2026-12-02T09:00:00+02:00"/></System>
		<EventData><Data Name="Threat Name">Trojan:Win32/Test</Data></EventData>
	</Event>`
	badTimeXML := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
		<System><EventID>1116</EventID><TimeCreated SystemTime="not-a-date"/></System>
		<EventData><Data Name="Threat Name">BadTime</Data></EventData>
	</Event>`
	evMissing, _ := ParseDefenderEventXML(missingFieldsXML)
	evBad, _ := ParseDefenderEventXML(badTimeXML)
	snap2 := BuildDefenderLogSnapshot([]ParsedDefenderEvent{evBad, evMissing})
	if len(snap2.Detections) != 1 {
		t.Fatalf("expected invalid timestamp dropped and 1 valid detection, got %d", len(snap2.Detections))
	}
	if snap2.Detections[0].Severity != "" || snap2.Detections[0].ActionTaken != "" {
		t.Fatalf("F1 violation: expected empty severity/action when omitted, got %+v", snap2.Detections[0])
	}
	if snap2.Detections[0].DetectedAt != "2026-12-02T07:00:00Z" {
		t.Fatalf("F4 violation: expected UTC normalized timestamp 2026-12-02T07:00:00Z, got %q", snap2.Detections[0].DetectedAt)
	}
}
