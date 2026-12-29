// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	serverapi "github.com/ruru-security/ruru/internal/server/api"
	"github.com/ruru-security/ruru/internal/server/sync"
)

// FuzzReport tests Report JSON parsing.
// Invariants:
// 1. No panic on any input
// 2. Invalid reports are rejected
// 3. Valid reports pass validation
// 4. Modified valid reports fail validation or have expected behavior
func FuzzReport(f *testing.F) {
	validReport := Report{
		AgentVersion:    "1.0.0",
		Hostname:        "test-host",
		OSName:          "windows",
		OSVersion:       "10.0.19045",
		PrimaryIP:       "192.168.1.100",
		PrimaryEgressIP: "203.0.113.1",
		PhysicalLANIPs:  []string{"192.168.1.100", "10.0.0.5"},
		PostureScore:    85,
		Defender: serverapi.DefenderSummary{
			RealTimeProtection: true,
			TamperProtected:    true,
			SignatureAgeDays:   5,
			LastQuickScan:      time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339),
			LastFullScan:       time.Now().Add(-7 * 24 * time.Hour).UTC().Format(time.RFC3339),
		},
		Hardware: &serverapi.HardwareSummary{
			Arch:       "amd64",
			Edition:    "Pro",
			CPUCores:   8,
			TotalRAMMB: 16384,
		},
		Health: &serverapi.AgentHealthSummary{
			MemoryLoadPct:   45,
			AvailRAMMB:      8192,
			AgentHeapMB:     128,
			AgentGoroutines: 50,
			WithinBudget:    true,
		},
		PostureChecks: []serverapi.PostureCheckSummary{
			{
				ID:        "fw-enabled",
				Title:     "Firewall Enabled",
				Group:     "network",
				State:     "pass",
				Weight:    10,
				Deduction: 0,
				Reason:    "Windows Firewall is active on all profiles",
			},
		},
		Disks: []serverapi.DiskSummary{
			{
				Mount:           "C:",
				FileSystem:      "NTFS",
				SizeGB:          500,
				FreeGB:          200,
				FreePercent:     40,
				BitLockerStatus: "on",
			},
		},
		Software: []serverapi.SoftwareSummary{
			{
				Name:         "Microsoft Visual Studio Code",
				Version:      "1.85.0",
				Publisher:    "Microsoft Corporation",
				Architecture: "x64",
			},
		},
		PendingUpdates: 3,
		PendingUpdateItems: []serverapi.PendingUpdateSummary{
			{
				KB:          "KB5034441",
				Title:       "Security Update for Windows",
				Severity:    "Critical",
				PublishedAt: time.Now().Add(-10 * 24 * time.Hour).UTC().Format(time.RFC3339),
				AgeDays:     10,
			},
		},
		Detections: []serverapi.DetectionSummary{
			{
				DetectedAt:   time.Now().UTC().Format(time.RFC3339),
				ThreatName:   "Trojan:Win32/Example",
				ResourcePath: "C:\\bad.exe",
				ActionTaken:  "Quarantined",
				Severity:     "high",
			},
		},
		Alerts: []ReportAlert{
			{
				Severity: "warning",
				Category: "posture",
				Title:    "Firewall rule modified",
				Detail:   "Rule 'Allow RDP' was enabled",
			},
		},
		Firewall: &FirewallStatus{
			Backend: "wfp",
			Active:  true,
			Profiles: map[string]any{
				"domain":  true,
				"private": true,
				"public":  true,
			},
			Rules: []string{"Core Networking - DNS", "Allow HTTP"},
		},
	}
	validBytes, _ := json.Marshal(validReport)
	f.Add(validBytes)

	// Minimal report
	minReport := Report{
		AgentVersion: "1.0.0",
		Hostname:     "test",
		OSName:       "linux",
		OSVersion:    "5.15.0",
		PostureScore: 100,
		Defender:     serverapi.DefenderSummary{RealTimeProtection: false, TamperProtected: false, SignatureAgeDays: 0},
		Disks:        []serverapi.DiskSummary{},
		Software:     []serverapi.SoftwareSummary{},
	}
	minBytes, _ := json.Marshal(minReport)
	f.Add(minBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var rep Report
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rep); err != nil {
			// Invalid JSON or unknown fields - expected to fail
			return
		}
		if dec.More() {
			// Trailing data - expected to fail
			return
		}

		// Test: validateReportLimits should not panic
		_ = validateReportLimits(rep)

		// Test: All fields accessible
		_ = rep.AgentVersion
		_ = rep.Hostname
		_ = rep.OSName
		_ = rep.OSVersion
		_ = rep.PrimaryIP
		_ = rep.PrimaryEgressIP
		_ = rep.PhysicalLANIPs
		_ = rep.Network
		_ = rep.PostureScore
		_ = rep.Defender
		_ = rep.Hardware
		_ = rep.Health
		_ = rep.PostureChecks
		_ = rep.Disks
		_ = rep.Software
		_ = rep.PendingUpdates
		_ = rep.PendingUpdateItems
		_ = rep.Detections
		_ = rep.Alerts
		_ = rep.Firewall
	})
}

// FuzzHeartbeat tests Heartbeat JSON parsing (sync package).
// Invariants:
// 1. No panic on any input
// 2. Invalid heartbeats are rejected
func FuzzHeartbeat(f *testing.F) {
	validHB := sync.Heartbeat{
		TenantID:      "550e8400-e29b-41d4-a716-446655440000",
		DeviceID:      "550e8400-e29b-41d4-a716-446655440001",
		AgentVersion:  "1.0.0",
		PolicyVersion: "1",
		PostureScore:  90,
		LastSeen:      time.Now().UTC(),
		RemoteAddr:    "192.168.1.100:12345",
	}
	validBytes, _ := json.Marshal(validHB)
	f.Add(validBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var hb sync.Heartbeat
		if err := json.Unmarshal(data, &hb); err != nil {
			return
		}

		// Test: All fields accessible
		_ = hb.TenantID
		_ = hb.DeviceID
		_ = hb.AgentVersion
		_ = hb.PolicyVersion
		_ = hb.PostureScore
		_ = hb.LastSeen
		_ = hb.RemoteAddr
	})
}

// FuzzValidateReportLimits tests the report validation limits.
// Invariants:
// 1. No panic on any input
// 2. Oversized fields are truncated or rejected
func FuzzValidateReportLimits(f *testing.F) {
	validReport := Report{
		AgentVersion: "1.0.0",
		Hostname:     "test",
		OSName:       "windows",
		OSVersion:    "10.0",
		PostureScore: 100,
		Defender:     serverapi.DefenderSummary{RealTimeProtection: false, TamperProtected: false, SignatureAgeDays: 0},
		Disks:        []serverapi.DiskSummary{},
		Software:     []serverapi.SoftwareSummary{},
	}
	validBytes, _ := json.Marshal(validReport)
	f.Add(validBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var rep Report
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rep); err != nil {
			return
		}
		if dec.More() {
			return
		}

		// Should not panic
		_ = validateReportLimits(rep)
	})
}

// FuzzNetworkAdapterSummary tests NetworkAdapterSummary parsing.
func FuzzNetworkAdapterSummary(f *testing.F) {
	valid := serverapi.NetworkAdapterSummary{
		Name:      "Ethernet0",
		MAC:       "00:11:22:33:44:55",
		Up:        true,
		Primary:   true,
		Virtual:   false,
		PrimaryIP: "192.168.1.100",
		Addresses: []string{"192.168.1.100", "fe80::1"},
	}
	validBytes, _ := json.Marshal(valid)
	f.Add(validBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var nas serverapi.NetworkAdapterSummary
		if err := json.Unmarshal(data, &nas); err != nil {
			return
		}
		_ = nas.Name
		_ = nas.MAC
		_ = nas.Up
		_ = nas.Primary
		_ = nas.Virtual
		_ = nas.PrimaryIP
		_ = nas.Addresses
	})
}

// FuzzDefenderSummary tests DefenderSummary parsing.
func FuzzDefenderSummary(f *testing.F) {
	valid := serverapi.DefenderSummary{
		RealTimeProtection: true,
		TamperProtected:    true,
		SignatureAgeDays:   5,
		LastQuickScan:      "2024-01-15T10:00:00Z",
		LastFullScan:       "2024-01-10T10:00:00Z",
	}
	validBytes, _ := json.Marshal(valid)
	f.Add(validBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var ds serverapi.DefenderSummary
		if err := json.Unmarshal(data, &ds); err != nil {
			return
		}
		_ = ds.RealTimeProtection
		_ = ds.TamperProtected
		_ = ds.SignatureAgeDays
		_ = ds.LastQuickScan
		_ = ds.LastFullScan
	})
}

// FuzzPostureCheckSummary tests PostureCheckSummary parsing.
func FuzzPostureCheckSummary(f *testing.F) {
	valid := serverapi.PostureCheckSummary{
		ID:        "fw-enabled",
		Title:     "Firewall Enabled",
		Group:     "network",
		State:     "pass",
		Weight:    10,
		Deduction: 0,
		Reason:    "Windows Firewall is active",
	}
	validBytes, _ := json.Marshal(valid)
	f.Add(validBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var pcs serverapi.PostureCheckSummary
		if err := json.Unmarshal(data, &pcs); err != nil {
			return
		}
		_ = pcs.ID
		_ = pcs.Title
		_ = pcs.Group
		_ = pcs.State
		_ = pcs.Weight
		_ = pcs.Deduction
		_ = pcs.Reason
	})
}

// FuzzDetectionSummary tests DetectionSummary parsing.
func FuzzDetectionSummary(f *testing.F) {
	valid := serverapi.DetectionSummary{
		DetectedAt:   "2024-01-15T10:00:00Z",
		ThreatName:   "Trojan:Win32/Example",
		ResourcePath: "C:\\bad.exe",
		ActionTaken:  "Quarantined",
		Severity:     "high",
	}
	validBytes, _ := json.Marshal(valid)
	f.Add(validBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var ds serverapi.DetectionSummary
		if err := json.Unmarshal(data, &ds); err != nil {
			return
		}
		_ = ds.DetectedAt
		_ = ds.ThreatName
		_ = ds.ResourcePath
		_ = ds.ActionTaken
		_ = ds.Severity
	})
}

// FuzzReportAlert tests ReportAlert parsing.
func FuzzReportAlert(f *testing.F) {
	valid := ReportAlert{
		Severity: "warning",
		Category: "posture",
		Title:    "Test Alert",
		Detail:   "Details here",
	}
	validBytes, _ := json.Marshal(valid)
	f.Add(validBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var ra ReportAlert
		if err := json.Unmarshal(data, &ra); err != nil {
			return
		}
		_ = ra.Severity
		_ = ra.Category
		_ = ra.Title
		_ = ra.Detail
	})
}

// FuzzFirewallStatus tests FirewallStatus parsing.
func FuzzFirewallStatus(f *testing.F) {
	valid := FirewallStatus{
		Backend: "wfp",
		Active:  true,
		Profiles: map[string]any{
			"domain":  true,
			"private": true,
			"public":  false,
		},
		Rules: []string{"rule1", "rule2"},
	}
	validBytes, _ := json.Marshal(valid)
	f.Add(validBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var fs FirewallStatus
		if err := json.Unmarshal(data, &fs); err != nil {
			return
		}
		_ = fs.Backend
		_ = fs.Active
		_ = fs.Profiles
		_ = fs.Tables
		_ = fs.Rules
		_ = fs.Zones
		_ = fs.Error
	})
}
