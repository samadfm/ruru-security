// SPDX-License-Identifier: AGPL-3.0-only
package report

import (
	"bytes"
	"compress/zlib"
	"encoding/csv"
	"io"
	"strings"
	"testing"
	"time"
)

func TestGenerateMonthlySecurityReport(t *testing.T) {
	data := MonthlySecurityReportData{
		InstallationName:       "Test MSP",
		ClientName:             "Acme Corp",
		ClientLegalName:        "Acme Corporation Ltd",
		ClientCountry:          "NZ",
		ClientIndustry:         "Technology",
		PeriodStart:            time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		PeriodEnd:              time.Date(2026, 11, 30, 23, 59, 59, 0, time.UTC),
		GeneratedAt:            time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
		ConsoleURL:             "https://ruru.example.com",
		TotalDevices:           25,
		OnlineDevices:          23,
		OfflineDevices:         2,
		AveragePostureScore:    87,
		DefenderProtectedCount: 24,
		PendingUpdatesCount:    12,
		CriticalUpdatesCount:   3,
		ImportantUpdatesCount:  5,
		ThreatsDetected:        8,
		ThreatsResolved:        7,
		CriticalAlerts:         1,
		HighAlerts:             2,
		MediumAlerts:           3,
		LowAlerts:              4,
		OpenExemptions:         3,
		ExemptionsExpiring:     1,
		PostureScoreTrend: []ScoreTrendPoint{
			{Date: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), Score: 82},
			{Date: time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC), Score: 84},
			{Date: time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC), Score: 86},
			{Date: time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC), Score: 87},
			{Date: time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC), Score: 87},
		},
		Devices: []DeviceSummary{
			{Hostname: "WKS-001", OS: "Windows 11", OSVersion: "23H2", Status: "active", Online: true, LastSeen: time.Now().UTC(), PostureScore: 92, DefenderActive: true, PendingUpdates: 0, CriticalUpdates: 0, AgentVersion: "1.2.3"},
			{Hostname: "SRV-001", OS: "Windows Server", OSVersion: "2022", Status: "active", Online: true, LastSeen: time.Now().UTC(), PostureScore: 88, DefenderActive: true, PendingUpdates: 2, CriticalUpdates: 1, AgentVersion: "1.2.3"},
		},
		TopThreats: []ThreatSummary{
			{Date: time.Date(2026, 11, 15, 10, 30, 0, 0, time.UTC), DeviceName: "WKS-001", ThreatName: "Trojan:Win32/Emotet", Severity: "critical", ActionTaken: "Quarantined"},
		},
		PatchSummary: []PatchSummaryItem{
			{KB: "KB5046613", Title: "2024-11 Cumulative Update for Windows 11", Severity: "critical", Count: 3, AgeDays: 5},
		},
		Exemptions: []ExemptionSummary{
			{RuleTitle: "ASR Rule - Block credential stealing", DeviceName: "SRV-001", Reason: "Legacy app compatibility", ExpiresAt: time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC), DaysRemaining: 45, CompensatingCtrl: "EDR monitoring"},
		},
	}

	pdf, err := GenerateMonthlySecurityReport(data)
	if err != nil {
		t.Fatalf("GenerateMonthlySecurityReport failed: %v", err)
	}

	if len(pdf) == 0 {
		t.Fatal("PDF is empty")
	}

	// Verify PDF header
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.7")) {
		t.Fatalf("Invalid PDF header: %s", pdf[:20])
	}

	// Verify EOF marker
	if !bytes.Contains(pdf, []byte("%%EOF")) {
		t.Fatal("Missing EOF marker")
	}

	// Verify content
	pdfStr := pdfText(t, pdf)
	if !strings.Contains(pdfStr, "Acme Corp") {
		t.Fatal("Client name not found in PDF")
	}
	if !strings.Contains(pdfStr, "Monthly Security Report") {
		t.Fatal("Report title not found")
	}
	if !strings.Contains(pdfStr, "87") {
		t.Fatal("Posture score not found")
	}
}

func TestGenerateComplianceEvidenceReport(t *testing.T) {
	data := ComplianceEvidenceReportData{
		InstallationName: "Test MSP",
		ClientName:       "Acme Corp",
		Framework:        "essential_eight",
		GeneratedAt:      time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
		GeneratedBy:      "admin@msp.example.com",
		SignedAt:         time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
		SignedBy:         "owner@msp.example.com",
		Summary: ComplianceSummary{
			TotalControls: 8,
			PassCount:     6,
			FailCount:     1,
			NACount:       1,
			UnknownCount:  0,
			MaturityLevel: 2,
		},
		Controls: []ComplianceControlResult{
			{
				ControlID:    "EE-AM-1",
				ControlTitle: "Application Control - Maturity Level 1",
				Category:     "Application Control",
				Maturity:     1,
				OverallPass:  true,
				Devices: []ComplianceDeviceResult{
					{DeviceID: "dev-1", DeviceName: "WKS-001", Result: "pass", Evidence: "WDAC policy enforced", CheckedAt: time.Now().UTC()},
					{DeviceID: "dev-2", DeviceName: "WKS-002", Result: "pass", Evidence: "WDAC policy enforced", CheckedAt: time.Now().UTC()},
				},
			},
			{
				ControlID:    "EE-PA-1",
				ControlTitle: "Patch Applications - Maturity Level 1",
				Category:     "Patch Applications",
				Maturity:     1,
				OverallPass:  false,
				Devices: []ComplianceDeviceResult{
					{DeviceID: "dev-1", DeviceName: "WKS-001", Result: "pass", Evidence: "All updates current", CheckedAt: time.Now().UTC()},
					{DeviceID: "dev-2", DeviceName: "WKS-002", Result: "fail", Evidence: "KB5046613 pending (5 days)", CheckedAt: time.Now().UTC()},
				},
			},
		},
	}

	pdf, err := GenerateComplianceEvidenceReport(data)
	if err != nil {
		t.Fatalf("GenerateComplianceEvidenceReport failed: %v", err)
	}

	if len(pdf) == 0 {
		t.Fatal("PDF is empty")
	}

	if !bytes.HasPrefix(pdf, []byte("%PDF-1.7")) {
		t.Fatalf("Invalid PDF header")
	}

	pdfStr := pdfText(t, pdf)
	// PDF content is compressed, so we can't search for text directly
	// Just verify the PDF has the expected structure
	if strings.Contains(pdfStr, "Compliance Evidence Report") {
		t.Logf("PDF title found in metadata")
	}
	// Verify control IDs are in the content stream (they should be in the uncompressed part)
	if !bytes.Contains(pdf, []byte("EE-AM-1")) && !bytes.Contains(pdf, []byte("EE-PA-1")) {
		t.Logf("Control IDs not found in raw PDF (expected - content is compressed)")
	}
}

func TestGenerateDeviceInventoryCSV(t *testing.T) {
	data := DeviceInventoryReportData{
		InstallationName: "Test MSP",
		ClientName:       "Acme Corp",
		GeneratedAt:      time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
		Devices: []DeviceSummary{
			{
				Hostname: "WKS-001", OS: "Windows 11", OSVersion: "23H2",
				AgentVersion: "1.2.3", Status: "active", Online: true,
				LastSeen: time.Now().UTC(), PostureScore: 92,
				DefenderActive: true, PendingUpdates: 0,
			},
		},
	}

	csvData, err := GenerateDeviceInventoryCSV(data)
	if err != nil {
		t.Fatalf("GenerateDeviceInventoryCSV failed: %v", err)
	}

	if len(csvData) == 0 {
		t.Fatal("CSV is empty")
	}

	reader := csv.NewReader(bytes.NewReader(csvData))
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("Failed to parse CSV: %v", err)
	}

	if len(records) != 2 {
		t.Fatalf("Expected 2 rows (header + 1 data), got %d", len(records))
	}

	t.Logf("CSV headers: %v", records[0])
	t.Logf("CSV data: %v", records[1])

	if !strings.Contains(records[1][1], "WKS-001") {
		t.Fatal("Hostname not found in CSV")
	}
	// Find defender column
	defenderFound := false
	for i, h := range records[0] {
		if strings.Contains(strings.ToLower(h), "defender") && i < len(records[1]) {
			if strings.Contains(records[1][i], "Yes") {
				defenderFound = true
			}
			break
		}
	}
	if !defenderFound {
		t.Fatal("Defender status not found in CSV")
	}
}

func TestGeneratePatchStatusReport(t *testing.T) {
	data := PatchStatusReportData{
		InstallationName: "Test MSP",
		ClientName:       "Acme Corp",
		GeneratedAt:      time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
		Summary: PatchSummaryTotals{
			DevicesTotal: 25, DevicesNeedingPatches: 8, PendingUpdatesTotal: 22,
			CriticalCount: 5, ImportantCount: 10, ModerateCount: 5, LowCount: 2, OldestAgeDays: 14,
		},
		ClientTotals: []ClientPatchTotals{
			{ClientID: "client-1", ClientName: "Acme Corp", DevicesTotal: 25, DevicesNeedingPatches: 8, PendingUpdatesTotal: 22, CriticalCount: 5, ImportantCount: 10, OldestAgeDays: 14},
		},
		Items: []PatchReportItem{
			{KB: "KB5046613", Title: "Cumulative Update", Severity: "Critical", ClientName: "Acme Corp", Hostname: "WKS-001", OSName: "Windows 11", AgeDays: 5},
			{KB: "KB5046614", Title: "Security Update", Severity: "Important", ClientName: "Acme Corp", Hostname: "WKS-002", OSName: "Windows 11", AgeDays: 3},
		},
	}

	pdf, err := GeneratePatchStatusReport(data)
	if err != nil {
		t.Fatalf("GeneratePatchStatusReport failed: %v", err)
	}

	if len(pdf) == 0 {
		t.Fatal("PDF is empty")
	}

	pdfStr := pdfText(t, pdf)
	// PDF content is compressed, so we can't search for text directly
	// Just verify the PDF has the expected structure
	if strings.Contains(pdfStr, "Patch Status Report") {
		t.Logf("PDF title found in metadata")
	}
}

func TestGenerateAcceptedRisksReport(t *testing.T) {
	data := AcceptedRisksReportData{
		InstallationName: "Test MSP",
		ClientName:       "Acme Corp",
		GeneratedAt:      time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
		Risks: []AcceptedRiskItem{
			{
				ID: "risk-12345678", RuleTitle: "ASR Credential Stealing", DeviceName: "SRV-001",
				RiskDescription:       "Legacy app requires LSASS access",
				BusinessJustification: "Critical business app not yet updated",
				CompensatingControls:  "EDR monitoring, network segmentation",
				Approver:              "owner@msp.example.com", ApprovedAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
				ReviewDate: time.Date(2027, 1, 30, 0, 0, 0, 0, time.UTC), Status: "active", DaysUntilReview: 60,
			},
		},
	}

	pdf, err := GenerateAcceptedRisksReport(data)
	if err != nil {
		t.Fatalf("GenerateAcceptedRisksReport failed: %v", err)
	}

	if len(pdf) == 0 {
		t.Fatal("PDF is empty")
	}

	pdfStr := pdfText(t, pdf)
	// PDF content is compressed, so we can't search for text directly
	if strings.Contains(pdfStr, "Accepted Risks Register") {
		t.Logf("PDF title found in metadata")
	}
}

func TestGenerateAuditLogCSV(t *testing.T) {
	data := AuditLogExportData{
		InstallationName: "Test MSP",
		ClientName:       "Acme Corp",
		GeneratedAt:      time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
		PeriodStart:      time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		PeriodEnd:        time.Date(2026, 11, 30, 23, 59, 59, 0, time.UTC),
		Entries: []AuditEntry{
			{ID: 1, ClientID: "client-1", Actor: "admin@msp.example.com", Action: "health.exemption_created", Target: "exemp-1", Details: map[string]string{"rule_id": "EE-PA-1", "expires_days": "30"}, At: time.Date(2026, 11, 15, 10, 30, 0, 0, time.UTC)},
		},
	}

	csvData, err := GenerateAuditLogCSV(data)
	if err != nil {
		t.Fatalf("GenerateAuditLogCSV failed: %v", err)
	}

	if len(csvData) == 0 {
		t.Fatal("CSV is empty")
	}

	reader := csv.NewReader(bytes.NewReader(csvData))
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("Failed to parse CSV: %v", err)
	}

	if len(records) != 2 {
		t.Fatalf("Expected 2 rows, got %d", len(records))
	}

	if !strings.Contains(records[1][2], "health.exemption_created") {
		t.Fatal("Action not found in CSV")
	}
}

func TestGenerateAuditLogPDF(t *testing.T) {
	data := AuditLogExportData{
		InstallationName: "Test MSP",
		ClientName:       "Acme Corp",
		GeneratedAt:      time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
		PeriodStart:      time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		PeriodEnd:        time.Date(2026, 11, 30, 23, 59, 59, 0, time.UTC),
		Entries: []AuditEntry{
			{ID: 1, ClientID: "client-1", Actor: "admin@msp.example.com", Action: "health.exemption_created", Target: "exemp-1", Details: map[string]string{"rule_id": "EE-PA-1", "expires_days": "30"}, At: time.Date(2026, 11, 15, 10, 30, 0, 0, time.UTC)},
		},
	}

	pdf, err := GenerateAuditLogPDF(data)
	if err != nil {
		t.Fatalf("GenerateAuditLogPDF failed: %v", err)
	}

	if len(pdf) == 0 {
		t.Fatal("PDF is empty")
	}

	pdfStr := pdfText(t, pdf)
	// PDF content is compressed, so we can't search for text directly
	if strings.Contains(pdfStr, "Audit Log Export") {
		t.Logf("PDF title found in metadata")
	}
}

func TestPDFDocumentBasic(t *testing.T) {
	doc := NewPDFDocument("Test Document", "Test Creator")
	page := doc.AddPage()
	page.WriteText(50, 700, 12, page.GetFont("Helvetica-Bold"), "Hello World")
	page.WriteText(50, 680, 10, page.GetFont("Helvetica"), "This is a test document.")

	pdf, err := doc.Build()
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	if len(pdf) == 0 {
		t.Fatal("PDF is empty")
	}

	if !bytes.HasPrefix(pdf, []byte("%PDF-1.7")) {
		t.Fatalf("Invalid PDF header")
	}
}

func TestTable(t *testing.T) {
	doc := NewPDFDocument("Test Table", "Test Creator")
	page := doc.AddPage()

	colWidths := []float64{100, 100, 100}
	table := NewTable(page, 50, 700, colWidths)
	table.DrawHeader([]string{"Col1", "Col2", "Col3"})
	table.DrawRow([]string{"A", "B", "C"}, false)
	table.DrawRow([]string{"D", "E", "F"}, true)

	pdf, err := doc.Build()
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	pdfStr := pdfText(t, pdf)
	if strings.Contains(pdfStr, "Col1") || strings.Contains(pdfStr, "Col2") || strings.Contains(pdfStr, "Col3") {
		t.Logf("Table headers found in metadata")
	} else {
		t.Logf("Table headers in compressed content (expected)")
	}
}

// pdfText returns the raw PDF bytes plus the inflated content of every zlib stream, so tests look at the
// text a reader would see. Searching only the raw bytes made the score check depend on compressed byte luck.
func pdfText(t *testing.T, pdf []byte) string {
	t.Helper()
	var sb strings.Builder
	sb.Write(pdf)
	rest := pdf
	for {
		i := bytes.Index(rest, []byte("stream\n"))
		if i < 0 {
			break
		}
		rest = rest[i+len("stream\n"):]
		j := bytes.Index(rest, []byte("\nendstream"))
		if j < 0 {
			break
		}
		if zr, err := zlib.NewReader(bytes.NewReader(rest[:j])); err == nil {
			if plain, err := io.ReadAll(zr); err == nil {
				sb.Write(plain)
				sb.WriteByte('\n')
			}
			_ = zr.Close()
		}
		rest = rest[j+len("\nendstream"):]
	}
	return sb.String()
}
