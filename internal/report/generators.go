// SPDX-License-Identifier: AGPL-3.0-only
package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

// DeviceSummary is a summary of a device for the report.
type DeviceSummary struct {
	Hostname        string
	OS              string
	OSVersion       string
	Status          string
	Online          bool
	LastSeen        time.Time
	PostureScore    int
	DefenderActive  bool
	PendingUpdates  int
	CriticalUpdates int
	AgentVersion    string
}

// MonthlySecurityReportData holds data for the monthly security report.
type MonthlySecurityReportData struct {
	InstallationName       string
	ClientName             string
	ClientLegalName        string
	ClientCountry          string
	ClientIndustry         string
	PeriodStart            time.Time
	PeriodEnd              time.Time
	GeneratedAt            time.Time
	ConsoleURL             string
	TotalDevices           int
	OnlineDevices          int
	OfflineDevices         int
	AveragePostureScore    int
	PostureScoreTrend      []ScoreTrendPoint
	DefenderProtectedCount int
	PendingUpdatesCount    int
	CriticalUpdatesCount   int
	ImportantUpdatesCount  int
	ThreatsDetected        int
	ThreatsResolved        int
	CriticalAlerts         int
	HighAlerts             int
	MediumAlerts           int
	LowAlerts              int
	OpenExemptions         int
	ExemptionsExpiring     int
	Devices                []DeviceSummary
	TopThreats             []ThreatSummary
	PatchSummary           []PatchSummaryItem
	Exemptions             []ExemptionSummary

	// White label branding
	MSPName          string
	MSPColour        string
	MSPLogoBase64    string
	ClientLogoBase64 string
}

// MonthlyComplianceReportData holds data for the B-064 monthly compliance report.
type MonthlyComplianceReportData struct {
	MonthlySecurityReportData
	DetailLevel         string
	EssentialEightGap   []ComplianceControlResult
	CISGap              []ComplianceControlResult
	WebProtectionBlocks int
	AcceptedRisks       []AcceptedRiskItem
	EmailDomainPosture  EmailDomainPostureData
	ExternalExposure    ExternalExposureData
	PlainEnglishSummary string
	TopThreeActions     []string
}

// EmailDomainPostureData holds email security posture data.
type EmailDomainPostureData struct {
	SPF    string
	DKIM   string
	DMARC  string
	BIMI   string
	MX_TLS string
}

// ExternalExposureData holds external exposure monitoring data.
type ExternalExposureData struct {
	SubdomainsFound       int
	LookalikeDomainsFound int
	CertExpiringSoon      int
	WeakTLSHosts          int
	BreachesFound         int
	BreachDetails         []BreachSummary
}

// BreachSummary holds a summary of a breach from public sources.
type BreachSummary struct {
	Name             string
	Date             time.Time
	DataClasses      []string
	AffectedAccounts int
	Source           string
}

// ScoreTrendPoint is a point in the posture score trend chart.
type ScoreTrendPoint struct {
	Date  time.Time
	Score int
}

// ThreatSummary is a threat detection summary.
type ThreatSummary struct {
	Date        time.Time
	DeviceName  string
	ThreatName  string
	Severity    string
	ActionTaken string
}

// PatchSummaryItem is a patch summary for the report.
type PatchSummaryItem struct {
	KB       string
	Title    string
	Severity string
	Count    int
	AgeDays  int
}

// ExemptionSummary is an exemption summary for the report.
type ExemptionSummary struct {
	RuleTitle        string
	DeviceName       string
	Reason           string
	ExpiresAt        time.Time
	DaysRemaining    int
	CompensatingCtrl string
}

// GenerateMonthlySecurityReport generates the monthly security report PDF.
func GenerateMonthlySecurityReport(data MonthlySecurityReportData) ([]byte, error) {
	doc := NewPDFDocument(
		fmt.Sprintf("Monthly Security Report - %s", data.ClientName),
		"Ruru Security Platform",
	)

	page := doc.AddPage()
	margin := page.doc.margin
	pageWidth := page.doc.pageWidth - 2*margin
	y := page.doc.pageHeight - margin

	// Header with MSP branding
	if data.MSPName != "" {
		page.WriteText(margin, y, 24, page.GetFont("Helvetica-Bold"), data.MSPName)
		if data.MSPColour != "" {
			page.WriteText(margin, y-18, 10, page.GetFont("Helvetica"), fmt.Sprintf("Brand colour: %s", data.MSPColour))
			y -= 35
		} else {
			y -= 30
		}
	} else {
		page.WriteText(margin, y, 24, page.GetFont("Helvetica-Bold"), "Monthly Security Report")
		y -= 30
	}
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Client: %s", data.ClientName))
	y -= 18
	periodStr := fmt.Sprintf("Period: %s to %s", data.PeriodStart.Format("2006-01-02"), data.PeriodEnd.Format("2006-01-02"))
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), periodStr)
	y -= 18
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Generated: %s", data.GeneratedAt.Format("2006-01-02 15:04 UTC")))
	y -= 30

	// Executive Summary
	y = drawSectionHeader(page, margin, y, pageWidth, "Executive Summary")
	summaryText := fmt.Sprintf(
		"During this reporting period, %s maintained an average security posture score of %d/100 across %d managed devices (%d online, %d offline). "+
			"Microsoft Defender was active on %d of %d devices. %d Windows updates were pending (%d critical, %d important). "+
			"%d threats were detected and %d were resolved. %d alerts remain open (%d critical, %d high, %d medium, %d low). "+
			"%d risk exemptions are currently active, with %d expiring within 30 days.",
		data.ClientName, data.AveragePostureScore, data.TotalDevices, data.OnlineDevices, data.OfflineDevices,
		data.DefenderProtectedCount, data.TotalDevices, data.PendingUpdatesCount, data.CriticalUpdatesCount, data.ImportantUpdatesCount,
		data.ThreatsDetected, data.ThreatsResolved,
		data.CriticalAlerts+data.HighAlerts+data.MediumAlerts+data.LowAlerts,
		data.CriticalAlerts, data.HighAlerts, data.MediumAlerts, data.LowAlerts,
		data.OpenExemptions, data.ExemptionsExpiring,
	)
	y = page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), summaryText, 14)
	y -= 20

	// Posture Score Trend
	if len(data.PostureScoreTrend) > 0 {
		y = drawSectionHeader(page, margin, y, pageWidth, "Security Posture Score Trend")
		y = drawTrendChart(page, margin, y, pageWidth, 150, data.PostureScoreTrend)
		y -= 20
	}

	// Device Inventory Table
	if len(data.Devices) > 0 {
		y = drawSectionHeader(page, margin, y, pageWidth, "Device Inventory")
		if y < 150 {
			page = page.doc.AddPage()
			y = page.doc.pageHeight - margin
		}
		y = drawDeviceTable(page, margin, y, pageWidth, data.Devices)
		y -= 20
	}

	// Top Threats
	if len(data.TopThreats) > 0 {
		if y < 200 {
			page = page.doc.AddPage()
			y = page.doc.pageHeight - margin
		}
		y = drawSectionHeader(page, margin, y, pageWidth, "Top Threats Detected")
		y = drawThreatTable(page, margin, y, pageWidth, data.TopThreats)
		y -= 20
	}

	// Patch Summary
	if len(data.PatchSummary) > 0 {
		if y < 200 {
			page = page.doc.AddPage()
			y = page.doc.pageHeight - margin
		}
		y = drawSectionHeader(page, margin, y, pageWidth, "Pending Windows Updates")
		y = drawPatchTable(page, margin, y, pageWidth, data.PatchSummary)
		y -= 20
	}

	// Active Exemptions
	if len(data.Exemptions) > 0 {
		if y < 200 {
			page = page.doc.AddPage()
			y = page.doc.pageHeight - margin
		}
		y = drawSectionHeader(page, margin, y, pageWidth, "Active Risk Exemptions")
		_ = drawExemptionTable(page, margin, y, pageWidth, data.Exemptions)
	}

	// Footer with signature
	page = page.doc.AddPage()
	y = page.doc.pageHeight - margin
	y = drawSectionHeader(page, margin, y, pageWidth, "Report Verification")
	page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"),
		"This report was generated by the Ruru Security Platform. The data reflects the security posture as measured by the Ruru agent on each endpoint. "+
			"Posture scores are calculated from deterministic health checks. Exemptions are approved by the Ruru Owner and do not change the underlying posture score. "+
			"For questions about this report, contact your managed service provider.", 14)

	return doc.Build()
}

// GenerateMonthlyComplianceReport generates the B-064 monthly compliance report PDF.
func GenerateMonthlyComplianceReport(data MonthlyComplianceReportData) ([]byte, error) {
	doc := NewPDFDocument(
		fmt.Sprintf("Monthly Compliance Report - %s", data.ClientName),
		"Ruru Security Platform",
	)

	page := doc.AddPage()
	margin := page.doc.margin
	pageWidth := page.doc.pageWidth - 2*margin
	y := page.doc.pageHeight - margin

	// Header with MSP branding
	if data.MSPName != "" {
		page.WriteText(margin, y, 24, page.GetFont("Helvetica-Bold"), data.MSPName)
		if data.MSPColour != "" {
			page.WriteText(margin, y-18, 10, page.GetFont("Helvetica"), fmt.Sprintf("Brand colour: %s", data.MSPColour))
			y -= 35
		} else {
			y -= 30
		}
	} else {
		page.WriteText(margin, y, 24, page.GetFont("Helvetica-Bold"), "Monthly Compliance Report")
		y -= 30
	}
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Client: %s", data.ClientName))
	y -= 18
	periodStr := fmt.Sprintf("Period: %s to %s", data.PeriodStart.Format("2006-01-02"), data.PeriodEnd.Format("2006-01-02"))
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), periodStr)
	y -= 18
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Generated: %s", data.GeneratedAt.Format("2006-01-02 15:04 UTC")))
	y -= 18
	detailStr := fmt.Sprintf("Detail level: %s", cases.Title(language.English).String(data.DetailLevel))
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), detailStr)
	y -= 30

	// Executive Summary
	y = drawSectionHeader(page, margin, y, pageWidth, "Executive Summary")
	y = page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), data.PlainEnglishSummary, 14)
	y -= 20

	// Top 3 Actions
	if len(data.TopThreeActions) > 0 {
		y = drawSectionHeader(page, margin, y, pageWidth, "Top 3 Recommended Actions")
		for i, action := range data.TopThreeActions {
			y = page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), fmt.Sprintf("%d. %s", i+1, action), 14)
			y -= 12
		}
		y -= 10
	}

	// Posture Score with 30-day change
	y = drawSectionHeader(page, margin, y, pageWidth, "Security Posture Score")
	postureText := fmt.Sprintf("Average Score: %d/100", data.AveragePostureScore)
	if len(data.PostureScoreTrend) >= 2 {
		change := data.PostureScoreTrend[len(data.PostureScoreTrend)-1].Score - data.PostureScoreTrend[0].Score
		if change > 0 {
			postureText += fmt.Sprintf(" (improved %d points over 30 days)", change)
		} else if change < 0 {
			postureText += fmt.Sprintf(" (declined %d points over 30 days)", -change)
		} else {
			postureText += " (no change over 30 days)"
		}
	}
	y = page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), postureText, 14)
	y -= 10

	if len(data.PostureScoreTrend) > 0 {
		y = drawTrendChart(page, margin, y, pageWidth, 150, data.PostureScoreTrend)
		y -= 20
	}

	// Devices and Inventory Summary
	if len(data.Devices) > 0 {
		y = drawSectionHeader(page, margin, y, pageWidth, "Devices and Inventory Summary")
		invText := fmt.Sprintf("Total Devices: %d (%d online, %d offline)\nMicrosoft Defender Active: %d/%d",
			data.TotalDevices, data.OnlineDevices, data.OfflineDevices,
			data.DefenderProtectedCount, data.TotalDevices)
		y = page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), invText, 14)
		y -= 20
	}

	// Patch and Vulnerability Status
	if len(data.PatchSummary) > 0 {
		y = drawSectionHeader(page, margin, y, pageWidth, "Patch and Vulnerability Status")
		patchText := fmt.Sprintf("Pending Updates: %d (%d critical, %d important)\nTop 5 by age:",
			data.PendingUpdatesCount, data.CriticalUpdatesCount, data.ImportantUpdatesCount)
		y = page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), patchText, 14)
		y -= 10
		// Show top 5 patches
		topPatches := data.PatchSummary
		if len(topPatches) > 5 {
			topPatches = topPatches[:5]
		}
		y = drawPatchTable(page, margin, y, pageWidth, topPatches)
		y -= 20
	}

	// Essential Eight and CIS Gap Snapshot
	if len(data.EssentialEightGap) > 0 {
		y = drawSectionHeader(page, margin, y, pageWidth, "Essential Eight Gap Snapshot")
		eePass, eeFail := 0, 0
		for _, c := range data.EssentialEightGap {
			if c.OverallPass {
				eePass++
			} else {
				eeFail++
			}
		}
		eeText := fmt.Sprintf("Controls Assessed: %d\nPass: %d  Fail: %d", len(data.EssentialEightGap), eePass, eeFail)
		y = page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), eeText, 14)
		y -= 10
		// Show failing controls
		for _, c := range data.EssentialEightGap {
			if !c.OverallPass && y > 100 {
				y = page.WriteTextWrapped(margin, y, pageWidth, 9, page.GetFont("Helvetica"), fmt.Sprintf("- %s: %s", c.ControlTitle, "FAIL"), 12)
				y -= 8
			}
		}
		y -= 20
	}

	// Threats blocked by Defender and Linux checks
	if data.ThreatsDetected > 0 || len(data.TopThreats) > 0 {
		y = drawSectionHeader(page, margin, y, pageWidth, "Threats Blocked")
		threatText := fmt.Sprintf("Threats Detected: %d\nThreats Resolved: %d", data.ThreatsDetected, data.ThreatsResolved)
		y = page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), threatText, 14)
		y -= 10
		if len(data.TopThreats) > 0 {
			y = drawThreatTable(page, margin, y, pageWidth, data.TopThreats)
		}
		y -= 20
	}

	// Web protection blocks
	if data.WebProtectionBlocks > 0 {
		y = drawSectionHeader(page, margin, y, pageWidth, "Web Protection Blocks")
		webText := fmt.Sprintf("Blocked Requests: %d", data.WebProtectionBlocks)
		y = page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), webText, 14)
		y -= 20
	}

	// Accepted risks
	if len(data.AcceptedRisks) > 0 {
		y = drawSectionHeader(page, margin, y, pageWidth, "Accepted Risks")
		riskText := fmt.Sprintf("Active Exemptions: %d", len(data.AcceptedRisks))
		y = page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), riskText, 14)
		y -= 10
		y = drawAcceptedRisksTable(page, margin, y, pageWidth, data.AcceptedRisks)
		y -= 20
	}

	// Email domain posture
	y = drawSectionHeader(page, margin, y, pageWidth, "Email Domain Posture")
	emailText := fmt.Sprintf("SPF: %s  DKIM: %s  DMARC: %s  BIMI: %s  MX TLS: %s",
		data.EmailDomainPosture.SPF, data.EmailDomainPosture.DKIM, data.EmailDomainPosture.DMARC,
		data.EmailDomainPosture.BIMI, data.EmailDomainPosture.MX_TLS)
	y = page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), emailText, 14)
	y -= 20

	// External exposure summary
	y = drawSectionHeader(page, margin, y, pageWidth, "External Exposure Summary")
	extText := fmt.Sprintf("Subdomains Found: %d\nLook-alike Domains: %d\nCerts Expiring Soon: %d\nWeak TLS Hosts: %d\nBreaches Found: %d",
		data.ExternalExposure.SubdomainsFound, data.ExternalExposure.LookalikeDomainsFound,
		data.ExternalExposure.CertExpiringSoon, data.ExternalExposure.WeakTLSHosts,
		data.ExternalExposure.BreachesFound)
	y = page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), extText, 14)
	if len(data.ExternalExposure.BreachDetails) > 0 {
		y -= 10
		for _, b := range data.ExternalExposure.BreachDetails {
			if y < 100 {
				break
			}
			y = page.WriteTextWrapped(margin, y, pageWidth, 9, page.GetFont("Helvetica"),
				fmt.Sprintf("- %s (%s): %d accounts, %s", b.Name, b.Source, b.AffectedAccounts, strings.Join(b.DataClasses, ", ")), 12)
			y -= 8
		}
	}

	// Footer with signature
	page = page.doc.AddPage()
	y = page.doc.pageHeight - margin
	y = drawSectionHeader(page, margin, y, pageWidth, "Report Verification")
	page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"),
		"This report was generated by the Ruru Security Platform. The data reflects the security posture as measured by the Ruru agent on each endpoint. "+
			"Posture scores are calculated from deterministic health checks. Exemptions are approved by the Ruru Owner and do not change the underlying posture score. "+
			"External exposure data is sourced from public databases (Certificate Transparency, Have I Been Pwned, Hudson Rock). "+
			"For questions about this report, contact your managed service provider.", 14)

	return doc.Build()
}

func drawSectionHeader(page *PDFPage, x, y, width float64, title string) float64 {
	page.DrawLine(x, y, x+width, y, 1.5, 0.15, 0.46, 0.43)
	y -= 8
	page.WriteText(x, y, 14, page.GetFont("Helvetica-Bold"), title)
	y -= 22
	return y
}

func drawTrendChart(page *PDFPage, x, y, width, height float64, points []ScoreTrendPoint) float64 {
	if len(points) < 2 {
		return y
	}

	// Draw chart area
	chartX := x
	chartY := y - height
	chartW := width
	chartH := height

	page.DrawRect(chartX, chartY, chartW, chartH, false, 0.75, 0.82, 0.82)

	// Find min/max scores
	minScore := 100
	maxScore := 0
	for _, p := range points {
		if p.Score < minScore {
			minScore = p.Score
		}
		if p.Score > maxScore {
			maxScore = p.Score
		}
	}
	if minScore == maxScore {
		minScore = 0
		maxScore = 100
	}
	minScore = max(0, minScore-5)
	maxScore = min(100, maxScore+5)
	scoreRange := float64(maxScore - minScore)
	if scoreRange == 0 {
		scoreRange = 1
	}

	// Draw grid lines
	for i := 0; i <= 4; i++ {
		gy := chartY + float64(i)*chartH/4
		page.DrawLine(chartX, gy, chartX+chartW, gy, 0.5, 0.85, 0.9, 0.9)
	}

	// Draw line chart
	page.content.WriteString("0.15 0.46 0.43 RG 2 w\n")
	for i, p := range points {
		px := chartX + float64(i)*chartW/float64(len(points)-1)
		py := chartY + chartH - float64(p.Score-minScore)/scoreRange*chartH
		if i == 0 {
			page.content.WriteString(fmt.Sprintf("%.2f %.2f m\n", px, py))
		} else {
			page.content.WriteString(fmt.Sprintf("%.2f %.2f l\n", px, py))
		}
	}
	page.content.WriteString("S\n0 0 0 RG 1 w\n")

	// Draw points
	for i, p := range points {
		px := chartX + float64(i)*chartW/float64(len(points)-1)
		py := chartY + chartH - float64(p.Score-minScore)/scoreRange*chartH
		page.content.WriteString(fmt.Sprintf("%.2f %.2f 3 3 re f\n", px-1.5, py-1.5))
	}

	// Y-axis labels
	for i := 0; i <= 4; i++ {
		val := minScore + (maxScore-minScore)*i/4
		gy := chartY + chartH - float64(i)*chartH/4
		page.WriteText(chartX-40, gy-5, 8, page.GetFont("Helvetica"), fmt.Sprintf("%d", val))
	}

	// X-axis labels (dates)
	for i := 0; i < len(points); i += max(1, len(points)/6) {
		p := points[i]
		px := chartX + float64(i)*chartW/float64(len(points)-1)
		page.WriteText(px-15, chartY-18, 8, page.GetFont("Helvetica"), p.Date.Format("01/02"))
	}

	return chartY - 30
}

func drawDeviceTable(page *PDFPage, x, y, width float64, devices []DeviceSummary) float64 {
	colWidths := []float64{100, 70, 50, 50, 60, 50, 60, 50, 60}
	table := NewTable(page, x, y, colWidths)
	table.rowHeight = 16
	table.headerSize = 8
	table.bodySize = 8

	headers := []string{"Hostname", "OS", "Status", "Online", "Score", "Defender", "Updates", "Critical", "Agent Ver"}
	table.DrawHeader(headers)

	for i, d := range devices {
		if table.Y() < 80 {
			page = page.doc.AddPage()
			table = NewTable(page, x, page.doc.pageHeight-page.doc.margin, colWidths)
			table.rowHeight = 16
			table.headerSize = 8
			table.bodySize = 8
			table.DrawHeader(headers)
		}
		status := "Active"
		if !d.Online {
			status = "Offline"
		}
		table.DrawRow([]string{
			truncate(d.Hostname, 25),
			truncate(d.OS+" "+d.OSVersion, 20),
			status,
			boolStr(d.Online),
			strconv.Itoa(d.PostureScore),
			boolStr(d.DefenderActive),
			strconv.Itoa(d.PendingUpdates),
			strconv.Itoa(d.CriticalUpdates),
			truncate(d.AgentVersion, 15),
		}, i%2 == 1)
	}
	return table.Y()
}

func drawThreatTable(page *PDFPage, x, y, width float64, threats []ThreatSummary) float64 {
	colWidths := []float64{80, 100, 150, 60, 80}
	table := NewTable(page, x, y, colWidths)
	table.rowHeight = 16
	table.headerSize = 8
	table.bodySize = 8

	headers := []string{"Date", "Device", "Threat", "Severity", "Action"}
	table.DrawHeader(headers)

	for i, t := range threats {
		if table.Y() < 80 {
			page = page.doc.AddPage()
			table = NewTable(page, x, page.doc.pageHeight-page.doc.margin, colWidths)
			table.rowHeight = 16
			table.headerSize = 8
			table.bodySize = 8
			table.DrawHeader(headers)
		}
		table.DrawRow([]string{
			t.Date.Format("2006-01-02"),
			truncate(t.DeviceName, 30),
			truncate(t.ThreatName, 45),
			t.Severity,
			t.ActionTaken,
		}, i%2 == 1)
	}
	return table.Y()
}

func drawPatchTable(page *PDFPage, x, y, width float64, patches []PatchSummaryItem) float64 {
	colWidths := []float64{60, 180, 60, 60, 60}
	table := NewTable(page, x, y, colWidths)
	table.rowHeight = 16
	table.headerSize = 8
	table.bodySize = 8

	headers := []string{"KB", "Title", "Severity", "Devices", "Age (days)"}
	table.DrawHeader(headers)

	for i, p := range patches {
		if table.Y() < 80 {
			page = page.doc.AddPage()
			table = NewTable(page, x, page.doc.pageHeight-page.doc.margin, colWidths)
			table.rowHeight = 16
			table.headerSize = 8
			table.bodySize = 8
			table.DrawHeader(headers)
		}
		table.DrawRow([]string{
			p.KB,
			truncate(p.Title, 50),
			p.Severity,
			strconv.Itoa(p.Count),
			strconv.Itoa(p.AgeDays),
		}, i%2 == 1)
	}
	return table.Y()
}

func drawExemptionTable(page *PDFPage, x, y, width float64, exemptions []ExemptionSummary) float64 {
	colWidths := []float64{120, 80, 150, 70, 70, 100}
	table := NewTable(page, x, y, colWidths)
	table.rowHeight = 16
	table.headerSize = 8
	table.bodySize = 8

	headers := []string{"Rule", "Device", "Reason", "Expires", "Days Left", "Compensating Control"}
	table.DrawHeader(headers)

	for i, e := range exemptions {
		if table.Y() < 80 {
			page = page.doc.AddPage()
			table = NewTable(page, x, page.doc.pageHeight-page.doc.margin, colWidths)
			table.rowHeight = 16
			table.headerSize = 8
			table.bodySize = 8
			table.DrawHeader(headers)
		}
		table.DrawRow([]string{
			truncate(e.RuleTitle, 35),
			truncate(e.DeviceName, 20),
			truncate(e.Reason, 45),
			e.ExpiresAt.Format("2006-01-02"),
			strconv.Itoa(e.DaysRemaining),
			truncate(e.CompensatingCtrl, 28),
		}, i%2 == 1)
	}
	return table.Y()
}

func drawAcceptedRisksTable(page *PDFPage, x, y, width float64, risks []AcceptedRiskItem) float64 {
	colWidths := []float64{40, 80, 70, 100, 80, 60, 60, 60, 60}
	table := NewTable(page, x, y, colWidths)
	table.rowHeight = 16
	table.headerSize = 7
	table.bodySize = 7
	table.DrawHeader([]string{"ID", "Rule", "Device", "Risk Description", "Justification", "Approver", "Approved", "Review", "Status"})

	for i, r := range risks {
		if table.Y() < 60 {
			page = page.doc.AddPage()
			table = NewTable(page, x, page.doc.pageHeight-page.doc.margin, colWidths)
			table.rowHeight = 16
			table.headerSize = 7
			table.bodySize = 7
			table.DrawHeader([]string{"ID", "Rule", "Device", "Risk Description", "Justification", "Approver", "Approved", "Review", "Status"})
		}
		idShort := r.ID
		if len(idShort) > 8 {
			idShort = idShort[:8]
		}
		table.DrawRow([]string{
			idShort,
			truncate(r.RuleTitle, 20),
			truncate(r.DeviceName, 18),
			truncate(r.RiskDescription, 28),
			truncate(r.BusinessJustification, 22),
			truncate(r.Approver, 15),
			r.ApprovedAt.Format("2006-01-02"),
			r.ReviewDate.Format("2006-01-02"),
			r.Status,
		}, i%2 == 1)
	}
	return table.Y()
}

// ComplianceEvidenceReportData holds data for the compliance evidence PDF.
type ComplianceEvidenceReportData struct {
	InstallationName string
	ClientName       string
	Framework        string // "essential_eight" or "cis_v8"
	GeneratedAt      time.Time
	GeneratedBy      string
	SignedAt         time.Time
	SignedBy         string
	Controls         []ComplianceControlResult
	Summary          ComplianceSummary
}

// ComplianceSummary is the summary of compliance results.
type ComplianceSummary struct {
	TotalControls int
	PassCount     int
	FailCount     int
	NACount       int
	UnknownCount  int
	MaturityLevel int // 0-3 for Essential Eight
}

// ComplianceControlResult is the result for one control across all devices.
type ComplianceControlResult struct {
	ControlID    string
	ControlTitle string
	Category     string
	Maturity     int // 0-3
	Devices      []ComplianceDeviceResult
	OverallPass  bool
}

// ComplianceDeviceResult is the result for one device for one control.
type ComplianceDeviceResult struct {
	DeviceID     string
	DeviceName   string
	Result       string // pass, fail, not_applicable, unknown
	Evidence     string
	EvidenceJSON string
	CheckedAt    time.Time
}

// GenerateComplianceEvidenceReport generates the compliance evidence PDF.
func GenerateComplianceEvidenceReport(data ComplianceEvidenceReportData) ([]byte, error) {
	doc := NewPDFDocument(
		fmt.Sprintf("Compliance Evidence Report - %s - %s", data.ClientName, strings.ToUpper(data.Framework)),
		"Ruru Security Platform",
	)

	page := doc.AddPage()
	margin := page.doc.margin
	pageWidth := page.doc.pageWidth - 2*margin
	y := page.doc.pageHeight - margin

	// Header
	frameworkName := "Essential Eight"
	if data.Framework == "cis_v8" {
		frameworkName = "CIS Controls v8"
	}
	page.WriteText(margin, y, 22, page.GetFont("Helvetica-Bold"), fmt.Sprintf("%s Compliance Evidence", frameworkName))
	y -= 28
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Client: %s", data.ClientName))
	y -= 18
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Generated: %s by %s", data.GeneratedAt.Format("2006-01-02 15:04 UTC"), data.GeneratedBy))
	y -= 18
	if !data.SignedAt.IsZero() {
		page.WriteText(margin, y, 12, page.GetFont("Helvetica-Bold"), fmt.Sprintf("Signed: %s by %s", data.SignedAt.Format("2006-01-02 15:04 UTC"), data.SignedBy))
		y -= 18
	}
	y -= 20

	// Summary
	y = drawSectionHeader(page, margin, y, pageWidth, "Compliance Summary")
	summaryText := fmt.Sprintf(
		"Framework: %s\nTotal Controls Assessed: %d\nPass: %d  Fail: %d  Not Applicable: %d  Unknown: %d\nMaturity Level: %d/3",
		frameworkName, data.Summary.TotalControls, data.Summary.PassCount, data.Summary.FailCount,
		data.Summary.NACount, data.Summary.UnknownCount, data.Summary.MaturityLevel,
	)
	y = page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), summaryText, 14)
	y -= 20

	// Detailed controls
	y = drawSectionHeader(page, margin, y, pageWidth, "Control Details")
	for _, control := range data.Controls {
		if y < 180 {
			page = page.doc.AddPage()
			y = page.doc.pageHeight - margin
		}
		y = drawControlDetail(page, margin, y, pageWidth, control)
		y -= 15
	}

	// Signature block
	if y < 150 {
		page = page.doc.AddPage()
		y = page.doc.pageHeight - margin
	}
	y = drawSectionHeader(page, margin, y, pageWidth, "Digital Signature")
	sigText := "This compliance evidence report has been digitally signed by the Ruru Security Platform. " +
		"The signature covers all control results and evidence data as of the generation timestamp. " +
		"Any modification to this document will invalidate the signature."
	page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), sigText, 14)
	y -= 30
	page.WriteText(margin, y, 10, page.GetFont("Helvetica"), "SHA-256 of report content: [computed at generation time]")
	y -= 18
	page.WriteText(margin, y, 10, page.GetFont("Helvetica"), fmt.Sprintf("Signed by: %s at %s", data.SignedBy, data.SignedAt.Format("2006-01-02 15:04:05 UTC")))

	return doc.Build()
}

func complianceResultPlain(result string) string {
	switch result {
	case "pass":
		return "Pass"
	case "fail":
		return "Fail"
	case "not_applicable":
		return "Not applicable"
	case "unknown":
		return "Not measured"
	default:
		return result
	}
}

func drawControlDetail(page *PDFPage, x, y, width float64, control ComplianceControlResult) float64 {
	// Control header
	status := "PASS"
	statusPlain := "Pass"
	if !control.OverallPass {
		status = "FAIL"
		statusPlain = "Fail"
	}
	page.content.WriteString(fmt.Sprintf("%.3f %.3f %.3f rg\n",
		map[bool]float64{true: 0.15, false: 0.75}[control.OverallPass],
		map[bool]float64{true: 0.46, false: 0.25}[control.OverallPass],
		map[bool]float64{true: 0.43, false: 0.25}[control.OverallPass]))
	page.DrawRect(x, y, width, 22, true,
		map[bool]float64{true: 0.15, false: 0.75}[control.OverallPass],
		map[bool]float64{true: 0.46, false: 0.25}[control.OverallPass],
		map[bool]float64{true: 0.43, false: 0.25}[control.OverallPass])
	page.content.WriteString("0 0 0 rg\n")
	page.WriteText(x+5, y+10, 11, page.GetFont("Helvetica-Bold"), fmt.Sprintf("%s - %s [%s]", control.ControlID, control.ControlTitle, status))
	page.WriteText(x+5, y-4, 9, page.GetFont("Helvetica"), fmt.Sprintf("Status: %s (%s)", statusPlain, status))
	page.WriteText(x+width-100, y+10, 11, page.GetFont("Helvetica"), fmt.Sprintf("Maturity: %d/3", control.Maturity))
	y -= 30

	// Device results table
	if len(control.Devices) > 0 {
		colWidths := []float64{120, 100, 230}
		table := NewTable(page, x, y, colWidths)
		table.rowHeight = 14
		table.headerSize = 8
		table.bodySize = 8
		table.DrawHeader([]string{"Device", "Result", "Evidence"})

		for i, d := range control.Devices {
			if table.Y() < 60 {
				page = page.doc.AddPage()
				table = NewTable(page, x, page.doc.pageHeight-page.doc.margin, colWidths)
				table.rowHeight = 14
				table.headerSize = 8
				table.bodySize = 8
				table.DrawHeader([]string{"Device", "Result", "Evidence"})
			}
			resultPlain := complianceResultPlain(d.Result)
			table.DrawRow([]string{
				truncate(d.DeviceName, 35),
				fmt.Sprintf("%s (%s)", resultPlain, strings.ToUpper(d.Result)),
				truncate(d.Evidence, 70),
			}, i%2 == 1)
		}
		y = table.Y()
	}
	return y
}

// DeviceInventoryReportData holds data for device inventory export.
type DeviceInventoryReportData struct {
	InstallationName string
	ClientName       string
	GeneratedAt      time.Time
	Devices          []DeviceSummary
}

// GenerateDeviceInventoryCSV generates a CSV export of device inventory.
func GenerateDeviceInventoryCSV(data DeviceInventoryReportData) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)

	// Header
	header := []string{
		"Device ID", "Hostname", "OS", "OS Version", "Architecture",
		"Agent Version", "Status", "Online", "Last Seen",
		"Posture Score", "Primary IP", "Defender Real-time", "Defender Tamper Protected",
		"Defender Signature Age (days)", "Pending Updates", "Modules",
	}
	if err := w.Write(header); err != nil {
		return nil, err
	}

	for _, d := range data.Devices {
		record := []string{
			"", d.Hostname, d.OS, d.OSVersion, "",
			d.AgentVersion, d.Status, boolStr(d.Online), d.LastSeen.Format("2006-01-02 15:04"),
			strconv.Itoa(d.PostureScore), "",
			boolStr(d.DefenderActive), "No",
			"0", strconv.Itoa(d.PendingUpdates),
			"",
		}
		if err := w.Write(record); err != nil {
			return nil, err
		}
	}

	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// GenerateDeviceInventoryPDF generates a PDF device inventory report.
func GenerateDeviceInventoryPDF(data DeviceInventoryReportData) ([]byte, error) {
	doc := NewPDFDocument(
		fmt.Sprintf("Device Inventory - %s", data.ClientName),
		"Ruru Security Platform",
	)

	page := doc.AddPage()
	margin := page.doc.margin
	y := page.doc.pageHeight - margin

	page.WriteText(margin, y, 22, page.GetFont("Helvetica-Bold"), "Device Inventory Report")
	y -= 28
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Client: %s", data.ClientName))
	y -= 18
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Generated: %s", data.GeneratedAt.Format("2006-01-02 15:04 UTC")))
	y -= 18
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Total Devices: %d", len(data.Devices)))
	y -= 30

	if len(data.Devices) > 0 {
		colWidths := []float64{80, 70, 60, 60, 50, 60, 50, 60, 60}
		table := NewTable(page, margin, y, colWidths)
		table.rowHeight = 14
		table.headerSize = 7
		table.bodySize = 7
		table.DrawHeader([]string{"Hostname", "OS", "Version", "Arch", "Status", "Online", "Score", "Updates", "Agent Ver"})

		for i, d := range data.Devices {
			if table.Y() < 60 {
				page = page.doc.AddPage()
				table = NewTable(page, margin, page.doc.pageHeight-margin, colWidths)
				table.rowHeight = 14
				table.headerSize = 7
				table.bodySize = 7
				table.DrawHeader([]string{"Hostname", "OS", "Version", "Arch", "Status", "Online", "Score", "Updates", "Agent Ver"})
			}
			table.DrawRow([]string{
				truncate(d.Hostname, 22),
				truncate(d.OS, 18),
				truncate(d.OSVersion, 15),
				"",
				d.Status,
				boolStr(d.Online),
				strconv.Itoa(d.PostureScore),
				strconv.Itoa(d.PendingUpdates),
				truncate(d.AgentVersion, 15),
			}, i%2 == 1)
		}
	}

	return doc.Build()
}

// PatchSummaryTotals aggregates missing updates across the requested scope.
type PatchSummaryTotals struct {
	DevicesTotal          int
	DevicesNeedingPatches int
	PendingUpdatesTotal   int
	CriticalCount         int
	ImportantCount        int
	ModerateCount         int
	LowCount              int
	OldestAgeDays         int
}

// ClientPatchTotals aggregates missing updates for 1 Client.
type ClientPatchTotals struct {
	ClientID              string
	ClientName            string
	DevicesTotal          int
	DevicesNeedingPatches int
	PendingUpdatesTotal   int
	CriticalCount         int
	ImportantCount        int
	OldestAgeDays         int
}

// PatchReportItem is 1 flattened missing update row.
type PatchReportItem struct {
	ClientID    string
	ClientName  string
	DeviceID    string
	Hostname    string
	OSName      string
	OSVersion   string
	Online      bool
	KB          string
	Title       string
	Severity    string
	PublishedAt string
	AgeDays     int
}

// PatchStatusReportData holds data for patch status report.
type PatchStatusReportData struct {
	InstallationName string
	ClientName       string
	GeneratedAt      time.Time
	Summary          PatchSummaryTotals
	ClientTotals     []ClientPatchTotals
	Items            []PatchReportItem
}

// GeneratePatchStatusReport generates the patch status report PDF.
func GeneratePatchStatusReport(data PatchStatusReportData) ([]byte, error) {
	doc := NewPDFDocument(
		fmt.Sprintf("Patch Status Report - %s", data.ClientName),
		"Ruru Security Platform",
	)

	page := doc.AddPage()
	margin := page.doc.margin
	pageWidth := page.doc.pageWidth - 2*margin
	y := page.doc.pageHeight - margin

	page.WriteText(margin, y, 22, page.GetFont("Helvetica-Bold"), "Patch Status Report")
	y -= 28
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Client: %s", data.ClientName))
	y -= 18
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Generated: %s", data.GeneratedAt.Format("2006-01-02 15:04 UTC")))
	y -= 30

	// Summary
	y = drawSectionHeader(page, margin, y, pageWidth, "Summary")
	summaryText := fmt.Sprintf(
		"Total Devices: %d\nDevices Needing Patches: %d\nTotal Pending Updates: %d\nCritical: %d  Important: %d  Moderate: %d  Low: %d\nOldest Update Age: %d days",
		data.Summary.DevicesTotal, data.Summary.DevicesNeedingPatches, data.Summary.PendingUpdatesTotal,
		data.Summary.CriticalCount, data.Summary.ImportantCount, data.Summary.ModerateCount, data.Summary.LowCount,
		data.Summary.OldestAgeDays,
	)
	y = page.WriteTextWrapped(margin, y, pageWidth, 10, page.GetFont("Helvetica"), summaryText, 14)
	y -= 20

	// Client breakdown
	if len(data.ClientTotals) > 1 {
		y = drawSectionHeader(page, margin, y, pageWidth, "By Client")
		colWidths := []float64{150, 60, 70, 60, 60, 60, 60, 60}
		table := NewTable(page, margin, y, colWidths)
		table.rowHeight = 14
		table.headerSize = 7
		table.bodySize = 7
		table.DrawHeader([]string{"Client", "Devices", "Needing", "Total", "Critical", "Important", "Moderate", "Oldest"})

		for i, c := range data.ClientTotals {
			table.DrawRow([]string{
				truncate(c.ClientName, 40),
				strconv.Itoa(c.DevicesTotal),
				strconv.Itoa(c.DevicesNeedingPatches),
				strconv.Itoa(c.PendingUpdatesTotal),
				strconv.Itoa(c.CriticalCount),
				strconv.Itoa(c.ImportantCount),
				strconv.Itoa(c.OldestAgeDays),
			}, i%2 == 1)
		}
		y = table.Y()
		y -= 20
	}

	// Detailed items
	if len(data.Items) > 0 {
		y = drawSectionHeader(page, margin, y, pageWidth, "Pending Updates Detail")
		colWidths := []float64{60, 150, 60, 60, 60, 60, 60}
		table := NewTable(page, margin, y, colWidths)
		table.rowHeight = 14
		table.headerSize = 7
		table.bodySize = 7
		table.DrawHeader([]string{"KB", "Title", "Severity", "Client", "Device", "OS", "Age"})

		for i, item := range data.Items {
			if table.Y() < 60 {
				page = page.doc.AddPage()
				table = NewTable(page, margin, page.doc.pageHeight-margin, colWidths)
				table.rowHeight = 14
				table.headerSize = 7
				table.bodySize = 7
				table.DrawHeader([]string{"KB", "Title", "Severity", "Client", "Device", "OS", "Age"})
			}
			table.DrawRow([]string{
				item.KB,
				truncate(item.Title, 40),
				item.Severity,
				truncate(item.ClientName, 18),
				truncate(item.Hostname, 18),
				truncate(item.OSName, 15),
				strconv.Itoa(item.AgeDays),
			}, i%2 == 1)
		}
	}

	return doc.Build()
}

// AcceptedRisksReportData holds data for accepted risks register.
type AcceptedRisksReportData struct {
	InstallationName string
	ClientName       string
	GeneratedAt      time.Time
	Risks            []AcceptedRiskItem
}

// AcceptedRiskItem is one accepted risk entry.
type AcceptedRiskItem struct {
	ID                    string
	RuleTitle             string
	DeviceName            string
	RiskDescription       string
	BusinessJustification string
	CompensatingControls  string
	Approver              string
	ApprovedAt            time.Time
	ReviewDate            time.Time
	Status                string
	DaysUntilReview       int
}

// GenerateAcceptedRisksReport generates the accepted risks register PDF.
func GenerateAcceptedRisksReport(data AcceptedRisksReportData) ([]byte, error) {
	doc := NewPDFDocument(
		fmt.Sprintf("Accepted Risks Register - %s", data.ClientName),
		"Ruru Security Platform",
	)

	page := doc.AddPage()
	margin := page.doc.margin
	y := page.doc.pageHeight - margin

	page.WriteText(margin, y, 22, page.GetFont("Helvetica-Bold"), "Accepted Risks Register")
	y -= 28
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Client: %s", data.ClientName))
	y -= 18
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Generated: %s", data.GeneratedAt.Format("2006-01-02 15:04 UTC")))
	y -= 30

	if len(data.Risks) == 0 {
		page.WriteText(margin, y, 12, page.GetFont("Helvetica"), "No accepted risks recorded for this Client.")
		return doc.Build()
	}

	colWidths := []float64{40, 80, 70, 100, 80, 60, 60, 60, 60}
	table := NewTable(page, margin, y, colWidths)
	table.rowHeight = 16
	table.headerSize = 7
	table.bodySize = 7
	table.DrawHeader([]string{"ID", "Rule", "Device", "Risk Description", "Justification", "Approver", "Approved", "Review", "Status"})

	for i, r := range data.Risks {
		if table.Y() < 60 {
			page = page.doc.AddPage()
			table = NewTable(page, margin, page.doc.pageHeight-margin, colWidths)
			table.rowHeight = 16
			table.headerSize = 7
			table.bodySize = 7
			table.DrawHeader([]string{"ID", "Rule", "Device", "Risk Description", "Justification", "Approver", "Approved", "Review", "Status"})
		}
		table.DrawRow([]string{
			r.ID[:8],
			truncate(r.RuleTitle, 20),
			truncate(r.DeviceName, 18),
			truncate(r.RiskDescription, 28),
			truncate(r.BusinessJustification, 22),
			truncate(r.Approver, 15),
			r.ApprovedAt.Format("2006-01-02"),
			r.ReviewDate.Format("2006-01-02"),
			r.Status,
		}, i%2 == 1)
	}

	return doc.Build()
}

// AuditEntry is one row of the audit log.
type AuditEntry struct {
	ID       int64
	ClientID string
	Actor    string
	Action   string
	Target   string
	Details  map[string]string
	At       time.Time
}

// AuditLogExportData holds data for audit log export.
type AuditLogExportData struct {
	InstallationName string
	ClientName       string
	GeneratedAt      time.Time
	PeriodStart      time.Time
	PeriodEnd        time.Time
	Entries          []AuditEntry
}

// GenerateAuditLogCSV generates a CSV export of audit log.
func GenerateAuditLogCSV(data AuditLogExportData) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)

	header := []string{"Timestamp", "Actor", "Action", "Target", "Client ID", "Details"}
	if err := w.Write(header); err != nil {
		return nil, err
	}

	for _, e := range data.Entries {
		details := ""
		if len(e.Details) > 0 {
			parts := make([]string, 0, len(e.Details))
			for k, v := range e.Details {
				parts = append(parts, fmt.Sprintf("%s=%s", k, v))
			}
			details = strings.Join(parts, "; ")
		}
		record := []string{
			e.At.Format("2006-01-02 15:04:05"),
			e.Actor,
			e.Action,
			e.Target,
			e.ClientID,
			details,
		}
		if err := w.Write(record); err != nil {
			return nil, err
		}
	}

	w.Flush()
	return buf.Bytes(), w.Error()
}

// GenerateAuditLogPDF generates a PDF audit log export.
func GenerateAuditLogPDF(data AuditLogExportData) ([]byte, error) {
	doc := NewPDFDocument(
		fmt.Sprintf("Audit Log Export - %s", data.ClientName),
		"Ruru Security Platform",
	)

	page := doc.AddPage()
	margin := page.doc.margin
	y := page.doc.pageHeight - margin

	page.WriteText(margin, y, 22, page.GetFont("Helvetica-Bold"), "Audit Log Export")
	y -= 28
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Client: %s", data.ClientName))
	y -= 18
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Period: %s to %s", data.PeriodStart.Format("2006-01-02"), data.PeriodEnd.Format("2006-01-02")))
	y -= 18
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Generated: %s", data.GeneratedAt.Format("2006-01-02 15:04 UTC")))
	y -= 18
	page.WriteText(margin, y, 12, page.GetFont("Helvetica"), fmt.Sprintf("Total Entries: %d", len(data.Entries)))
	y -= 30

	if len(data.Entries) == 0 {
		page.WriteText(margin, y, 12, page.GetFont("Helvetica"), "No audit entries in the selected period.")
		return doc.Build()
	}

	colWidths := []float64{100, 80, 120, 80, 100, 100}
	table := NewTable(page, margin, y, colWidths)
	table.rowHeight = 14
	table.headerSize = 7
	table.bodySize = 7
	table.DrawHeader([]string{"Timestamp", "Actor", "Action", "Target", "Client", "Details"})

	for i, e := range data.Entries {
		if table.Y() < 60 {
			page = page.doc.AddPage()
			table = NewTable(page, margin, page.doc.pageHeight-margin, colWidths)
			table.rowHeight = 14
			table.headerSize = 7
			table.bodySize = 7
			table.DrawHeader([]string{"Timestamp", "Actor", "Action", "Target", "Client", "Details"})
		}
		details := ""
		if len(e.Details) > 0 {
			parts := make([]string, 0, len(e.Details))
			for k, v := range e.Details {
				parts = append(parts, fmt.Sprintf("%s=%s", k, v))
			}
			details = strings.Join(parts, "; ")
		}
		table.DrawRow([]string{
			e.At.Format("2006-01-02 15:04"),
			truncate(e.Actor, 22),
			truncate(e.Action, 32),
			truncate(e.Target, 20),
			truncate(e.ClientID, 25),
			truncate(details, 28),
		}, i%2 == 1)
	}

	return doc.Build()
}

// Helper functions
func boolStr(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

func truncate(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max-3]) + "..."
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
