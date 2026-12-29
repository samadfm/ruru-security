// SPDX-License-Identifier: AGPL-3.0-only
package mail

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
	"time"
)

// ReportPeriod identifies weekly or monthly Client summary cadence (T-088).
type ReportPeriod string

// Supported report periods.
const (
	PeriodWeekly  ReportPeriod = "Weekly"
	PeriodMonthly ReportPeriod = "Monthly"
)

// ClientReportData holds strictly non-sensitive summary counters for a Client
// report sent from the installation SMTP address (ADR-034 point 3).
type ClientReportData struct {
	InstallationName       string
	ClientName             string
	Period                 ReportPeriod
	GeneratedAt            time.Time
	ConsoleURL             string
	TotalDevices           int
	OnlineDevices          int
	AveragePostureScore    int
	DefenderProtectedCount int
	PendingUpdatesCount    int
	CriticalAlerts         int
	HighAlerts             int
	MediumAlerts           int
	LowAlerts              int
	// MSP branding
	MSPName       string
	MSPColour     string
	MSPLogoBase64 string // Base64 encoded PNG logo
}

var reportHTMLTmpl = template.Must(template.New("client_report").Parse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>{{.Period}} Security Report - {{.ClientName}}</title></head>
<body style="font-family:system-ui,-apple-system,Segoe UI,sans-serif;color:#111827;background:#f8fafc;padding:24px;">
  <div style="max-width:640px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:24px;">
    {{if .MSPLogoBase64}}
    <div style="text-align:center;margin-bottom:16px;">
      <img src="data:image/png;base64,{{.MSPLogoBase64}}" alt="{{.MSPNameSafe}}" style="max-width:180px;height:auto;border-radius:8px;" />
    </div>
    {{end}}
    <h1 style="margin:0 0 8px 0;font-size:20px;{{if .MSPColour}}color:{{.MSPColour}};{{end}}">{{.Period}} Security Report</h1>
    <p style="margin:0 0 16px 0;color:#475569;">Client: <strong>{{.ClientName}}</strong> &middot; Sent by {{if .MSPNameSafe}}{{.MSPNameSafe}}{{else}}{{.InstallationName}}{{end}} ({{.GeneratedDate}})</p>
    <table style="width:100%;border-collapse:collapse;margin-bottom:16px;">
      <tr><td style="padding:8px;border-bottom:1px solid #e2e8f0;">Managed devices</td><td style="padding:8px;border-bottom:1px solid #e2e8f0;text-align:right;"><strong>{{.OnlineDevices}} / {{.TotalDevices}} online</strong></td></tr>
      <tr><td style="padding:8px;border-bottom:1px solid #e2e8f0;">Average security score</td><td style="padding:8px;border-bottom:1px solid #e2e8f0;text-align:right;"><strong>{{.AveragePostureScore}} / 100</strong></td></tr>
      <tr><td style="padding:8px;border-bottom:1px solid #e2e8f0;">Microsoft Defender active</td><td style="padding:8px;border-bottom:1px solid #e2e8f0;text-align:right;"><strong>{{.DefenderProtectedCount}} / {{.TotalDevices}}</strong></td></tr>
      <tr><td style="padding:8px;border-bottom:1px solid #e2e8f0;">Pending Windows Updates</td><td style="padding:8px;border-bottom:1px solid #e2e8f0;text-align:right;"><strong>{{.PendingUpdatesCount}}</strong></td></tr>
      <tr><td style="padding:8px;">Open alerts (Critical / High / Medium / Low)</td><td style="padding:8px;text-align:right;"><strong>{{.CriticalAlerts}} / {{.HighAlerts}} / {{.MediumAlerts}} / {{.LowAlerts}}</strong></td></tr>
    </table>
    {{if .ConsoleURL}}<p style="margin:0;"><a href="{{.ConsoleURL}}" style="{{if .MSPColour}}color:{{.MSPColour}};{{else}}color:#0f766e;{{end}}">Open Ruru Console</a></p>{{end}}
  </div>
</body>
</html>`))

// RenderClientReport renders sanitized plain-text and auto-escaped HTML
// summaries for a weekly or monthly Client report.
func RenderClientReport(d ClientReportData) (subject string, textBody string, htmlBody string, err error) {
	period := d.Period
	if period != PeriodWeekly && period != PeriodMonthly {
		period = PeriodWeekly
	}
	ts := d.GeneratedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	installName := SanitizeHeader(d.InstallationName)
	if installName == "" {
		installName = "Ruru"
	}
	mspName := SanitizeHeader(d.MSPName)
	if mspName == "" {
		mspName = installName
	}
	clientName := SanitizeHeader(d.ClientName)
	if clientName == "" {
		clientName = "Client"
	}
	consoleURL := SanitizeHeader(d.ConsoleURL)
	if consoleURL != "" && !strings.HasPrefix(consoleURL, "https://") && !strings.HasPrefix(consoleURL, "http://") {
		consoleURL = ""
	}

	subject = fmt.Sprintf("[%s] %s Security Report: %s (Score %d/100)",
		mspName, period, clientName, d.AveragePostureScore)

	textBody = fmt.Sprintf(
		"%s Security Report for %s\nGenerated: %s\nSent by: %s\n\n"+
			"Managed devices: %d online / %d total\n"+
			"Average security score: %d / 100\n"+
			"Microsoft Defender active: %d / %d\n"+
			"Pending Windows Updates: %d\n"+
			"Open alerts: Critical %d, High %d, Medium %d, Low %d\n\n"+
			"Console: %s\n",
		period, clientName, ts.Format("2006-01-02"), mspName,
		d.OnlineDevices, d.TotalDevices,
		d.AveragePostureScore,
		d.DefenderProtectedCount, d.TotalDevices,
		d.PendingUpdatesCount,
		d.CriticalAlerts, d.HighAlerts, d.MediumAlerts, d.LowAlerts,
		consoleURL,
	)

	var htmlBuf bytes.Buffer
	tmplData := struct {
		ClientReportData
		InstallationName string
		ClientName       string
		Period           ReportPeriod
		ConsoleURL       string
		GeneratedDate    string
		MSPNameSafe      string
		MSPColour        string
		MSPLogoBase64    string
	}{
		ClientReportData: d,
		InstallationName: installName,
		ClientName:       clientName,
		Period:           period,
		ConsoleURL:       consoleURL,
		GeneratedDate:    ts.Format("2006-01-02"),
		MSPNameSafe:      mspName,
		MSPColour:        d.MSPColour,
		MSPLogoBase64:    d.MSPLogoBase64,
	}
	if err := reportHTMLTmpl.Execute(&htmlBuf, tmplData); err != nil {
		return "", "", "", fmt.Errorf("mail: render report HTML: %w", err)
	}
	return subject, textBody, htmlBuf.String(), nil
}
