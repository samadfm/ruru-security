// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"

	"github.com/ruru-security/ruru/internal/report"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/mail"
)

// ReportData types are defined here to avoid import cycles with internal/report

const (
	reportTypeMonthlySecurity   = "monthly_security"
	reportTypeCompliance        = "compliance_evidence"
	reportTypeDeviceInventory   = "device_inventory"
	reportTypePatchStatus       = "patch_status"
	reportTypeAcceptedRisks     = "accepted_risks"
	reportTypeAuditLog          = "audit_log"
	reportTypeMonthlyCompliance = "monthly_compliance"
)

var allowedReportTypes = map[string]bool{
	reportTypeMonthlySecurity:   true,
	reportTypeCompliance:        true,
	reportTypeDeviceInventory:   true,
	reportTypePatchStatus:       true,
	reportTypeAcceptedRisks:     true,
	reportTypeAuditLog:          true,
	reportTypeMonthlyCompliance: true,
}

var allowedReportFormats = map[string]bool{
	"pdf":  true,
	"csv":  true,
	"json": true,
}

// ReportTemplate represents a scheduled report template.
type ReportTemplate struct {
	ID        string          `json:"id"`
	ClientID  string          `json:"client_id"`
	Name      string          `json:"name"`
	Type      string          `json:"type"`
	Config    json.RawMessage `json:"config"`
	Enabled   bool            `json:"enabled"`
	CreatedBy string          `json:"created_by,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// GeneratedReport represents a generated report record.
type GeneratedReport struct {
	ID            string     `json:"id"`
	ClientID      string     `json:"client_id"`
	TemplateID    string     `json:"template_id,omitempty"`
	ReportType    string     `json:"report_type"`
	Status        string     `json:"status"`
	Format        string     `json:"format"`
	FileSizeBytes int64      `json:"file_size_bytes,omitempty"`
	GeneratedBy   string     `json:"generated_by,omitempty"`
	GeneratedAt   time.Time  `json:"generated_at"`
	CompletedAt   *time.Time `json:"completed_at,omitempty"`
	ErrorDetail   string     `json:"error_detail,omitempty"`
	PeriodStart   *time.Time `json:"period_start,omitempty"`
	PeriodEnd     *time.Time `json:"period_end,omitempty"`
}

// ReportDeliveryLog tracks email delivery of reports.
type ReportDeliveryLog struct {
	ID             string     `json:"id"`
	ClientID       string     `json:"client_id"`
	ReportID       string     `json:"report_id"`
	RecipientID    string     `json:"recipient_id"`
	RecipientEmail string     `json:"recipient_email"`
	Status         string     `json:"status"`
	MessageID      string     `json:"message_id,omitempty"`
	ErrorDetail    string     `json:"error_detail,omitempty"`
	AttemptedAt    time.Time  `json:"attempted_at"`
	DeliveredAt    *time.Time `json:"delivered_at,omitempty"`
}

// UsageExport represents a per-Client per-month usage snapshot for MSP billing.
// Includes protected device counts (peak/average), edition type, and features in use.
// This data is exported as CSV and included in PSA integrations (HaloPSA, ConnectWise, Autotask).
// No payment or invoicing logic in the open source product.
type UsageExport struct {
	ID                   string    `json:"id"`
	ClientID             string    `json:"client_id"`
	ClientName           string    `json:"client_name,omitempty"`
	PeriodYear           int       `json:"period_year"`
	PeriodMonth          int       `json:"period_month"`
	ProtectedDevicesPeak int       `json:"protected_devices_peak"`
	ProtectedDevicesAvg  int       `json:"protected_devices_avg"`
	EditionType          string    `json:"edition_type"` // "home" or "business"
	FeaturesInUse        []string  `json:"features_in_use"`
	TotalDevices         int       `json:"total_devices"`
	ComputedAt           time.Time `json:"computed_at"`
}

// MonthlyReportData holds computed data for monthly report.
type MonthlyReportData struct {
	report.MonthlySecurityReportData
}

// ComplianceEvidenceData holds computed data for compliance report.
type ComplianceEvidenceData struct {
	report.ComplianceEvidenceReportData
}

// AcceptedRisksData holds computed data for accepted risks report.
type AcceptedRisksData struct {
	report.AcceptedRisksReportData
}

// MonthlyReportSettings holds the per-Client monthly compliance report configuration.
type MonthlyReportSettings struct {
	ID                  string    `json:"id"`
	ClientID            string    `json:"client_id"`
	Enabled             bool      `json:"enabled"`
	Cadence             string    `json:"cadence"` // "monthly" or "weekly"
	DayOfMonth          int       `json:"day_of_month"`
	DetailLevel         string    `json:"detail_level"` // "executive" or "technical"
	RecipientIDs        []string  `json:"recipient_ids"`
	MSPBrandingOverride bool      `json:"msp_branding_override"`
	CreatedBy           string    `json:"created_by,omitempty"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// MonthlyReportSnapshot represents an immutable monthly compliance report snapshot.
type MonthlyReportSnapshot struct {
	ID           string          `json:"id"`
	ClientID     string          `json:"client_id"`
	PeriodStart  time.Time       `json:"period_start"`
	PeriodEnd    time.Time       `json:"period_end"`
	DetailLevel  string          `json:"detail_level"`
	Interim      bool            `json:"interim"` // true for on-demand interim reports
	JSONData     json.RawMessage `json:"json_data"`
	PDFSHA256    string          `json:"pdf_sha256"`         // hex encoded
	PDFData      []byte          `json:"pdf_data,omitempty"` // omitted in list, included in download
	PDFSizeBytes int64           `json:"pdf_size_bytes"`
	Signature    string          `json:"signature"` // hex encoded
	SignedBy     string          `json:"signed_by"`
	SignedAt     time.Time       `json:"signed_at"`
	GeneratedAt  time.Time       `json:"generated_at"`
}

// MonthlyReportDeliveryLog tracks email delivery of monthly report snapshots.
type MonthlyReportDeliveryLog struct {
	ID             string     `json:"id"`
	ClientID       string     `json:"client_id"`
	SnapshotID     string     `json:"snapshot_id"`
	RecipientID    string     `json:"recipient_id"`
	RecipientEmail string     `json:"recipient_email"`
	Status         string     `json:"status"` // pending, sent, failed, bounced, portal_link
	MessageID      string     `json:"message_id,omitempty"`
	ErrorDetail    string     `json:"error_detail,omitempty"`
	PDFAttached    bool       `json:"pdf_attached"`
	PortalLinkSent bool       `json:"portal_link_sent"`
	AttemptedAt    time.Time  `json:"attempted_at"`
	DeliveredAt    *time.Time `json:"delivered_at,omitempty"`
}

// MonthlyComplianceReportData holds computed data for the monthly compliance report.
type MonthlyComplianceReportData struct {
	report.MonthlySecurityReportData
	// Additional fields for monthly compliance report sections
	EssentialEightGap   []report.ComplianceControlResult `json:"essential_eight_gap"`
	CISGap              []report.ComplianceControlResult `json:"cis_gap"`
	WebProtectionBlocks int                              `json:"web_protection_blocks"`
	AcceptedRisks       []report.AcceptedRiskItem        `json:"accepted_risks"`
	EmailDomainPosture  EmailDomainPostureData           `json:"email_domain_posture"`
	ExternalExposure    ExternalExposureData             `json:"external_exposure"`
	PlainEnglishSummary string                           `json:"plain_english_summary"`
	TopThreeActions     []string                         `json:"top_three_actions"`
}

// EmailDomainPostureData holds email security posture data.
type EmailDomainPostureData struct {
	SPF    string `json:"spf"`    // pass, fail, none
	DKIM   string `json:"dkim"`   // pass, fail, none
	DMARC  string `json:"dmarc"`  // pass, fail, none
	BIMI   string `json:"bimi"`   // pass, fail, none
	MX_TLS string `json:"mx_tls"` // pass, fail, none
}

// ExternalExposureData holds external exposure monitoring data.
type ExternalExposureData struct {
	SubdomainsFound       int             `json:"subdomains_found"`
	LookalikeDomainsFound int             `json:"lookalike_domains_found"`
	CertExpiringSoon      int             `json:"cert_expiring_soon"`
	WeakTLSHosts          int             `json:"weak_tls_hosts"`
	BreachesFound         int             `json:"breaches_found"`
	BreachDetails         []BreachSummary `json:"breach_details"`
}

// BreachSummary holds a summary of a breach from public sources.
type BreachSummary struct {
	Name             string    `json:"name"`
	Date             time.Time `json:"date"`
	DataClasses      []string  `json:"data_classes"`
	AffectedAccounts int       `json:"affected_accounts"`
	Source           string    `json:"source"` // hibp, hudson_rock, leakcheck, etc.
}

// MemStore and PgStore implementations are in store.go and pgstore.go respectively.

// HTTP Handlers ---------------------------------------------------------------

func (s *Server) handleListReportTemplates(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	templates, err := s.deps.Store.ListReportTemplates(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list report templates")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"templates": templates})
}

func (s *Server) handleCreateReportTemplate(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var body struct {
		Name    string          `json:"name"`
		Type    string          `json:"type"`
		Config  json.RawMessage `json:"config"`
		Enabled bool            `json:"enabled"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid template payload")
		return
	}
	if !allowedReportTypes[body.Type] {
		writeError(w, http.StatusBadRequest, "unsupported report type")
		return
	}
	name, err := validateStrictSingleLine("template name", body.Name, 1, 128)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	created, err := s.deps.Store.CreateReportTemplate(r.Context(), ReportTemplate{
		ClientID:  clientID,
		Name:      name,
		Type:      body.Type,
		Config:    body.Config,
		Enabled:   body.Enabled,
		CreatedBy: adm.ID,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create template")
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

// handleGenerateReport generates a report on demand.
func (s *Server) handleGenerateReport(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var body struct {
		ReportType  string          `json:"report_type"`
		Format      string          `json:"format"`
		Config      json.RawMessage `json:"config"`
		PeriodStart string          `json:"period_start,omitempty"`
		PeriodEnd   string          `json:"period_end,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid generate request")
		return
	}
	if !allowedReportTypes[body.ReportType] {
		writeError(w, http.StatusBadRequest, "unsupported report type")
		return
	}
	if !allowedReportFormats[body.Format] {
		writeError(w, http.StatusBadRequest, "unsupported format")
		return
	}
	format := body.Format
	if format == "" {
		format = "pdf"
	}

	_, adm, _ := auth.PrincipalFromContext(r.Context())

	// Create generated report record
	genReport := GeneratedReport{
		ClientID:    clientID,
		ReportType:  body.ReportType,
		Status:      "generating",
		Format:      format,
		GeneratedBy: adm.ID,
		GeneratedAt: time.Now().UTC(),
	}
	if body.PeriodStart != "" {
		if t, err := time.Parse(time.RFC3339, body.PeriodStart); err == nil {
			genReport.PeriodStart = &t
		}
	}
	if body.PeriodEnd != "" {
		if t, err := time.Parse(time.RFC3339, body.PeriodEnd); err == nil {
			genReport.PeriodEnd = &t
		}
	}

	created, err := s.deps.Store.CreateGeneratedReport(r.Context(), genReport)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create report record")
		return
	}

	// Generate report asynchronously
	// #nosec G118 -- Background task with explicit timeout, not request-scoped.
	go func(reportID string) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()

		// Fetch fresh report record to avoid race on captured variable
		reports, _ := s.deps.Store.ListGeneratedReports(ctx, clientID, 1)
		var target *GeneratedReport
		for i := range reports {
			if reports[i].ID == reportID {
				target = &reports[i]
				break
			}
		}
		if target == nil {
			return
		}

		var data []byte
		var genErr error
		var fileSize int64

		client, _ := s.deps.Store.GetClient(ctx, clientID)
		installName, _, _, _, _ := s.deps.Store.GetInstallationMeta(ctx)

		switch body.ReportType {
		case reportTypeMonthlySecurity:
			data, genErr = s.generateMonthlySecurityReport(ctx, clientID, client, installName, target.PeriodStart, target.PeriodEnd)
		case reportTypeCompliance:
			data, genErr = s.generateComplianceEvidenceReport(ctx, clientID, client, installName, adm.Email)
		case reportTypeDeviceInventory:
			data, genErr = s.generateDeviceInventoryReport(ctx, clientID, client, installName, format)
		case reportTypePatchStatus:
			data, genErr = s.generatePatchStatusReport(ctx, clientID, client, installName)
		case reportTypeAcceptedRisks:
			data, genErr = s.generateAcceptedRisksReport(ctx, clientID, client, installName)
		case reportTypeAuditLog:
			data, genErr = s.generateAuditLogReport(ctx, clientID, client, installName, target.PeriodStart, target.PeriodEnd, format)
		default:
			genErr = errors.New("unsupported report type")
		}

		now := time.Now().UTC()
		if genErr != nil {
			// #nosec G706 -- target.ID is a UUID from database, genErr is internal error, both safe for logging.
			log.Printf("report generation failed for %s: %v", target.ID, genErr)
			target.Status = "failed"
			target.ErrorDetail = sanitizeError(genErr)
			target.CompletedAt = &now
			_, _ = s.deps.Store.UpdateGeneratedReport(ctx, *target)
			return
		}

		fileSize = int64(len(data))
		target.Status = "completed"
		target.FileSizeBytes = fileSize
		target.CompletedAt = &now
		_, _ = s.deps.Store.UpdateGeneratedReport(ctx, *target)

		// If email delivery requested, send to recipients
		if body.Config != nil {
			var cfg struct {
				EmailDelivery bool `json:"email_delivery"`
			}
			if json.Unmarshal(body.Config, &cfg) == nil && cfg.EmailDelivery {
				s.deliverReportByEmail(ctx, clientID, *target, data, format, client.Name, installName)
			}
		}
	}(created.ID)

	writeJSON(w, http.StatusAccepted, created)
}

// handleGetGeneratedReport returns a generated report file.
func (s *Server) handleGetGeneratedReport(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	reportID := strings.TrimSpace(r.PathValue("reportID"))

	reports, err := s.deps.Store.ListGeneratedReports(r.Context(), clientID, 100)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load reports")
		return
	}
	var target *GeneratedReport
	for i := range reports {
		if reports[i].ID == reportID {
			target = &reports[i]
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, "report not found")
		return
	}
	if target.Status != "completed" {
		writeError(w, http.StatusConflict, "report not ready")
		return
	}

	// Regenerate the report content on download.
	// NOTE: In production, generated reports should be stored in object storage (S3, filesystem)
	// and fetched by reportID. The file_sha256 and file_size_bytes columns in generated_reports
	// are reserved for that implementation. For now, regeneration ensures the downloaded content
	// matches the current data but may differ from the originally generated report if data changed.
	var data []byte
	var genErr error
	installName, _, _, _, _ := s.deps.Store.GetInstallationMeta(r.Context())
	client, _ := s.deps.Store.GetClient(r.Context(), clientID)

	switch target.ReportType {
	case reportTypeMonthlySecurity:
		data, genErr = s.generateMonthlySecurityReport(r.Context(), clientID, client, installName, target.PeriodStart, target.PeriodEnd)
	case reportTypeCompliance:
		_, adm, _ := auth.PrincipalFromContext(r.Context())
		data, genErr = s.generateComplianceEvidenceReport(r.Context(), clientID, client, installName, adm.Email)
	case reportTypeDeviceInventory:
		data, genErr = s.generateDeviceInventoryReport(r.Context(), clientID, client, installName, target.Format)
	case reportTypePatchStatus:
		data, genErr = s.generatePatchStatusReport(r.Context(), clientID, client, installName)
	case reportTypeAcceptedRisks:
		data, genErr = s.generateAcceptedRisksReport(r.Context(), clientID, client, installName)
	case reportTypeAuditLog:
		data, genErr = s.generateAuditLogReport(r.Context(), clientID, client, installName, target.PeriodStart, target.PeriodEnd, target.Format)
	}

	if genErr != nil {
		writeError(w, http.StatusInternalServerError, "failed to regenerate report")
		return
	}

	filename := fmt.Sprintf("%s-%s-%s.%s", target.ReportType, client.ShortName, target.GeneratedAt.Format("20060102"), target.Format)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Type", contentTypeForFormat(target.Format))
	w.Header().Set("Content-Length", strconv.FormatInt(int64(len(data)), 10))
	w.WriteHeader(http.StatusOK)
	// #nosec G705 -- data is server-generated report content, not user input.
	_, _ = w.Write(data)
}

// handleListGeneratedReports lists generated reports for a client.
func (s *Server) handleListGeneratedReports(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	reports, err := s.deps.Store.ListGeneratedReports(r.Context(), clientID, 50)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list reports")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

// Monthly report settings handlers ---------------------------------------------

// handleGetMonthlyReportSettings returns the monthly report settings for a client.
func (s *Server) handleGetMonthlyReportSettings(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	settings, err := s.deps.Store.GetMonthlyReportSettings(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// Return default settings if not configured
			writeJSON(w, http.StatusOK, MonthlyReportSettings{
				ClientID:    clientID,
				Enabled:     false,
				DayOfMonth:  1,
				DetailLevel: "executive",
			})
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get monthly report settings")
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

// handleUpdateMonthlyReportSettings updates the monthly report settings for a client.
func (s *Server) handleUpdateMonthlyReportSettings(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var body struct {
		Enabled             bool     `json:"enabled"`
		Cadence             string   `json:"cadence"`
		DayOfMonth          int      `json:"day_of_month"`
		DetailLevel         string   `json:"detail_level"`
		RecipientIDs        []string `json:"recipient_ids"`
		MSPBrandingOverride bool     `json:"msp_branding_override"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid settings payload")
		return
	}
	if body.Cadence != "" && body.Cadence != "monthly" && body.Cadence != "weekly" {
		writeError(w, http.StatusBadRequest, "cadence must be monthly or weekly")
		return
	}
	if body.DayOfMonth < 1 || body.DayOfMonth > 28 {
		writeError(w, http.StatusBadRequest, "day_of_month must be between 1 and 28")
		return
	}
	if body.DetailLevel != "executive" && body.DetailLevel != "technical" {
		writeError(w, http.StatusBadRequest, "detail_level must be executive or technical")
		return
	}
	if body.RecipientIDs == nil {
		body.RecipientIDs = []string{}
	}
	// Validate recipient IDs belong to this client
	if len(body.RecipientIDs) > 0 {
		recipients, err := s.deps.Store.ListClientRecipients(r.Context(), clientID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to validate recipients")
			return
		}
		validRecipients := make(map[string]bool)
		for _, r := range recipients {
			validRecipients[r.ID] = true
		}
		for _, id := range body.RecipientIDs {
			if !validRecipients[id] {
				writeError(w, http.StatusBadRequest, "invalid recipient ID")
				return
			}
		}
	}

	_, adm, _ := auth.PrincipalFromContext(r.Context())
	settings, err := s.deps.Store.UpsertMonthlyReportSettings(r.Context(), MonthlyReportSettings{
		ClientID:            clientID,
		Enabled:             body.Enabled,
		Cadence:             body.Cadence,
		DayOfMonth:          body.DayOfMonth,
		DetailLevel:         body.DetailLevel,
		RecipientIDs:        body.RecipientIDs,
		MSPBrandingOverride: body.MSPBrandingOverride,
		CreatedBy:           adm.ID,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update monthly report settings")
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

// Monthly report snapshot handlers ---------------------------------------------

// handleListMonthlyReportSnapshots lists all monthly report snapshots for a client.
func (s *Server) handleListMonthlyReportSnapshots(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	snapshots, err := s.deps.Store.ListMonthlyReportSnapshots(r.Context(), clientID, 50)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list monthly report snapshots")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": snapshots})
}

// handleGetMonthlyReportSnapshot returns a specific monthly report snapshot (with PDF data).
func (s *Server) handleGetMonthlyReportSnapshot(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	snapshotID := strings.TrimSpace(r.PathValue("snapshotID"))

	if !isUUIDLiteral(clientID) || !isUUIDLiteral(snapshotID) {
		writeError(w, http.StatusBadRequest, "invalid client or snapshot ID")
		return
	}

	snapshot, err := s.deps.Store.GetMonthlyReportSnapshot(r.Context(), clientID, snapshotID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "snapshot not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load snapshot")
		return
	}

	// Return snapshot with PDF data for download
	filename := fmt.Sprintf("monthly-compliance-%s-%s-%s.pdf", snapshot.DetailLevel, clientID[:8], snapshot.PeriodStart.Format("20060102"))
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Length", strconv.FormatInt(snapshot.PDFSizeBytes, 10))
	// #nosec G705 -- snapshot.PDFData is server-generated report content, not user input.
	_, _ = w.Write(snapshot.PDFData)
}

// handleGetMonthlyReportSnapshotJSON returns the JSON data of a snapshot.
func (s *Server) handleGetMonthlyReportSnapshotJSON(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	snapshotID := strings.TrimSpace(r.PathValue("snapshotID"))

	if !isUUIDLiteral(clientID) || !isUUIDLiteral(snapshotID) {
		writeError(w, http.StatusBadRequest, "invalid client or snapshot ID")
		return
	}

	snapshot, err := s.deps.Store.GetMonthlyReportSnapshot(r.Context(), clientID, snapshotID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "snapshot not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load snapshot")
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	// #nosec G705 -- snapshot.JSONData is server-generated report content, not user input.
	_, _ = w.Write(snapshot.JSONData)
}

// handleGetMonthlyReportDeliveryLog returns the delivery log for a snapshot.
func (s *Server) handleGetMonthlyReportDeliveryLog(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	snapshotID := strings.TrimSpace(r.PathValue("snapshotID"))

	log, err := s.deps.Store.ListMonthlyReportDeliveryLog(r.Context(), clientID, snapshotID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load delivery log")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"delivery_log": log})
}

// handleGenerateMonthlyInterimReport creates an on-demand interim report for the period so far.
// Rate limited to 5 per Client per day. Requires Owner or MSP Admin role.
func (s *Server) handleGenerateMonthlyInterimReport(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))

	// Check rate limit: max 5 interim reports per client per day
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	clientCtx := WithAgentTenant(r.Context(), clientID)

	// Check if monthly reports are enabled for this client
	settings, err := s.deps.Store.GetMonthlyReportSettings(clientCtx, clientID)
	if err != nil || !settings.Enabled {
		writeError(w, http.StatusConflict, "monthly reports not enabled for this client")
		return
	}

	// Check rate limit
	now := s.nowUTC()
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	dayEnd := dayStart.Add(24 * time.Hour)

	snapshots, err := s.deps.Store.ListMonthlyReportSnapshots(clientCtx, clientID, 20)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check rate limit")
		return
	}

	interimCount := 0
	for _, snap := range snapshots {
		if snap.Interim && snap.GeneratedAt.After(dayStart) && snap.GeneratedAt.Before(dayEnd) {
			interimCount++
		}
	}

	if interimCount >= 5 {
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded: maximum 5 interim reports per day")
		return
	}

	// Calculate period so far based on cadence
	var periodStart, periodEnd time.Time
	if settings.Cadence == "weekly" {
		// Weekly: period from last Monday to now
		daysSinceMonday := int(now.Weekday() - time.Monday)
		if daysSinceMonday < 0 {
			daysSinceMonday += 7
		}
		lastMonday := now.AddDate(0, 0, -daysSinceMonday)
		periodStart = time.Date(lastMonday.Year(), lastMonday.Month(), lastMonday.Day(), 0, 0, 0, 0, time.UTC)
		periodEnd = now
	} else {
		// Monthly: period from first of month to now
		periodStart = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
		periodEnd = now
	}

	// Generate and store interim snapshot
	installName, _, _, _, _ := s.deps.Store.GetInstallationMeta(r.Context())
	client, err := s.deps.Store.GetClient(clientCtx, clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get client")
		return
	}
	snapshot, err := s.createAndStoreMonthlySnapshot(clientCtx, clientID, client, installName, &periodStart, &periodEnd, settings.DetailLevel, adm.ID, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate interim report")
		return
	}

	// Audit log
	_ = s.deps.Store.AppendAudit(clientCtx, AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "monthly_report.interim_generated",
		Target:   snapshot.ID,
		Details: map[string]string{
			"period_start": periodStart.Format(time.RFC3339),
			"period_end":   periodEnd.Format(time.RFC3339),
			"detail_level": settings.DetailLevel,
		},
		At: time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, snapshot)
}

func contentTypeForFormat(format string) string {
	switch format {
	case "pdf":
		return "application/pdf"
	case "csv":
		return "text/csv; charset=utf-8"
	case "json":
		return "application/json; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}

// Report generation implementations -------------------------------------------

const (
	maxReportDevices       = 5000
	maxReportDetections    = 5000
	maxReportAlerts        = 5000
	maxReportExemptions    = 1000
	maxReportPatches       = 5000
	maxAuditLogEntries     = 5000
	maxEmailAttachmentSize = 10 * 1024 * 1024 // 10MB
)

func (s *Server) generateMonthlySecurityReport(ctx context.Context, clientID string, client Client, installName string, periodStart, periodEnd *time.Time) ([]byte, error) {
	now := time.Now().UTC()
	if periodStart == nil {
		// Default to last calendar month
		firstOfThisMonth := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
		periodEnd = &firstOfThisMonth
		periodStartVal := firstOfThisMonth.AddDate(0, -1, 0)
		periodStart = &periodStartVal
	} else if periodEnd == nil {
		periodEndVal := periodStart.AddDate(0, 1, 0).Add(-time.Second)
		periodEnd = &periodEndVal
	}

	devices, err := s.deps.Store.ListDevices(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if len(devices) > maxReportDevices {
		devices = devices[:maxReportDevices]
	}

	// Compute posture trend (weekly snapshots)
	trend := s.computePostureTrend(ctx, clientID, *periodStart, *periodEnd)

	// Device summaries
	deviceSummaries := make([]report.DeviceSummary, 0, len(devices))
	onlineCount := 0
	defenderCount := 0
	pendingUpdates := 0
	criticalUpdates := 0
	importantUpdates := 0
	scoreSum := 0
	measuredCount := 0

	for _, d := range devices {
		if d.Online {
			onlineCount++
		}
		if d.Defender.RealTimeProtection {
			defenderCount++
		}
		pendingUpdates += d.PendingUpdates
		for _, pu := range d.PendingUpdateItems {
			if pu.Severity == "critical" {
				criticalUpdates++
			} else if pu.Severity == "important" {
				importantUpdates++
			}
		}
		if d.PostureMeasured {
			scoreSum += d.PostureScore
			measuredCount++
		}
		deviceSummaries = append(deviceSummaries, report.DeviceSummary{
			Hostname:        d.Hostname,
			OS:              d.OSName,
			OSVersion:       d.OSVersion,
			Status:          d.Status,
			Online:          d.Online,
			LastSeen:        d.LastSeen,
			PostureScore:    d.PostureScore,
			DefenderActive:  d.Defender.RealTimeProtection,
			PendingUpdates:  d.PendingUpdates,
			CriticalUpdates: criticalUpdates,
			AgentVersion:    d.AgentVersion,
		})
	}

	avgScore := 0
	if measuredCount > 0 {
		avgScore = scoreSum / measuredCount
	}

	// Threats in period
	detections, err := s.deps.Store.ListDetections(ctx, clientID, *periodStart, *periodEnd)
	if err != nil {
		return nil, err
	}
	if len(detections) > maxReportDetections {
		detections = detections[:maxReportDetections]
	}
	threatsDetected := len(detections)
	threatsResolved := 0
	for _, det := range detections {
		if det.ActionTaken != "" && det.ActionTaken != "none" {
			threatsResolved++
		}
	}

	// Alerts
	alerts, _ := s.deps.Store.ListAlerts(ctx, clientID)
	if len(alerts) > maxReportAlerts {
		alerts = alerts[:maxReportAlerts]
	}
	criticalAlerts, highAlerts, mediumAlerts, lowAlerts := 0, 0, 0, 0
	for _, a := range alerts {
		if !a.Acknowledged {
			switch a.Severity {
			case "critical":
				criticalAlerts++
			case "high":
				highAlerts++
			case "medium":
				mediumAlerts++
			case "low":
				lowAlerts++
			}
		}
	}

	// Exemptions
	exemptions, _ := s.deps.Store.ListHealthExemptions(ctx, clientID, now)
	if len(exemptions) > maxReportExemptions {
		exemptions = exemptions[:maxReportExemptions]
	}
	openExemptions := 0
	expiringExemptions := 0
	exemptionSummaries := make([]report.ExemptionSummary, 0)
	thirtyDays := now.Add(30 * 24 * time.Hour)
	for _, ex := range exemptions {
		if ex.RevokedAt == nil && ex.ExpiresAt.After(now) {
			openExemptions++
			if ex.ExpiresAt.Before(thirtyDays) {
				expiringExemptions++
			}
			devName := ""
			if ex.DeviceID != "" {
				if dev, err := s.deps.Store.GetDevice(ctx, clientID, ex.DeviceID); err == nil {
					devName = dev.Hostname
				}
			}
			exemptionSummaries = append(exemptionSummaries, report.ExemptionSummary{
				RuleTitle:        ex.RuleTitle,
				DeviceName:       devName,
				Reason:           ex.Reason,
				ExpiresAt:        ex.ExpiresAt,
				DaysRemaining:    int(ex.ExpiresAt.Sub(now).Hours() / 24),
				CompensatingCtrl: ex.CompensatingControl,
			})
		}
	}

	// Top threats
	topThreats := make([]report.ThreatSummary, 0)
	for _, det := range detections {
		if len(topThreats) >= 10 {
			break
		}
		detectedAt, _ := time.Parse(time.RFC3339, det.DetectedAt)
		topThreats = append(topThreats, report.ThreatSummary{
			Date:        detectedAt,
			DeviceName:  det.Hostname,
			ThreatName:  det.ThreatName,
			Severity:    det.Severity,
			ActionTaken: det.ActionTaken,
		})
	}

	// Patch summary
	patches, _ := s.deps.Store.ListPatches(ctx, clientID)
	if len(patches) > maxReportPatches {
		patches = patches[:maxReportPatches]
	}
	patchMap := make(map[string]*report.PatchSummaryItem)
	for _, p := range patches {
		key := p.KB
		if existing, ok := patchMap[key]; ok {
			existing.Count++
			if p.AgeDays > existing.AgeDays {
				existing.AgeDays = p.AgeDays
			}
		} else {
			patchMap[key] = &report.PatchSummaryItem{
				KB:       p.KB,
				Title:    p.Title,
				Severity: p.Severity,
				Count:    1,
				AgeDays:  p.AgeDays,
			}
		}
	}
	patchSummaries := make([]report.PatchSummaryItem, 0, len(patchMap))
	for _, v := range patchMap {
		patchSummaries = append(patchSummaries, *v)
	}
	sort.Slice(patchSummaries, func(i, j int) bool {
		sevOrder := map[string]int{"critical": 0, "important": 1, "moderate": 2, "low": 3}
		if sevOrder[patchSummaries[i].Severity] != sevOrder[patchSummaries[j].Severity] {
			return sevOrder[patchSummaries[i].Severity] < sevOrder[patchSummaries[j].Severity]
		}
		return patchSummaries[i].AgeDays > patchSummaries[j].AgeDays
	})

	data := report.MonthlySecurityReportData{
		InstallationName:       installName,
		ClientName:             client.Name,
		ClientLegalName:        client.LegalName,
		ClientCountry:          client.Country,
		ClientIndustry:         client.Industry,
		PeriodStart:            *periodStart,
		PeriodEnd:              *periodEnd,
		GeneratedAt:            now,
		ConsoleURL:             "", // Would be filled from settings
		TotalDevices:           len(devices),
		OnlineDevices:          onlineCount,
		OfflineDevices:         len(devices) - onlineCount,
		AveragePostureScore:    avgScore,
		PostureScoreTrend:      trend,
		DefenderProtectedCount: defenderCount,
		PendingUpdatesCount:    pendingUpdates,
		CriticalUpdatesCount:   criticalUpdates,
		ImportantUpdatesCount:  importantUpdates,
		ThreatsDetected:        threatsDetected,
		ThreatsResolved:        threatsResolved,
		CriticalAlerts:         criticalAlerts,
		HighAlerts:             highAlerts,
		MediumAlerts:           mediumAlerts,
		LowAlerts:              lowAlerts,
		OpenExemptions:         openExemptions,
		ExemptionsExpiring:     expiringExemptions,
		Devices:                deviceSummaries,
		TopThreats:             topThreats,
		PatchSummary:           patchSummaries,
		Exemptions:             exemptionSummaries,
	}

	return report.GenerateMonthlySecurityReport(data)
}

func (s *Server) computePostureTrend(ctx context.Context, clientID string, start, end time.Time) []report.ScoreTrendPoint {
	pts, err := s.deps.Store.ListScoreHistoryInRange(ctx, clientID, start, end)
	if err != nil {
		return nil
	}
	var trend []report.ScoreTrendPoint
	for _, p := range pts {
		trend = append(trend, report.ScoreTrendPoint{Date: p.RecordedAt, Score: p.AverageScore})
	}
	return trend
}

func (s *Server) generateComplianceEvidenceReport(ctx context.Context, clientID string, client Client, installName, signedBy string) ([]byte, error) {
	// Evaluate Essential Eight controls
	controls, summary := s.evaluateEssentialEight(ctx, clientID)

	data := report.ComplianceEvidenceReportData{
		InstallationName: installName,
		ClientName:       client.Name,
		Framework:        "essential_eight",
		GeneratedAt:      time.Now().UTC(),
		GeneratedBy:      signedBy,
		SignedAt:         time.Now().UTC(),
		SignedBy:         signedBy,
		Controls:         controls,
		Summary:          summary,
	}

	return report.GenerateComplianceEvidenceReport(data)
}

func (s *Server) evaluateEssentialEight(ctx context.Context, clientID string) ([]report.ComplianceControlResult, report.ComplianceSummary) {
	devices, _ := s.deps.Store.ListDevices(ctx, clientID)
	if len(devices) > maxReportDevices {
		devices = devices[:maxReportDevices]
	}
	now := time.Now().UTC()

	// Essential Eight controls mapping to Ruru health rules
	eeControls := []struct {
		id, title, category string
		maturity            int
		rules               []string
	}{
		{"EE-AM-1", "Application Control - Maturity Level 1", "Application Control", 1, []string{"wdac_enforced"}},
		{"EE-AM-2", "Application Control - Maturity Level 2", "Application Control", 2, []string{"wdac_enforced", "wdac_audit_mode"}},
		{"EE-PA-1", "Patch Applications - Maturity Level 1", "Patch Applications", 1, []string{"pending_updates_critical", "pending_updates_important"}},
		{"EE-PA-2", "Patch Applications - Maturity Level 2", "Patch Applications", 2, []string{"pending_updates_critical", "pending_updates_important", "patch_management_process"}},
		{"EE-CM-1", "Configure Microsoft Office Macro Settings - Maturity Level 1", "Office Macros", 1, []string{"office_macros_blocked"}},
		{"EE-UA-1", "User Application Hardening - Maturity Level 1", "User Application Hardening", 1, []string{"asr_rules_baseline"}},
		{"EE-RP-1", "Restrict Administrative Privileges - Maturity Level 1", "Restrict Admin Privs", 1, []string{"local_admin_restricted"}},
		{"EE-MFA-1", "Multi-Factor Authentication - Maturity Level 1", "MFA", 1, []string{"mfa_enforced"}},
		{"EE-REG-1", "Regular Backups - Maturity Level 1", "Backups", 1, []string{"backups_configured"}},
	}

	var controls []report.ComplianceControlResult
	summary := report.ComplianceSummary{TotalControls: len(eeControls)}

	for _, ec := range eeControls {
		control := report.ComplianceControlResult{
			ControlID:    ec.id,
			ControlTitle: ec.title,
			Category:     ec.category,
			Maturity:     ec.maturity,
			Devices:      make([]report.ComplianceDeviceResult, 0, len(devices)),
			OverallPass:  true,
		}

		for _, d := range devices {
			pass := true
			evidenceParts := []string{}
			for _, ruleID := range ec.rules {
				// Check device posture checks for this rule
				rulePass := true
				for _, pc := range d.PostureChecks {
					if pc.ID == ruleID && pc.State == "fail" {
						rulePass = false
						evidenceParts = append(evidenceParts, fmt.Sprintf("%s: %s", pc.Title, pc.Reason))
					}
				}
				if !rulePass {
					pass = false
				} else {
					for _, pc := range d.PostureChecks {
						if pc.ID == ruleID && pc.State == "pass" {
							evidenceParts = append(evidenceParts, fmt.Sprintf("%s: %s", pc.Title, "compliant"))
						}
					}
				}
			}
			result := "pass"
			if !pass {
				result = "fail"
				control.OverallPass = false
				summary.FailCount++
			} else {
				summary.PassCount++
			}
			if len(evidenceParts) == 0 {
				result = "unknown"
				summary.UnknownCount++
				control.OverallPass = false
			}

			control.Devices = append(control.Devices, report.ComplianceDeviceResult{
				DeviceID:   d.ID,
				DeviceName: d.Hostname,
				Result:     result,
				Evidence:   strings.Join(evidenceParts, "; "),
				CheckedAt:  now,
			})
		}
		controls = append(controls, control)
	}

	summary.MaturityLevel = s.computeMaturityLevel(controls)
	return controls, summary
}

func (s *Server) computeMaturityLevel(controls []report.ComplianceControlResult) int {
	// Simplified: count how many maturity levels have all controls passing
	levelPass := map[int]bool{1: true, 2: true, 3: true}
	for _, c := range controls {
		if !c.OverallPass {
			levelPass[c.Maturity] = false
		}
	}
	for lvl := 3; lvl >= 1; lvl-- {
		if levelPass[lvl] {
			return lvl
		}
	}
	return 0
}

func (s *Server) generateDeviceInventoryReport(ctx context.Context, clientID string, client Client, installName, format string) ([]byte, error) {
	devices, err := s.deps.Store.ListDevices(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if len(devices) > maxReportDevices {
		devices = devices[:maxReportDevices]
	}

	deviceSummaries := make([]report.DeviceSummary, 0, len(devices))
	for _, d := range devices {
		deviceSummaries = append(deviceSummaries, report.DeviceSummary{
			Hostname:        d.Hostname,
			OS:              d.OSName,
			OSVersion:       d.OSVersion,
			Status:          d.Status,
			Online:          d.Online,
			LastSeen:        d.LastSeen,
			PostureScore:    d.PostureScore,
			DefenderActive:  d.Defender.RealTimeProtection,
			PendingUpdates:  d.PendingUpdates,
			CriticalUpdates: 0,
			AgentVersion:    d.AgentVersion,
		})
	}

	data := report.DeviceInventoryReportData{
		InstallationName: installName,
		ClientName:       client.Name,
		GeneratedAt:      time.Now().UTC(),
		Devices:          deviceSummaries,
	}

	if format == "csv" {
		return report.GenerateDeviceInventoryCSV(data)
	}
	return report.GenerateDeviceInventoryPDF(data)
}

func (s *Server) generatePatchStatusReport(ctx context.Context, clientID string, client Client, installName string) ([]byte, error) {
	patchesResp, err := s.deps.Store.ListPatches(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if len(patchesResp) > maxReportPatches {
		patchesResp = patchesResp[:maxReportPatches]
	}

	// Summary totals
	// We'll compute from items
	totalDevices := 0
	devicesNeeding := 0
	pendingTotal := 0
	critical := 0
	important := 0
	moderate := 0
	low := 0
	oldestAge := 0
	deviceSet := make(map[string]bool)
	deviceNeedingSet := make(map[string]bool)
	for _, p := range patchesResp {
		pendingTotal++
		deviceSet[p.DeviceID] = true
		deviceNeedingSet[p.DeviceID] = true
		switch strings.ToLower(p.Severity) {
		case "critical":
			critical++
		case "important":
			important++
		case "moderate":
			moderate++
		case "low":
			low++
		}
		if p.AgeDays > oldestAge {
			oldestAge = p.AgeDays
		}
	}
	totalDevices = len(deviceSet)
	devicesNeeding = len(deviceNeedingSet)

	reportItems := make([]report.PatchReportItem, len(patchesResp))
	for i, p := range patchesResp {
		reportItems[i] = report.PatchReportItem{
			ClientID:    p.ClientID,
			ClientName:  p.ClientName,
			DeviceID:    p.DeviceID,
			Hostname:    p.Hostname,
			OSName:      p.OSName,
			OSVersion:   p.OSVersion,
			Online:      p.Online,
			KB:          p.KB,
			Title:       p.Title,
			Severity:    p.Severity,
			PublishedAt: p.PublishedAt,
			AgeDays:     p.AgeDays,
		}
	}

	data := report.PatchStatusReportData{
		InstallationName: installName,
		ClientName:       client.Name,
		GeneratedAt:      time.Now().UTC(),
		Summary: report.PatchSummaryTotals{
			DevicesTotal: totalDevices, DevicesNeedingPatches: devicesNeeding, PendingUpdatesTotal: pendingTotal,
			CriticalCount: critical, ImportantCount: important, ModerateCount: moderate, LowCount: low, OldestAgeDays: oldestAge,
		},
		Items: reportItems,
	}

	return report.GeneratePatchStatusReport(data)
}

func (s *Server) generateAcceptedRisksReport(ctx context.Context, clientID string, client Client, installName string) ([]byte, error) {
	exemptions, err := s.deps.Store.ListHealthExemptions(ctx, clientID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if len(exemptions) > maxReportExemptions {
		exemptions = exemptions[:maxReportExemptions]
	}

	risks := make([]report.AcceptedRiskItem, 0, len(exemptions))
	for _, ex := range exemptions {
		if ex.RevokedAt != nil || ex.ExpiresAt.Before(time.Now().UTC()) {
			continue
		}
		devName := "All devices"
		if ex.DeviceID != "" {
			if dev, err := s.deps.Store.GetDevice(ctx, clientID, ex.DeviceID); err == nil {
				devName = dev.Hostname
			}
		}
		risks = append(risks, report.AcceptedRiskItem{
			ID:                    ex.ID,
			RuleTitle:             ex.RuleTitle,
			DeviceName:            devName,
			RiskDescription:       fmt.Sprintf("Health rule '%s' not met", ex.RuleTitle),
			BusinessJustification: ex.Reason,
			CompensatingControls:  ex.CompensatingControl,
			Approver:              ex.CreatedBy,
			ApprovedAt:            ex.CreatedAt,
			ReviewDate:            ex.ExpiresAt,
			Status:                "active",
			DaysUntilReview:       int(ex.ExpiresAt.Sub(time.Now().UTC()).Hours() / 24),
		})
	}

	data := report.AcceptedRisksReportData{
		InstallationName: installName,
		ClientName:       client.Name,
		GeneratedAt:      time.Now().UTC(),
		Risks:            risks,
	}

	return report.GenerateAcceptedRisksReport(data)
}

func (s *Server) generateAuditLogReport(ctx context.Context, clientID string, client Client, installName string, periodStart, periodEnd *time.Time, format string) ([]byte, error) {
	now := time.Now().UTC()
	if periodStart == nil {
		start := now.AddDate(0, -1, 0)
		periodStart = &start
	}
	if periodEnd == nil {
		periodEnd = &now
	}

	q := AuditQuery{ClientID: clientID, Limit: 1000}
	if q.Limit > maxAuditLogEntries {
		q.Limit = maxAuditLogEntries
	}
	entries, err := s.deps.Store.ListAudit(ctx, q)
	if err != nil {
		return nil, err
	}

	// Filter by date range
	filtered := make([]report.AuditEntry, 0)
	for _, e := range entries {
		if e.At.After(*periodStart) && e.At.Before(*periodEnd) {
			filtered = append(filtered, report.AuditEntry{
				ID:       e.ID,
				ClientID: e.ClientID,
				Actor:    e.Actor,
				Action:   e.Action,
				Target:   e.Target,
				Details:  e.Details,
				At:       e.At,
			})
		}
	}
	if len(filtered) > maxAuditLogEntries {
		filtered = filtered[:maxAuditLogEntries]
	}

	data := report.AuditLogExportData{
		InstallationName: installName,
		ClientName:       client.Name,
		GeneratedAt:      now,
		PeriodStart:      *periodStart,
		PeriodEnd:        *periodEnd,
		Entries:          filtered,
	}

	if format == "csv" {
		return report.GenerateAuditLogCSV(data)
	}
	return report.GenerateAuditLogPDF(data)
}

// generateMonthlyComplianceReport generates the monthly compliance report.
func (s *Server) generateMonthlyComplianceReport(ctx context.Context, clientID string, client Client, installName string, periodStart, periodEnd *time.Time, detailLevel string) ([]byte, error) {
	now := time.Now().UTC()
	if periodStart == nil {
		// Default to last calendar month
		firstOfThisMonth := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
		periodEnd = &firstOfThisMonth
		periodStartVal := firstOfThisMonth.AddDate(0, -1, 0)
		periodStart = &periodStartVal
	} else if periodEnd == nil {
		periodEndVal := periodStart.AddDate(0, 1, 0).Add(-time.Second)
		periodEnd = &periodEndVal
	}

	reportData := s.buildMonthlyComplianceReportData(ctx, clientID, client, installName, periodStart, periodEnd, detailLevel)
	return report.GenerateMonthlyComplianceReport(reportData)
}

// generateMonthlySummaryAndActions creates a plain English summary and top 3 actions.
func (s *Server) generateMonthlySummaryAndActions(data report.MonthlyComplianceReportData, detailLevel string) (string, []string) {
	actions := make([]string, 0)

	// Build summary
	scoreTrend := "stable"
	if len(data.PostureScoreTrend) >= 2 {
		change := data.PostureScoreTrend[len(data.PostureScoreTrend)-1].Score - data.PostureScoreTrend[0].Score
		if change > 0 {
			scoreTrend = fmt.Sprintf("improved by %d points", change)
		} else if change < 0 {
			scoreTrend = fmt.Sprintf("declined by %d points", -change)
		}
	}

	// Calculate maturity level from Essential Eight controls if available, otherwise from posture trend
	maturityLevel := 0
	if len(data.EssentialEightGap) > 0 {
		maturityLevel = s.computeMaturityLevel(data.EssentialEightGap)
	} else if len(data.MonthlySecurityReportData.PostureScoreTrend) > 0 {
		lastScore := data.MonthlySecurityReportData.PostureScoreTrend[len(data.MonthlySecurityReportData.PostureScoreTrend)-1].Score
		maturityLevel = lastScore / 20 // rough maturity
	}

	summary := fmt.Sprintf(
		"During %s, %s maintained an average security posture score of %d/100 (%s). "+
			"%d of %d devices are online. Microsoft Defender is active on %d devices. "+
			"%d Windows updates are pending (%d critical, %d important). "+
			"%d threats were detected and %d resolved. %d alerts remain open. "+
			"%d risk exemptions are active (%d expiring soon). "+
			"Essential Eight maturity level: %d/3. "+
			"%d web protection blocks recorded.",
		data.PeriodStart.Format("January 2006"),
		data.ClientName,
		data.AveragePostureScore,
		scoreTrend,
		data.OnlineDevices, data.TotalDevices,
		data.DefenderProtectedCount,
		data.PendingUpdatesCount, data.CriticalUpdatesCount, data.ImportantUpdatesCount,
		data.ThreatsDetected, data.ThreatsResolved,
		data.CriticalAlerts+data.HighAlerts+data.MediumAlerts+data.LowAlerts,
		data.OpenExemptions, data.ExemptionsExpiring,
		maturityLevel,
		data.WebProtectionBlocks,
	)

	// Top 3 actions
	if data.CriticalUpdatesCount > 0 {
		actions = append(actions, fmt.Sprintf("Deploy %d critical Windows updates", data.CriticalUpdatesCount))
	}
	if data.CriticalAlerts > 0 {
		actions = append(actions, fmt.Sprintf("Investigate %d critical alerts", data.CriticalAlerts))
	}
	if data.OpenExemptions > 0 && data.ExemptionsExpiring > 0 {
		actions = append(actions, fmt.Sprintf("Review %d expiring risk exemptions", data.ExemptionsExpiring))
	}
	if len(actions) < 3 && data.ThreatsDetected > data.ThreatsResolved {
		actions = append(actions, fmt.Sprintf("Resolve %d outstanding threats", data.ThreatsDetected-data.ThreatsResolved))
	}
	if len(actions) < 3 && data.WebProtectionBlocks > 0 {
		actions = append(actions, "Review web protection blocks for false positives")
	}
	if len(actions) < 3 {
		actions = append(actions, "Continue monitoring security posture")
	}

	// Limit to 3
	if len(actions) > 3 {
		actions = actions[:3]
	}

	return summary, actions
}

// Monthly report snapshot creation and delivery --------------------------------

const maxMonthlyReportAttachmentSize = 5 * 1024 * 1024 // 5MB

// createAndStoreMonthlySnapshot generates the report, signs it, and stores as immutable snapshot.
func (s *Server) createAndStoreMonthlySnapshot(ctx context.Context, clientID string, client Client, installName string, periodStart, periodEnd *time.Time, detailLevel string, signedByID string, interim bool) (*MonthlyReportSnapshot, error) {
	// Generate the PDF report
	pdfData, err := s.generateMonthlyComplianceReport(ctx, clientID, client, installName, periodStart, periodEnd, detailLevel)
	if err != nil {
		return nil, fmt.Errorf("generate report: %w", err)
	}

	// Compute PDF SHA-256
	pdfHash := sha256.Sum256(pdfData)
	pdfSHA256 := hex.EncodeToString(pdfHash[:])

	// Create JSON data for reproducibility using the real report data
	reportData := s.buildMonthlyComplianceReportData(ctx, clientID, client, installName, periodStart, periodEnd, detailLevel)
	jsonBytes, err := json.Marshal(reportData)
	if err != nil {
		return nil, fmt.Errorf("marshal json data: %w", err)
	}

	// Sign the snapshot (json_data || pdf_sha256)
	signInput := append(jsonBytes, pdfHash[:]...)
	var signature []byte
	if s.deps.SignReport != nil {
		signature, err = s.deps.SignReport(signInput)
	} else {
		// Fallback placeholder (not for production)
		hash := sha256.Sum256(signInput)
		signature = hash[:]
	}
	if err != nil {
		return nil, fmt.Errorf("sign snapshot: %w", err)
	}

	snapshot := MonthlyReportSnapshot{
		ClientID:     clientID,
		PeriodStart:  *periodStart,
		PeriodEnd:    *periodEnd,
		DetailLevel:  detailLevel,
		Interim:      interim,
		JSONData:     jsonBytes,
		PDFSHA256:    pdfSHA256,
		PDFData:      pdfData,
		PDFSizeBytes: int64(len(pdfData)),
		Signature:    hex.EncodeToString(signature),
		SignedBy:     signedByID,
		SignedAt:     time.Now().UTC(),
		GeneratedAt:  time.Now().UTC(),
	}

	// Store in database
	created, err := s.deps.Store.CreateMonthlyReportSnapshot(ctx, snapshot)
	if err != nil {
		return nil, fmt.Errorf("store snapshot: %w", err)
	}

	return &created, nil
}

// buildMonthlyComplianceReportData builds the full report data structure for storage in the snapshot.
func (s *Server) buildMonthlyComplianceReportData(ctx context.Context, clientID string, client Client, installName string, periodStart, periodEnd *time.Time, detailLevel string) report.MonthlyComplianceReportData {
	now := time.Now().UTC()

	devices, _ := s.deps.Store.ListDevices(ctx, clientID)
	if len(devices) > maxReportDevices {
		devices = devices[:maxReportDevices]
	}

	// Compute posture trend
	trend := s.computePostureTrend(ctx, clientID, *periodStart, *periodEnd)

	// Device summaries
	deviceSummaries := make([]report.DeviceSummary, 0, len(devices))
	onlineCount := 0
	defenderCount := 0
	pendingUpdates := 0
	criticalUpdates := 0
	importantUpdates := 0
	scoreSum := 0
	measuredCount := 0

	for _, d := range devices {
		if d.Online {
			onlineCount++
		}
		if d.Defender.RealTimeProtection {
			defenderCount++
		}
		pendingUpdates += d.PendingUpdates
		for _, pu := range d.PendingUpdateItems {
			if pu.Severity == "critical" {
				criticalUpdates++
			} else if pu.Severity == "important" {
				importantUpdates++
			}
		}
		if d.PostureMeasured {
			scoreSum += d.PostureScore
			measuredCount++
		}
		deviceSummaries = append(deviceSummaries, report.DeviceSummary{
			Hostname:        d.Hostname,
			OS:              d.OSName,
			OSVersion:       d.OSVersion,
			Status:          d.Status,
			Online:          d.Online,
			LastSeen:        d.LastSeen,
			PostureScore:    d.PostureScore,
			DefenderActive:  d.Defender.RealTimeProtection,
			PendingUpdates:  d.PendingUpdates,
			CriticalUpdates: criticalUpdates,
			AgentVersion:    d.AgentVersion,
		})
	}

	avgScore := 0
	if measuredCount > 0 {
		avgScore = scoreSum / measuredCount
	}

	// Threats in period
	detections, _ := s.deps.Store.ListDetections(ctx, clientID, *periodStart, *periodEnd)
	if len(detections) > maxReportDetections {
		detections = detections[:maxReportDetections]
	}
	threatsDetected := len(detections)
	threatsResolved := 0
	for _, det := range detections {
		if det.ActionTaken != "" && det.ActionTaken != "none" {
			threatsResolved++
		}
	}

	// Alerts
	alerts, _ := s.deps.Store.ListAlerts(ctx, clientID)
	if len(alerts) > maxReportAlerts {
		alerts = alerts[:maxReportAlerts]
	}
	criticalAlerts, highAlerts, mediumAlerts, lowAlerts := 0, 0, 0, 0
	for _, a := range alerts {
		if !a.Acknowledged {
			switch a.Severity {
			case "critical":
				criticalAlerts++
			case "high":
				highAlerts++
			case "medium":
				mediumAlerts++
			case "low":
				lowAlerts++
			}
		}
	}

	// Exemptions (accepted risks)
	exemptions, _ := s.deps.Store.ListHealthExemptions(ctx, clientID, now)
	if len(exemptions) > maxReportExemptions {
		exemptions = exemptions[:maxReportExemptions]
	}
	openExemptions := 0
	expiringExemptions := 0
	exemptionSummaries := make([]report.ExemptionSummary, 0)
	acceptedRisks := make([]report.AcceptedRiskItem, 0)
	thirtyDays := now.Add(30 * 24 * time.Hour)
	for _, ex := range exemptions {
		if ex.RevokedAt == nil && ex.ExpiresAt.After(now) {
			openExemptions++
			if ex.ExpiresAt.Before(thirtyDays) {
				expiringExemptions++
			}
			devName := "All devices"
			if ex.DeviceID != "" {
				if dev, err := s.deps.Store.GetDevice(ctx, clientID, ex.DeviceID); err == nil {
					devName = dev.Hostname
				}
			}
			exemptionSummaries = append(exemptionSummaries, report.ExemptionSummary{
				RuleTitle:        ex.RuleTitle,
				DeviceName:       devName,
				Reason:           ex.Reason,
				ExpiresAt:        ex.ExpiresAt,
				DaysRemaining:    int(ex.ExpiresAt.Sub(now).Hours() / 24),
				CompensatingCtrl: ex.CompensatingControl,
			})
			acceptedRisks = append(acceptedRisks, report.AcceptedRiskItem{
				ID:                    ex.ID,
				RuleTitle:             ex.RuleTitle,
				DeviceName:            devName,
				RiskDescription:       fmt.Sprintf("Health rule '%s' not met", ex.RuleTitle),
				BusinessJustification: ex.Reason,
				CompensatingControls:  ex.CompensatingControl,
				Approver:              ex.CreatedBy,
				ApprovedAt:            ex.CreatedAt,
				ReviewDate:            ex.ExpiresAt,
				Status:                "active",
				DaysUntilReview:       int(ex.ExpiresAt.Sub(now).Hours() / 24),
			})
		}
	}

	// Top threats
	topThreats := make([]report.ThreatSummary, 0)
	for _, det := range detections {
		if len(topThreats) >= 10 {
			break
		}
		detectedAt, _ := time.Parse(time.RFC3339, det.DetectedAt)
		topThreats = append(topThreats, report.ThreatSummary{
			Date:        detectedAt,
			DeviceName:  det.Hostname,
			ThreatName:  det.ThreatName,
			Severity:    det.Severity,
			ActionTaken: det.ActionTaken,
		})
	}

	// Patch summary
	patches, _ := s.deps.Store.ListPatches(ctx, clientID)
	if len(patches) > maxReportPatches {
		patches = patches[:maxReportPatches]
	}
	patchMap := make(map[string]*report.PatchSummaryItem)
	for _, p := range patches {
		key := p.KB
		if existing, ok := patchMap[key]; ok {
			existing.Count++
			if p.AgeDays > existing.AgeDays {
				existing.AgeDays = p.AgeDays
			}
		} else {
			patchMap[key] = &report.PatchSummaryItem{
				KB:       p.KB,
				Title:    p.Title,
				Severity: p.Severity,
				Count:    1,
				AgeDays:  p.AgeDays,
			}
		}
	}
	patchSummaries := make([]report.PatchSummaryItem, 0, len(patchMap))
	for _, v := range patchMap {
		patchSummaries = append(patchSummaries, *v)
	}
	sort.Slice(patchSummaries, func(i, j int) bool {
		sevOrder := map[string]int{"critical": 0, "important": 1, "moderate": 2, "low": 3}
		if sevOrder[patchSummaries[i].Severity] != sevOrder[patchSummaries[j].Severity] {
			return sevOrder[patchSummaries[i].Severity] < sevOrder[patchSummaries[j].Severity]
		}
		return patchSummaries[i].AgeDays > patchSummaries[j].AgeDays
	})

	// Essential Eight gap
	eeControls, _ := s.evaluateEssentialEight(ctx, clientID)

	// CIS gap (simplified)
	cisControls := make([]report.ComplianceControlResult, 0)

	// Web protection blocks
	webBlocks := 0
	webRequests, _ := s.deps.Store.ListWebAccessRequests(ctx, clientID, "", now, 1000, 0)
	for _, wr := range webRequests {
		if wr.Source == "category" || wr.Source == "feed" {
			webBlocks++
		}
	}

	// Email domain posture (placeholder)
	emailPosture := report.EmailDomainPostureData{
		SPF:    "unknown",
		DKIM:   "unknown",
		DMARC:  "unknown",
		BIMI:   "unknown",
		MX_TLS: "unknown",
	}

	// External exposure (placeholder)
	externalExposure := report.ExternalExposureData{
		SubdomainsFound:       0,
		LookalikeDomainsFound: 0,
		CertExpiringSoon:      0,
		WeakTLSHosts:          0,
		BreachesFound:         0,
		BreachDetails:         []report.BreachSummary{},
	}

	// Generate plain English summary and top 3 actions
	summary, actions := s.generateMonthlySummaryAndActions(report.MonthlyComplianceReportData{
		MonthlySecurityReportData: report.MonthlySecurityReportData{
			ClientName:             client.Name,
			AveragePostureScore:    avgScore,
			PostureScoreTrend:      trend,
			TotalDevices:           len(devices),
			OnlineDevices:          onlineCount,
			OfflineDevices:         len(devices) - onlineCount,
			DefenderProtectedCount: defenderCount,
			PendingUpdatesCount:    pendingUpdates,
			CriticalUpdatesCount:   criticalUpdates,
			ImportantUpdatesCount:  importantUpdates,
			ThreatsDetected:        threatsDetected,
			ThreatsResolved:        threatsResolved,
			CriticalAlerts:         criticalAlerts,
			HighAlerts:             highAlerts,
			MediumAlerts:           mediumAlerts,
			LowAlerts:              lowAlerts,
			OpenExemptions:         openExemptions,
			ExemptionsExpiring:     expiringExemptions,
		},
		EssentialEightGap:   eeControls,
		WebProtectionBlocks: webBlocks,
		AcceptedRisks:       acceptedRisks,
		EmailDomainPosture:  emailPosture,
		ExternalExposure:    externalExposure,
	}, detailLevel)

	return report.MonthlyComplianceReportData{
		MonthlySecurityReportData: report.MonthlySecurityReportData{
			InstallationName:       installName,
			ClientName:             client.Name,
			ClientLegalName:        client.LegalName,
			ClientCountry:          client.Country,
			ClientIndustry:         client.Industry,
			PeriodStart:            *periodStart,
			PeriodEnd:              *periodEnd,
			GeneratedAt:            now,
			ConsoleURL:             "",
			TotalDevices:           len(devices),
			OnlineDevices:          onlineCount,
			OfflineDevices:         len(devices) - onlineCount,
			AveragePostureScore:    avgScore,
			PostureScoreTrend:      trend,
			DefenderProtectedCount: defenderCount,
			PendingUpdatesCount:    pendingUpdates,
			CriticalUpdatesCount:   criticalUpdates,
			ImportantUpdatesCount:  importantUpdates,
			ThreatsDetected:        threatsDetected,
			ThreatsResolved:        threatsResolved,
			CriticalAlerts:         criticalAlerts,
			HighAlerts:             highAlerts,
			MediumAlerts:           mediumAlerts,
			LowAlerts:              lowAlerts,
			OpenExemptions:         openExemptions,
			ExemptionsExpiring:     expiringExemptions,
			Devices:                deviceSummaries,
			TopThreats:             topThreats,
			PatchSummary:           patchSummaries,
			Exemptions:             exemptionSummaries,
		},
		DetailLevel:         detailLevel,
		EssentialEightGap:   eeControls,
		CISGap:              cisControls,
		WebProtectionBlocks: webBlocks,
		AcceptedRisks:       acceptedRisks,
		EmailDomainPosture:  emailPosture,
		ExternalExposure:    externalExposure,
		PlainEnglishSummary: summary,
		TopThreeActions:     actions,
	}
}

// deliverMonthlySnapshotByEmail sends the monthly report snapshot via email.
func (s *Server) deliverMonthlySnapshotByEmail(ctx context.Context, clientID string, snapshot *MonthlyReportSnapshot, client Client, installName string, mspBranding *MSPBranding, clientEmailSettings *ClientEmailSettings) {
	settings, err := s.deps.Store.GetMonthlyReportSettings(ctx, clientID)
	if err != nil || !settings.Enabled {
		return
	}

	// Get recipients from settings
	recipients, err := s.deps.Store.ListClientRecipients(ctx, clientID)
	if err != nil {
		log.Printf("failed to list recipients for monthly report delivery: %v", err)
		return
	}

	// Filter to only configured recipients
	recipientMap := make(map[string]ClientRecipient)
	for _, r := range recipients {
		recipientMap[r.ID] = r
	}

	var targetRecipients []ClientRecipient
	for _, id := range settings.RecipientIDs {
		if r, ok := recipientMap[id]; ok {
			targetRecipients = append(targetRecipients, r)
		}
	}

	if len(targetRecipients) == 0 {
		return
	}

	// Get SMTP settings
	smtpSettings, _, err := s.deps.Store.GetSMTPSettings(ctx)
	if err != nil || !smtpSettings.Configured {
		log.Printf("SMTP not configured, cannot deliver monthly report")
		return
	}

	password, err := s.deps.Store.GetSMTPPassword(ctx)
	if err != nil {
		log.Printf("failed to decrypt SMTP password: %v", err)
		return
	}

	// Determine from name and reply-to
	fromName := smtpSettings.FromName
	fromAddress := smtpSettings.FromAddress
	replyTo := ""
	if clientEmailSettings != nil && clientEmailSettings.DisplayName != "" {
		fromName = clientEmailSettings.DisplayName
	}
	if clientEmailSettings != nil && clientEmailSettings.ReplyTo != "" {
		replyTo = clientEmailSettings.ReplyTo
	}

	// MSP branding
	mspName := installName
	if mspBranding != nil && mspBranding.HasLogo && len(mspBranding.Logo) > 0 {
		// mspLogoBase64 would be used in HTML email template
		_ = base64.StdEncoding.EncodeToString(mspBranding.Logo)
	}
	if mspBranding != nil && mspBranding.Name != "" {
		mspName = mspBranding.Name
	}
	_ = mspBranding // suppress unused warning

	// If MSP branding override is enabled, use client branding
	if settings.MSPBrandingOverride && clientEmailSettings != nil {
		// Would need client logo here
	}

	for _, rec := range targetRecipients {
		// Check if recipient wants monthly reports
		wantsReport := false
		for _, rt := range rec.ReportTypes {
			if rt == "monthly_executive" || rt == "monthly_technical" {
				wantsReport = true
				break
			}
		}
		if !wantsReport {
			continue
		}

		// Log delivery attempt
		deliveryLog := MonthlyReportDeliveryLog{
			ClientID:       clientID,
			SnapshotID:     snapshot.ID,
			RecipientID:    rec.ID,
			RecipientEmail: rec.Email,
			Status:         "pending",
			AttemptedAt:    time.Now().UTC(),
		}

		detailLevel := snapshot.DetailLevel
		subject := fmt.Sprintf("[%s] Monthly Compliance Report: %s (%s)", mspName, client.Name, cases.Title(language.English).String(detailLevel))
		body := fmt.Sprintf("Please find attached the monthly %s compliance report for %s (period %s to %s).",
			detailLevel, client.Name, snapshot.PeriodStart.Format("2006-01-02"), snapshot.PeriodEnd.Format("2006-01-02"))

		// Determine if PDF should be attached or portal link sent
		pdfAttached := false
		portalLinkSent := false
		var attachments []mail.Attachment

		if int64(len(snapshot.PDFData)) <= maxMonthlyReportAttachmentSize {
			pdfAttached = true
			attachments = []mail.Attachment{{
				Filename:    fmt.Sprintf("monthly-compliance-%s-%s.pdf", detailLevel, snapshot.PeriodStart.Format("20060102")),
				ContentType: "application/pdf",
				Data:        snapshot.PDFData,
			}}
		} else {
			portalLinkSent = true
			consoleBaseURL := s.deps.CanonicalOrigin
			if consoleBaseURL == "" {
				consoleBaseURL = "https://console.example.com"
			}
			body += fmt.Sprintf("\n\nThe PDF report is too large for email attachment. You can download it from the Ruru Console: %s/clients/%s/reports/monthly/snapshots/%s",
				consoleBaseURL, clientID, snapshot.ID)
		}

		err = mail.Send(ctx, mail.SMTPConfig{
			Host:        smtpSettings.Host,
			Port:        smtpSettings.Port,
			TLSMode:     smtpSettings.TLSMode,
			Username:    smtpSettings.Username,
			Password:    password,
			FromName:    fromName,
			FromAddress: fromAddress,
		}, mail.Message{
			To:          rec.Email,
			ReplyTo:     replyTo,
			Subject:     subject,
			Text:        body,
			Attachments: attachments,
		})

		now := time.Now().UTC()
		if err != nil {
			log.Printf("failed to send monthly report email to %s: %v", rec.Email, err)
			deliveryLog.Status = "failed"
			deliveryLog.ErrorDetail = err.Error()
		} else {
			deliveryLog.Status = "sent"
			deliveryLog.PDFAttached = pdfAttached
			deliveryLog.PortalLinkSent = portalLinkSent
			deliveryLog.DeliveredAt = &now
		}

		// Store delivery log
		_, _ = s.deps.Store.CreateMonthlyReportDeliveryLog(ctx, deliveryLog)
	}
}

// Email delivery --------------------------------------------------------------

func (s *Server) deliverReportByEmail(ctx context.Context, clientID string, genReport GeneratedReport, data []byte, format, clientName, installName string) {
	recipients, err := s.deps.Store.ListClientRecipients(ctx, clientID)
	if err != nil {
		log.Printf("failed to list recipients for report delivery: %v", err)
		return
	}

	reportTypeNames := map[string]string{
		reportTypeMonthlySecurity: "Monthly Security Report",
		reportTypeCompliance:      "Compliance Evidence Report",
		reportTypeDeviceInventory: "Device Inventory",
		reportTypePatchStatus:     "Patch Status Report",
		reportTypeAcceptedRisks:   "Accepted Risks Register",
		reportTypeAuditLog:        "Audit Log Export",
	}
	reportTitle := reportTypeNames[genReport.ReportType]
	if reportTitle == "" {
		reportTitle = genReport.ReportType
	}

	for _, rec := range recipients {
		wantsReport := false
		for _, rt := range rec.ReportTypes {
			if rt == "monthly_executive" && genReport.ReportType == reportTypeMonthlySecurity {
				wantsReport = true
				break
			}
			if rt == "health_audit" && (genReport.ReportType == reportTypeCompliance || genReport.ReportType == reportTypeAcceptedRisks) {
				wantsReport = true
				break
			}
			// Add more mappings as needed
		}
		if !wantsReport {
			continue
		}

		// Log delivery attempt
		deliveryLog := ReportDeliveryLog{
			ID:             "", // will be generated
			ClientID:       clientID,
			ReportID:       genReport.ID,
			RecipientID:    rec.ID,
			RecipientEmail: rec.Email,
			Status:         "pending",
			AttemptedAt:    time.Now().UTC(),
		}
		// In production, insert into report_delivery_log table

		// Send email with attachment
		subject := fmt.Sprintf("[%s] %s: %s", installName, reportTitle, clientName)
		body := fmt.Sprintf("Please find attached the %s for %s (generated %s).",
			reportTitle, clientName, genReport.GeneratedAt.Format("2006-01-02"))

		// Enforce max email attachment size
		if int64(len(data)) > maxEmailAttachmentSize {
			// #nosec G706 -- genReport.ID is a UUID from database, len(data) is int, both safe for logging.
			log.Printf("report %s too large for email (%d bytes), skipping delivery", genReport.ID, len(data))
			return
		}

		// Get SMTP settings
		smtpSettings, _, err := s.deps.Store.GetSMTPSettings(ctx)
		if err != nil || !smtpSettings.Configured {
			log.Printf("SMTP not configured, cannot deliver report")
			return
		}

		// Decrypt password
		password, err := s.deps.Store.GetSMTPPassword(ctx)
		if err != nil {
			log.Printf("failed to decrypt SMTP password: %v", err)
			return
		}

		err = mail.Send(ctx, mail.SMTPConfig{
			Host:        smtpSettings.Host,
			Port:        smtpSettings.Port,
			TLSMode:     smtpSettings.TLSMode,
			Username:    smtpSettings.Username,
			Password:    password,
			FromName:    smtpSettings.FromName,
			FromAddress: smtpSettings.FromAddress,
		}, mail.Message{
			To:          rec.Email,
			Subject:     subject,
			Text:        body,
			Attachments: []mail.Attachment{{Filename: fmt.Sprintf("%s-%s.%s", genReport.ReportType, genReport.GeneratedAt.Format("20060102"), format), ContentType: contentTypeForFormat(format), Data: data}},
		})
		if err != nil {
			log.Printf("failed to send report email to %s: %v", rec.Email, err)
			deliveryLog.Status = "failed"
			deliveryLog.ErrorDetail = err.Error()
		} else {
			deliveryLog.Status = "sent"
			now := time.Now().UTC()
			deliveryLog.DeliveredAt = &now
		}
	}
}

// sanitizeError removes internal details from error messages before storing in reports.
func sanitizeError(err error) string {
	msg := err.Error()
	// Remove file paths, SQL, internal details
	msg = regexp.MustCompile(`(?i)(sql|syntax|constraint|duplicate|foreign key)`).ReplaceAllString(msg, "database error")
	msg = regexp.MustCompile(`/[a-zA-Z0-9_/-]+\.go`).ReplaceAllString(msg, "")
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return msg
}

// Scheduled report runner -----------------------------------------------------

// RunScheduledReports checks for due scheduled reports and generates them.
// This should be called periodically (e.g., via cron or a background worker).
func (s *Server) RunScheduledReports(ctx context.Context) error {
	now := s.nowUTC()

	// Get all clients (MSP scope)
	clients, err := s.deps.Store.ListClients(auth.WithPrincipal(ctx, &auth.Session{ID: "system-scheduler"}, &auth.Admin{ID: "system-scheduler", Role: auth.RoleOwner}))
	if err != nil {
		return fmt.Errorf("list clients: %w", err)
	}

	for _, client := range clients {
		clientCtx := WithAgentTenant(ctx, client.ID)

		// Check monthly compliance report settings
		settings, err := s.deps.Store.GetMonthlyReportSettings(clientCtx, client.ID)
		if err != nil || !settings.Enabled {
			continue
		}

		var periodStart, periodEnd time.Time
		var shouldRun bool

		if settings.Cadence == "weekly" {
			// Weekly: run every Monday, covering previous 7 days (Monday to Sunday)
			if now.Weekday() != time.Monday {
				continue
			}
			// Period is the previous week: Monday to Sunday
			// Find the most recent Monday before now
			daysSinceMonday := int(now.Weekday() - time.Monday)
			if daysSinceMonday < 0 {
				daysSinceMonday += 7
			}
			lastMonday := now.AddDate(0, 0, -daysSinceMonday)
			periodStart = time.Date(lastMonday.Year(), lastMonday.Month(), lastMonday.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -7)
			periodEnd = time.Date(lastMonday.Year(), lastMonday.Month(), lastMonday.Day(), 0, 0, 0, 0, time.UTC).Add(-time.Second)
			shouldRun = true
		} else {
			// Monthly (default): run on day_of_month, covering previous calendar month
			if now.Day() != settings.DayOfMonth {
				continue
			}
			periodStart = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -1, 0)
			periodEnd = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).Add(-time.Second)
			shouldRun = true
		}

		if !shouldRun {
			continue
		}

		// Check if we already generated a snapshot for this period
		snapshots, err := s.deps.Store.ListMonthlyReportSnapshots(clientCtx, client.ID, 10)
		if err != nil {
			log.Printf("failed to list snapshots for client %s: %v", client.ID, err)
			continue
		}

		alreadyGenerated := false
		for _, snap := range snapshots {
			if !snap.Interim && snap.PeriodStart.Equal(periodStart) && snap.PeriodEnd.Equal(periodEnd) && snap.DetailLevel == settings.DetailLevel {
				alreadyGenerated = true
				break
			}
		}

		if alreadyGenerated {
			continue
		}

		// Generate and store snapshot
		installName, _, _, _, _ := s.deps.Store.GetInstallationMeta(ctx)
		// signed_by is NULL for scheduled system runs (see migration 0045)

		snapshot, err := s.createAndStoreMonthlySnapshot(clientCtx, client.ID, client, installName, &periodStart, &periodEnd, settings.DetailLevel, "", false)
		if err != nil {
			log.Printf("failed to create monthly snapshot for client %s: %v", client.ID, err)
			continue
		}

		// Get MSP branding and client email settings for delivery
		mspBranding, _ := s.deps.Store.GetMSPBranding(clientCtx)
		clientEmailSettings, _ := s.deps.Store.GetClientEmailSettings(clientCtx, client.ID)

		// Deliver via email
		s.deliverMonthlySnapshotByEmail(clientCtx, client.ID, snapshot, client, installName, &mspBranding, &clientEmailSettings)
	}

	return nil
}
