// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// AppControlMode represents the application control enforcement mode.
type AppControlMode string

const (
	AppControlOff     AppControlMode = "off"
	AppControlAudit   AppControlMode = "audit"
	AppControlEnforce AppControlMode = "enforce"
)

// AppControlAllowListEntry represents a single allow list entry.
type AppControlAllowListEntry struct {
	Type         string `json:"type"`          // "publisher", "path", "hash"
	Value        string `json:"value"`         // certificate thumbprint, path, or SHA-256
	FriendlyName string `json:"friendly_name"` // human readable name
}

// AppControlSettings represents the application control settings for a policy template.
type AppControlSettings struct {
	TemplateID       string                     `json:"template_id"`
	TemplateVersion  int64                      `json:"template_version"`
	Mode             AppControlMode             `json:"mode"`
	AuditPeriodDays  int                        `json:"audit_period_days"`
	AuditStartedAt   *time.Time                 `json:"audit_started_at,omitempty"`
	EnforceRequested bool                       `json:"enforce_requested"`
	AllowList        []AppControlAllowListEntry `json:"allow_list"`
	CreatedAt        time.Time                  `json:"created_at"`
	UpdatedAt        time.Time                  `json:"updated_at"`
}

// AppControlSettingsRequest is the input for updating application control settings.
type AppControlSettingsRequest struct {
	Mode            AppControlMode             `json:"mode"`
	AuditPeriodDays int                        `json:"audit_period_days,omitempty"`
	AllowList       []AppControlAllowListEntry `json:"allow_list,omitempty"`
	ChangeSummary   string                     `json:"change_summary"`
	StepUp          *auth.ActionStepUpProof    `json:"stepup,omitempty"`
}

// AppControlAuditEvent represents an application control audit event from a device.
type AppControlAuditEvent struct {
	ID                  string    `json:"id"`
	DeviceID            string    `json:"device_id"`
	DeviceHostname      string    `json:"device_hostname"`
	TemplateID          string    `json:"template_id"`
	TemplateVersion     int64     `json:"template_version"`
	FilePath            string    `json:"file_path"`
	FileHashSHA256      string    `json:"file_hash_sha256,omitempty"`
	PublisherThumbprint string    `json:"publisher_thumbprint,omitempty"`
	RuleType            string    `json:"rule_type"`
	Action              string    `json:"action"`
	ReportedAt          time.Time `json:"reported_at"`
}

// DeviceAppControlState represents the application control state on a device.
type DeviceAppControlState struct {
	DeviceID        string         `json:"device_id"`
	DeviceHostname  string         `json:"device_hostname"`
	TemplateID      string         `json:"template_id"`
	TemplateVersion int64          `json:"template_version"`
	Mode            AppControlMode `json:"mode"`
	WDACPolicyID    string         `json:"wdac_policy_id,omitempty"`
	WDACStatus      string         `json:"wdac_status"`
	LastReportedAt  time.Time      `json:"last_reported_at"`
}

// handleGetAppControlSettings returns the application control settings for a policy template.
func (s *Server) handleGetAppControlSettings(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role == auth.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role cannot view application control settings")
		return
	}

	templateID := r.PathValue("templateID")

	// Verify tenant access to the template
	if !adm.IsMSPScope() {
		tenantID, err := s.deps.Store.GetTemplateTenantID(r.Context(), templateID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusNotFound, "template not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "could not verify template access")
			return
		}
		if !adm.CanAccessTenant(tenantID) {
			writeError(w, http.StatusForbidden, "template not in scope")
			return
		}
	}

	settings, err := s.deps.Store.GetAppControlSettings(r.Context(), templateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// Return default settings if not configured
			writeJSON(w, http.StatusOK, AppControlSettings{
				TemplateID:      templateID,
				Mode:            AppControlOff,
				AuditPeriodDays: 7,
			})
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get application control settings")
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

// handleUpdateAppControlSettings updates the application control settings for a policy template.
func (s *Server) handleUpdateAppControlSettings(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only owner can update application control settings")
		return
	}

	templateID := r.PathValue("templateID")
	if tmpl, err := s.deps.Store.GetPolicyTemplate(r.Context(), templateID); err == nil && tmpl.IsBuiltin {
		writeError(w, http.StatusForbidden, builtinTemplateLockedMsg)
		return
	}
	var req AppControlSettingsRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Validate mode
	if req.Mode != AppControlOff && req.Mode != AppControlAudit && req.Mode != AppControlEnforce {
		writeError(w, http.StatusBadRequest, "invalid mode (must be off, audit, or enforce)")
		return
	}

	// Validate audit period
	if req.AuditPeriodDays < 1 || req.AuditPeriodDays > 30 {
		req.AuditPeriodDays = 7
	}

	// Validate allow list entries
	for i, entry := range req.AllowList {
		entry.Type = strings.ToLower(strings.TrimSpace(entry.Type))
		entry.Value = strings.TrimSpace(entry.Value)
		entry.FriendlyName = strings.TrimSpace(entry.FriendlyName)

		if entry.Type != "publisher" && entry.Type != "path" && entry.Type != "hash" {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("allow_list[%d]: type must be publisher, path, or hash", i))
			return
		}
		if entry.Value == "" {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("allow_list[%d]: value is required", i))
			return
		}
		if entry.Type == "publisher" && len(entry.Value) != 40 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("allow_list[%d]: publisher thumbprint must be 40 hex characters", i))
			return
		}
		if entry.Type == "hash" && len(entry.Value) != 64 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("allow_list[%d]: hash must be 64 hex characters", i))
			return
		}
	}

	// Step up required for enabling enforce mode
	if req.Mode == AppControlEnforce {
		if req.StepUp == nil {
			writeError(w, http.StatusForbidden, "step up required to enable enforce mode")
			return
		}
		// Verify step up
		canonicalTarget := fmt.Sprintf(`{"template_id":"%s","mode":"%s"}`, templateID, AppControlEnforce)
		if err := s.deps.Auth.VerifyActionStepUp(r.Context(), req.StepUp.StepUpID, adm.ID, "", "app_control.enable_enforce", canonicalTarget, req.StepUp.Assertion); err != nil {
			writeError(w, http.StatusForbidden, "step up verification failed")
			return
		}
	}

	// Get existing settings or create new
	existing, err := s.deps.Store.GetAppControlSettings(r.Context(), templateID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "could not get existing application control settings")
		return
	}

	now := time.Now().UTC()
	auditStartedAt := existing.AuditStartedAt
	enforceRequested := false
	existingMode := AppControlMode(existing.Mode)

	// Handle mode transitions
	if existingMode == AppControlAudit && req.Mode == AppControlEnforce {
		// Transition from audit to enforce requires step up (already verified)
		enforceRequested = true
	} else if req.Mode == AppControlAudit && existingMode != AppControlAudit {
		// Starting audit mode
		auditStartedAt = &now
	} else if req.Mode == AppControlOff {
		// Turning off resets audit period
		auditStartedAt = nil
		enforceRequested = false
	}

	// Marshal allow list to JSON
	allowListJSON, _ := json.Marshal(req.AllowList)

	settingsRecord := AppControlSettingsRecord{
		TemplateID:       templateID,
		TemplateVersion:  existing.TemplateVersion,
		Mode:             string(req.Mode),
		AuditPeriodDays:  req.AuditPeriodDays,
		AuditStartedAt:   auditStartedAt,
		EnforceRequested: enforceRequested,
		AllowList:        allowListJSON,
		CreatedAt:        existing.CreatedAt,
		UpdatedAt:        now,
	}
	if settingsRecord.CreatedAt.IsZero() {
		settingsRecord.CreatedAt = now
	}

	updated, err := s.deps.Store.UpdateAppControlSettings(r.Context(), templateID, settingsRecord, req.ChangeSummary, adm.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not update application control settings")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.ID,
		Action: "app_control.settings_updated",
		Target: templateID,
		Details: map[string]string{
			"previous_mode":     string(existingMode),
			"new_mode":          string(req.Mode),
			"audit_period_days": fmt.Sprintf("%d", req.AuditPeriodDays),
			"allow_list_count":  fmt.Sprintf("%d", len(req.AllowList)),
			"change_summary":    req.ChangeSummary,
		},
		At: now,
	})

	writeJSON(w, http.StatusOK, updated)
}

// handleListAppControlAllowList returns the allow list for a policy template.
func (s *Server) handleListAppControlAllowList(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role == auth.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role cannot list allow list")
		return
	}

	templateID := r.PathValue("templateID")
	entries, err := s.deps.Store.ListAppControlAllowList(r.Context(), templateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not list allow list entries")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// handleAddAppControlAllowListEntry adds an entry to the allow list.
func (s *Server) handleAddAppControlAllowListEntry(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only owner can add allow list entries")
		return
	}

	templateID := r.PathValue("templateID")
	if tmpl, err := s.deps.Store.GetPolicyTemplate(r.Context(), templateID); err == nil && tmpl.IsBuiltin {
		writeError(w, http.StatusForbidden, builtinTemplateLockedMsg)
		return
	}
	var entry AppControlAllowListEntry
	if err := decodeJSONStrict(r, &entry); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	entry.Type = strings.ToLower(strings.TrimSpace(entry.Type))
	entry.Value = strings.TrimSpace(entry.Value)
	entry.FriendlyName = strings.TrimSpace(entry.FriendlyName)

	if entry.Type != "publisher" && entry.Type != "path" && entry.Type != "hash" {
		writeError(w, http.StatusBadRequest, "type must be publisher, path, or hash")
		return
	}
	if entry.Value == "" {
		writeError(w, http.StatusBadRequest, "value is required")
		return
	}
	if entry.Type == "publisher" && len(entry.Value) != 40 {
		writeError(w, http.StatusBadRequest, "publisher thumbprint must be 40 hex characters")
		return
	}
	if entry.Type == "hash" && len(entry.Value) != 64 {
		writeError(w, http.StatusBadRequest, "hash must be 64 hex characters")
		return
	}

	created, err := s.deps.Store.AddAppControlAllowListEntry(r.Context(), templateID, entry, adm.ID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			writeError(w, http.StatusConflict, "allow list entry already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not add allow list entry")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.ID,
		Action: "app_control.allow_list_entry_added",
		Target: templateID,
		Details: map[string]string{
			"type":  entry.Type,
			"value": entry.Value,
			"name":  entry.FriendlyName,
		},
		At: time.Now().UTC(),
	})

	writeJSON(w, http.StatusCreated, created)
}

// handleDeleteAppControlAllowListEntry removes an entry from the allow list.
func (s *Server) handleDeleteAppControlAllowListEntry(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only owner can delete allow list entries")
		return
	}

	templateID := r.PathValue("templateID")
	entryID := r.PathValue("entryID")

	if tmpl, err := s.deps.Store.GetPolicyTemplate(r.Context(), templateID); err == nil && tmpl.IsBuiltin {
		writeError(w, http.StatusForbidden, builtinTemplateLockedMsg)
		return
	}

	err := s.deps.Store.DeleteAppControlAllowListEntry(r.Context(), templateID, entryID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "allow list entry not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not delete allow list entry")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.ID,
		Action: "app_control.allow_list_entry_deleted",
		Target: templateID,
		Details: map[string]string{
			"entry_id": entryID,
		},
		At: time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleListAppControlAuditEvents returns audit events for a template or client.
func (s *Server) handleListAppControlAuditEvents(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	clientID := r.PathValue("clientID")
	templateID := r.URL.Query().Get("template_id")
	deviceID := r.URL.Query().Get("device_id")
	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		// #nosec G104 -- limit is capped at 1000, invalid input defaults to 100.
		fmt.Sscanf(l, "%d", &limit)
		if limit > 1000 {
			limit = 1000
		}
	}

	// Check scope
	if !adm.IsMSPScope() {
		if !adm.CanAccessTenant(clientID) {
			writeError(w, http.StatusForbidden, "client not in scope")
			return
		}
	}

	events, err := s.deps.Store.ListAppControlAuditEvents(r.Context(), clientID, templateID, deviceID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list audit events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

// handleListDeviceAppControlState returns the application control state for devices in a client.
func (s *Server) handleListDeviceAppControlState(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	clientID := r.PathValue("clientID")

	// Check scope
	if !adm.IsMSPScope() {
		if !adm.CanAccessTenant(clientID) {
			writeError(w, http.StatusForbidden, "client not in scope")
			return
		}
	}

	states, err := s.deps.Store.ListDeviceAppControlState(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list device application control state")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"states": states})
}

// AppControlSettingsRecord is the database record for application control settings.
type AppControlSettingsRecord struct {
	TemplateID       string
	TemplateVersion  int64
	Mode             string
	AuditPeriodDays  int
	AuditStartedAt   *time.Time
	EnforceRequested bool
	AllowList        json.RawMessage
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// AppControlAllowListRecord is the database record for an allow list entry.
type AppControlAllowListRecord struct {
	ID              string
	TemplateID      string
	TemplateVersion int64
	Type            string
	Value           string
	FriendlyName    string
	CreatedBy       string
	CreatedAt       time.Time
}

// AppControlAuditEventRecord is the database record for an audit event.
type AppControlAuditEventRecord struct {
	ID                  string
	TenantID            string
	DeviceID            string
	TemplateID          string
	TemplateVersion     int64
	FilePath            string
	FileHashSHA256      string
	PublisherThumbprint string
	RuleType            string
	Action              string
	ReportedAt          time.Time
}

// DeviceAppControlStateRecord is the database record for device app control state.
type DeviceAppControlStateRecord struct {
	DeviceID        string
	TenantID        string
	TemplateID      string
	TemplateVersion int64
	Mode            string
	WDACPolicyID    string
	WDACStatus      string
	LastReportedAt  time.Time
	DeviceHostname  string
}
