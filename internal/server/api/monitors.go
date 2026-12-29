// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/exposure"
)

// --- Monitor Template HTTP handlers ---

func (s *Server) handleListMonitorTemplates(w http.ResponseWriter, r *http.Request) {
	_, admin, ok := auth.PrincipalFromContext(r.Context())
	if !ok || admin == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !admin.IsMSPScope() {
		writeError(w, http.StatusForbidden, "only Owner or MSP Admin can list monitor templates")
		return
	}
	if len(admin.TenantIDs) == 0 {
		writeError(w, http.StatusForbidden, "no tenant scope available")
		return
	}

	items, err := s.deps.Store.ListMonitorTemplates(r.Context(), admin.TenantIDs)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list monitor templates")
		return
	}

	// Enrich with monitor counts
	type enrichedTemplate struct {
		MonitorTemplate
		MonitorCount int `json:"monitor_count"`
	}
	enriched := make([]enrichedTemplate, 0, len(items))
	for _, t := range items {
		monitors, _ := s.deps.Store.ListTemplateMonitors(r.Context(), t.ID)
		enriched = append(enriched, enrichedTemplate{
			MonitorTemplate: t,
			MonitorCount:    len(monitors),
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{"templates": enriched})
}

func (s *Server) handleGetMonitorTemplate(w http.ResponseWriter, r *http.Request) {
	_, admin, ok := auth.PrincipalFromContext(r.Context())
	if !ok || admin == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !admin.IsMSPScope() {
		writeError(w, http.StatusForbidden, "only Owner or MSP Admin can view monitor templates")
		return
	}
	if len(admin.TenantIDs) == 0 {
		writeError(w, http.StatusForbidden, "no tenant scope available")
		return
	}

	templateID := strings.TrimSpace(r.PathValue("templateID"))
	t, err := s.deps.Store.GetMonitorTemplate(r.Context(), admin.TenantIDs, templateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "monitor template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load monitor template")
		return
	}

	monitors, _ := s.deps.Store.ListTemplateMonitors(r.Context(), templateID)
	writeJSON(w, http.StatusOK, map[string]any{
		"template": t,
		"monitors": monitors,
	})
}

func (s *Server) handleCreateMonitorTemplate(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || !adm.IsMSPScope() {
		writeError(w, http.StatusForbidden, "only the Owner or MSP Admin can create monitor templates")
		return
	}
	if len(adm.TenantIDs) == 0 {
		writeError(w, http.StatusForbidden, "no tenant scope available")
		return
	}

	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid template payload")
		return
	}

	name, err := validateStrictSingleLine("template name", body.Name, 1, 128)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	description := clip(strings.TrimSpace(body.Description), 1000)

	created, err := s.deps.Store.CreateMonitorTemplate(r.Context(), MonitorTemplate{
		TenantID:    adm.TenantIDs[0],
		Name:        name,
		Description: description,
		IsBuiltin:   false,
	}, adm.Email, adm.ID)
	if err != nil {
		if errors.Is(err, ErrConflict) {
			writeError(w, http.StatusConflict, "A template with that name already exists.")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create monitor template")
		return
	}

	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateMonitorTemplate(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || !adm.IsMSPScope() {
		writeError(w, http.StatusForbidden, "only the Owner or MSP Admin can update monitor templates")
		return
	}

	templateID := strings.TrimSpace(r.PathValue("templateID"))
	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid template payload")
		return
	}

	name, err := validateStrictSingleLine("template name", body.Name, 1, 128)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	description := clip(strings.TrimSpace(body.Description), 1000)

	existing, err := s.deps.Store.GetMonitorTemplate(r.Context(), adm.TenantIDs, templateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "monitor template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load monitor template")
		return
	}
	if existing.IsBuiltin {
		writeError(w, http.StatusForbidden, "builtin templates cannot be modified")
		return
	}

	updated, err := s.deps.Store.UpdateMonitorTemplate(r.Context(), MonitorTemplate{
		ID:          existing.ID,
		TenantID:    existing.TenantID,
		Name:        name,
		Description: description,
		IsBuiltin:   existing.IsBuiltin,
		CreatedBy:   existing.CreatedBy,
		CreatedByID: existing.CreatedByID,
		CreatedAt:   existing.CreatedAt,
		Version:     existing.Version,
	}, adm.Email)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "monitor template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update monitor template")
		return
	}

	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteMonitorTemplate(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || !adm.IsMSPScope() {
		writeError(w, http.StatusForbidden, "only the Owner or MSP Admin can delete monitor templates")
		return
	}

	templateID := strings.TrimSpace(r.PathValue("templateID"))
	if err := s.deps.Store.DeleteMonitorTemplate(r.Context(), templateID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "monitor template not found")
			return
		}
		if strings.Contains(err.Error(), "builtin") {
			writeError(w, http.StatusForbidden, "builtin templates cannot be deleted")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete monitor template")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": templateID})
}

// --- Template Monitor HTTP handlers ---

func (s *Server) handleListTemplateMonitors(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || !adm.IsMSPScope() {
		writeError(w, http.StatusForbidden, "only Owner or MSP Admin can list template monitors")
		return
	}
	if len(adm.TenantIDs) == 0 {
		writeError(w, http.StatusForbidden, "no tenant scope available")
		return
	}
	tenantID := adm.TenantIDs[0]

	templateID := strings.TrimSpace(r.PathValue("templateID"))
	template, err := s.deps.Store.GetMonitorTemplate(r.Context(), adm.TenantIDs, templateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "monitor template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load monitor template")
		return
	}
	if template.TenantID != tenantID {
		writeError(w, http.StatusForbidden, "monitor template not found")
		return
	}

	monitors, err := s.deps.Store.ListTemplateMonitors(r.Context(), templateID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list template monitors")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"monitors": monitors})
}

func (s *Server) handleCreateTemplateMonitor(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || !adm.IsMSPScope() {
		writeError(w, http.StatusForbidden, "only Owner or MSP Admin can create template monitors")
		return
	}
	if len(adm.TenantIDs) == 0 {
		writeError(w, http.StatusForbidden, "no tenant scope available")
		return
	}
	tenantID := adm.TenantIDs[0]

	templateID := strings.TrimSpace(r.PathValue("templateID"))
	template, err := s.deps.Store.GetMonitorTemplate(r.Context(), adm.TenantIDs, templateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "monitor template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load monitor template")
		return
	}
	if template.TenantID != tenantID {
		writeError(w, http.StatusForbidden, "monitor template not found")
		return
	}

	var body struct {
		Kind                 string `json:"kind"`
		Label                string `json:"label"`
		OfflineMinutes       *int   `json:"offline_minutes,omitempty"`
		OfflineGraceMinutes  *int   `json:"offline_grace_minutes,omitempty"`
		DiskMount            string `json:"disk_mount,omitempty"`
		DiskFreePct          *int   `json:"disk_free_pct,omitempty"`
		CPUPct               *int   `json:"cpu_pct,omitempty"`
		CPUDurationMin       *int   `json:"cpu_duration_min,omitempty"`
		MemoryPct            *int   `json:"memory_pct,omitempty"`
		MemoryDurationMin    *int   `json:"memory_duration_min,omitempty"`
		ServiceName          string `json:"service_name,omitempty"`
		FailedSignInsCount   *int   `json:"failed_signins_count,omitempty"`
		FailedSignInsWindowM *int   `json:"failed_signins_window_m,omitempty"`
		Severity             string `json:"severity"`
		Enabled              bool   `json:"enabled"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid monitor payload")
		return
	}

	kind := strings.TrimSpace(body.Kind)
	validKinds := map[string]bool{
		"offline": true, "disk": true, "cpu": true, "memory": true,
		"service": true, "failed_signins": true, "defender": true,
	}
	if !validKinds[kind] {
		writeError(w, http.StatusBadRequest, "invalid monitor kind")
		return
	}

	label, err := validateStrictSingleLine("monitor label", body.Label, 1, 128)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	severity := strings.ToLower(strings.TrimSpace(body.Severity))
	validSeverities := map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
	if severity == "" {
		severity = "medium"
	}
	if !validSeverities[severity] {
		writeError(w, http.StatusBadRequest, "severity must be low, medium, high, or critical")
		return
	}

	// Validate kind-specific fields
	switch kind {
	case "offline":
		if body.OfflineMinutes == nil || *body.OfflineMinutes < 1 || *body.OfflineMinutes > 1440 {
			writeError(w, http.StatusBadRequest, "offline_minutes must be between 1 and 1440")
			return
		}
		if body.OfflineGraceMinutes != nil && (*body.OfflineGraceMinutes < 1 || *body.OfflineGraceMinutes > 1440) {
			writeError(w, http.StatusBadRequest, "offline_grace_minutes must be between 1 and 1440")
			return
		}
	case "disk":
		if body.DiskMount == "" {
			writeError(w, http.StatusBadRequest, "disk_mount is required for disk monitors")
			return
		}
		if body.DiskFreePct == nil || *body.DiskFreePct < 1 || *body.DiskFreePct > 99 {
			writeError(w, http.StatusBadRequest, "disk_free_pct must be between 1 and 99")
			return
		}
	case "cpu":
		if body.CPUPct == nil || *body.CPUPct < 1 || *body.CPUPct > 100 {
			writeError(w, http.StatusBadRequest, "cpu_pct must be between 1 and 100")
			return
		}
		if body.CPUDurationMin == nil || *body.CPUDurationMin < 1 || *body.CPUDurationMin > 1440 {
			writeError(w, http.StatusBadRequest, "cpu_duration_min must be between 1 and 1440")
			return
		}
	case "memory":
		if body.MemoryPct == nil || *body.MemoryPct < 1 || *body.MemoryPct > 100 {
			writeError(w, http.StatusBadRequest, "memory_pct must be between 1 and 100")
			return
		}
		if body.MemoryDurationMin == nil || *body.MemoryDurationMin < 1 || *body.MemoryDurationMin > 1440 {
			writeError(w, http.StatusBadRequest, "memory_duration_min must be between 1 and 1440")
			return
		}
	case "service":
		if body.ServiceName == "" {
			writeError(w, http.StatusBadRequest, "service_name is required for service monitors")
			return
		}
	case "failed_signins":
		if body.FailedSignInsCount == nil || *body.FailedSignInsCount < 1 || *body.FailedSignInsCount > 1000 {
			writeError(w, http.StatusBadRequest, "failed_signins_count must be between 1 and 1000")
			return
		}
		if body.FailedSignInsWindowM == nil || *body.FailedSignInsWindowM < 1 || *body.FailedSignInsWindowM > 1440 {
			writeError(w, http.StatusBadRequest, "failed_signins_window_m must be between 1 and 1440")
			return
		}
	case "defender":
		// No extra fields needed
	}

	created, err := s.deps.Store.CreateTemplateMonitor(r.Context(), TemplateMonitor{
		TemplateID:           templateID,
		Kind:                 MonitorKind(kind),
		Label:                label,
		OfflineMinutes:       body.OfflineMinutes,
		OfflineGraceMinutes:  body.OfflineGraceMinutes,
		DiskMount:            clip(strings.TrimSpace(body.DiskMount), 256),
		DiskFreePct:          body.DiskFreePct,
		CPUPct:               body.CPUPct,
		CPUDurationMin:       body.CPUDurationMin,
		MemoryPct:            body.MemoryPct,
		MemoryDurationMin:    body.MemoryDurationMin,
		ServiceName:          clip(strings.TrimSpace(body.ServiceName), 256),
		FailedSignInsCount:   body.FailedSignInsCount,
		FailedSignInsWindowM: body.FailedSignInsWindowM,
		Severity:             severity,
		Enabled:              body.Enabled,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create template monitor")
		return
	}

	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateTemplateMonitor(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || !adm.IsMSPScope() {
		writeError(w, http.StatusForbidden, "only Owner or MSP Admin can update template monitors")
		return
	}
	if len(adm.TenantIDs) == 0 {
		writeError(w, http.StatusForbidden, "no tenant scope available")
		return
	}
	tenantID := adm.TenantIDs[0]

	templateID := strings.TrimSpace(r.PathValue("templateID"))
	monitorID := strings.TrimSpace(r.PathValue("monitorID"))

	template, err := s.deps.Store.GetMonitorTemplate(r.Context(), adm.TenantIDs, templateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "monitor template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load monitor template")
		return
	}
	if template.TenantID != tenantID {
		writeError(w, http.StatusForbidden, "monitor template not found")
		return
	}

	var body struct {
		Label                *string `json:"label,omitempty"`
		Kind                 string  `json:"kind,omitempty"`
		OfflineMinutes       *int    `json:"offline_minutes,omitempty"`
		OfflineGraceMinutes  *int    `json:"offline_grace_minutes,omitempty"`
		DiskMount            *string `json:"disk_mount,omitempty"`
		DiskFreePct          *int    `json:"disk_free_pct,omitempty"`
		CPUPct               *int    `json:"cpu_pct,omitempty"`
		CPUDurationMin       *int    `json:"cpu_duration_min,omitempty"`
		MemoryPct            *int    `json:"memory_pct,omitempty"`
		MemoryDurationMin    *int    `json:"memory_duration_min,omitempty"`
		ServiceName          *string `json:"service_name,omitempty"`
		FailedSignInsCount   *int    `json:"failed_signins_count,omitempty"`
		FailedSignInsWindowM *int    `json:"failed_signins_window_m,omitempty"`
		Severity             *string `json:"severity,omitempty"`
		Enabled              *bool   `json:"enabled,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid monitor payload")
		return
	}

	existingMonitors, err := s.deps.Store.ListTemplateMonitors(r.Context(), templateID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load template monitors")
		return
	}
	var existing *TemplateMonitor
	for i := range existingMonitors {
		if existingMonitors[i].ID == monitorID {
			existing = &existingMonitors[i]
			break
		}
	}
	if existing == nil {
		writeError(w, http.StatusNotFound, "monitor not found")
		return
	}

	if body.Label != nil {
		label, err := validateStrictSingleLine("monitor label", *body.Label, 1, 128)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		existing.Label = label
	}
	if body.Kind != "" {
		kind := strings.TrimSpace(body.Kind)
		validKinds := map[string]bool{
			"offline": true, "disk": true, "cpu": true, "memory": true,
			"service": true, "failed_signins": true, "defender": true,
		}
		if !validKinds[kind] {
			writeError(w, http.StatusBadRequest, "invalid monitor kind")
			return
		}
		existing.Kind = MonitorKind(kind)
	}
	if body.OfflineMinutes != nil {
		if *body.OfflineMinutes < 1 || *body.OfflineMinutes > 1440 {
			writeError(w, http.StatusBadRequest, "offline_minutes must be between 1 and 1440")
			return
		}
		existing.OfflineMinutes = body.OfflineMinutes
	}
	if body.OfflineGraceMinutes != nil {
		if *body.OfflineGraceMinutes < 1 || *body.OfflineGraceMinutes > 1440 {
			writeError(w, http.StatusBadRequest, "offline_grace_minutes must be between 1 and 1440")
			return
		}
		existing.OfflineGraceMinutes = body.OfflineGraceMinutes
	}
	if body.DiskMount != nil {
		existing.DiskMount = clip(strings.TrimSpace(*body.DiskMount), 256)
	}
	if body.DiskFreePct != nil {
		if *body.DiskFreePct < 1 || *body.DiskFreePct > 99 {
			writeError(w, http.StatusBadRequest, "disk_free_pct must be between 1 and 99")
			return
		}
		existing.DiskFreePct = body.DiskFreePct
	}
	if body.CPUPct != nil {
		if *body.CPUPct < 1 || *body.CPUPct > 100 {
			writeError(w, http.StatusBadRequest, "cpu_pct must be between 1 and 100")
			return
		}
		existing.CPUPct = body.CPUPct
	}
	if body.CPUDurationMin != nil {
		if *body.CPUDurationMin < 1 || *body.CPUDurationMin > 1440 {
			writeError(w, http.StatusBadRequest, "cpu_duration_min must be between 1 and 1440")
			return
		}
		existing.CPUDurationMin = body.CPUDurationMin
	}
	if body.MemoryPct != nil {
		if *body.MemoryPct < 1 || *body.MemoryPct > 100 {
			writeError(w, http.StatusBadRequest, "memory_pct must be between 1 and 100")
			return
		}
		existing.MemoryPct = body.MemoryPct
	}
	if body.MemoryDurationMin != nil {
		if *body.MemoryDurationMin < 1 || *body.MemoryDurationMin > 1440 {
			writeError(w, http.StatusBadRequest, "memory_duration_min must be between 1 and 1440")
			return
		}
		existing.MemoryDurationMin = body.MemoryDurationMin
	}
	if body.ServiceName != nil {
		existing.ServiceName = clip(strings.TrimSpace(*body.ServiceName), 256)
	}
	if body.FailedSignInsCount != nil {
		if *body.FailedSignInsCount < 1 || *body.FailedSignInsCount > 1000 {
			writeError(w, http.StatusBadRequest, "failed_signins_count must be between 1 and 1000")
			return
		}
		existing.FailedSignInsCount = body.FailedSignInsCount
	}
	if body.FailedSignInsWindowM != nil {
		if *body.FailedSignInsWindowM < 1 || *body.FailedSignInsWindowM > 1440 {
			writeError(w, http.StatusBadRequest, "failed_signins_window_m must be between 1 and 1440")
			return
		}
		existing.FailedSignInsWindowM = body.FailedSignInsWindowM
	}
	if body.Severity != nil {
		severity := strings.ToLower(strings.TrimSpace(*body.Severity))
		validSeverities := map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
		if !validSeverities[severity] {
			writeError(w, http.StatusBadRequest, "severity must be low, medium, high, or critical")
			return
		}
		existing.Severity = severity
	}
	if body.Enabled != nil {
		existing.Enabled = *body.Enabled
	}

	updated, err := s.deps.Store.UpdateTemplateMonitor(r.Context(), *existing)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "monitor not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update template monitor")
		return
	}

	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteTemplateMonitor(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || !adm.IsMSPScope() {
		writeError(w, http.StatusForbidden, "only Owner or MSP Admin can delete template monitors")
		return
	}
	if len(adm.TenantIDs) == 0 {
		writeError(w, http.StatusForbidden, "no tenant scope available")
		return
	}
	tenantID := adm.TenantIDs[0]

	templateID := strings.TrimSpace(r.PathValue("templateID"))
	monitorID := strings.TrimSpace(r.PathValue("monitorID"))

	template, err := s.deps.Store.GetMonitorTemplate(r.Context(), adm.TenantIDs, templateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "monitor template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load monitor template")
		return
	}
	if template.TenantID != tenantID {
		writeError(w, http.StatusForbidden, "monitor template not found")
		return
	}

	if err := s.deps.Store.DeleteTemplateMonitor(r.Context(), templateID, monitorID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "monitor not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete template monitor")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": monitorID})
}

// --- Notification Channel HTTP handlers ---

func (s *Server) handleListNotificationChannels(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	channels, err := s.deps.Store.ListNotificationChannels(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list notification channels")
		return
	}

	// Never return encrypted secrets
	for i := range channels {
		channels[i].WebhookURLEnc = ""
		channels[i].PSAConfigEnc = ""
		channels[i].HMACSecretEnc = ""
	}

	writeJSON(w, http.StatusOK, map[string]any{"channels": channels})
}

func (s *Server) handleCreateNotificationChannel(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var body struct {
		ChannelType string `json:"channel_type"`
		Name        string `json:"name"`
		WebhookURL  string `json:"webhook_url,omitempty"`
		PSAConfig   string `json:"psa_config,omitempty"`
		HMACSecret  string `json:"hmac_secret,omitempty"`
		Enabled     bool   `json:"enabled"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid channel payload")
		return
	}

	channelType := strings.TrimSpace(body.ChannelType)
	validTypes := map[string]bool{
		"email": true, "teams": true, "slack": true, "webhook": true,
		"halopsa": true, "connectwise": true, "autotask": true,
	}
	if !validTypes[channelType] {
		writeError(w, http.StatusBadRequest, "invalid channel type")
		return
	}

	name, err := validateStrictSingleLine("channel name", body.Name, 1, 128)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// For webhook/PSA types, webhook_url or psa_config is required
	if (channelType == "webhook" || channelType == "teams" || channelType == "slack" ||
		channelType == "halopsa" || channelType == "connectwise" || channelType == "autotask") &&
		strings.TrimSpace(body.WebhookURL) == "" && strings.TrimSpace(body.PSAConfig) == "" {
		writeError(w, http.StatusBadRequest, "webhook_url or psa_config is required for this channel type")
		return
	}

	created, err := s.deps.Store.CreateNotificationChannel(r.Context(), NotificationChannel{
		TenantID:      clientID,
		ChannelType:   NotificationChannelType(channelType),
		Name:          name,
		WebhookURLEnc: body.WebhookURL,
		PSAConfigEnc:  body.PSAConfig,
		HMACSecretEnc: body.HMACSecret,
		Enabled:       body.Enabled,
	}, adm.Email, adm.ID)
	if err != nil {
		if errors.Is(err, ErrConflict) {
			writeError(w, http.StatusConflict, "A channel with that name already exists for this Client.")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create notification channel")
		return
	}

	// Don't return encrypted secrets
	created.WebhookURLEnc = ""
	created.PSAConfigEnc = ""
	created.HMACSecretEnc = ""

	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateNotificationChannel(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	channelID := strings.TrimSpace(r.PathValue("channelID"))

	var body struct {
		Name        *string `json:"name,omitempty"`
		ChannelType *string `json:"channel_type,omitempty"`
		WebhookURL  *string `json:"webhook_url,omitempty"`
		PSAConfig   *string `json:"psa_config,omitempty"`
		HMACSecret  *string `json:"hmac_secret,omitempty"`
		Enabled     *bool   `json:"enabled,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid channel payload")
		return
	}

	existingList, err := s.deps.Store.ListNotificationChannels(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load notification channels")
		return
	}
	var existing *NotificationChannel
	for i := range existingList {
		if existingList[i].ID == channelID {
			existing = &existingList[i]
			break
		}
	}
	if existing == nil {
		writeError(w, http.StatusNotFound, "channel not found")
		return
	}

	if body.Name != nil {
		name, err := validateStrictSingleLine("channel name", *body.Name, 1, 128)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		existing.Name = name
	}
	if body.ChannelType != nil {
		channelType := strings.TrimSpace(*body.ChannelType)
		validTypes := map[string]bool{
			"email": true, "teams": true, "slack": true, "webhook": true,
			"halopsa": true, "connectwise": true, "autotask": true,
		}
		if !validTypes[channelType] {
			writeError(w, http.StatusBadRequest, "invalid channel type")
			return
		}
		existing.ChannelType = NotificationChannelType(channelType)
	}
	if body.WebhookURL != nil {
		existing.WebhookURLEnc = *body.WebhookURL
	}
	if body.PSAConfig != nil {
		existing.PSAConfigEnc = *body.PSAConfig
	}
	if body.HMACSecret != nil {
		existing.HMACSecretEnc = *body.HMACSecret
	}
	if body.Enabled != nil {
		existing.Enabled = *body.Enabled
	}

	updated, err := s.deps.Store.UpdateNotificationChannel(r.Context(), *existing, "")
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "channel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update notification channel")
		return
	}

	updated.WebhookURLEnc = ""
	updated.PSAConfigEnc = ""
	updated.HMACSecretEnc = ""

	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteNotificationChannel(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	channelID := strings.TrimSpace(r.PathValue("channelID"))

	if err := s.deps.Store.DeleteNotificationChannel(r.Context(), clientID, channelID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "channel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete notification channel")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": channelID})
}

func (s *Server) handleTestNotificationChannel(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	channelID := strings.TrimSpace(r.PathValue("channelID"))

	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	// Rate limit: 3 test sends per 10 minutes per client
	if err := s.checkTestNotificationRateLimit(r.Context(), clientID); err != nil {
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	}

	channel, err := s.deps.Store.GetNotificationChannel(r.Context(), clientID, channelID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "channel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load notification channel")
		return
	}

	var message string
	var sendErr error

	switch channel.ChannelType {
	case NotificationChannelEmail:
		message, sendErr = s.sendTestEmail(r.Context(), clientID, adm.Email, &channel)
	case NotificationChannelWebhook:
		message, sendErr = s.sendTestWebhook(r.Context(), clientID, &channel)
	case NotificationChannelTeams, NotificationChannelSlack, NotificationChannelHaloPSA, NotificationChannelConnectWise, NotificationChannelAutotask:
		writeError(w, http.StatusNotImplemented, "test sending is not available for this channel type")
		return
	default:
		writeError(w, http.StatusNotImplemented, "test sending is not available for this channel type")
		return
	}

	if sendErr != nil {
		_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
			ClientID: clientID,
			Actor:    adm.Email,
			Action:   "notification_channel.test_failed",
			Target:   channelID,
			Details: map[string]string{
				"channel_type": string(channel.ChannelType),
				"channel_name": channel.Name,
				"error":        sendErr.Error(),
			},
			At: time.Now().UTC(),
		})
		writeError(w, http.StatusBadGateway, "test notification failed: "+sendErr.Error())
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "notification_channel.test_sent",
		Target:   channelID,
		Details: map[string]string{
			"channel_type": string(channel.ChannelType),
			"channel_name": channel.Name,
		},
		At: time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": message})
}

// --- Alert Rule HTTP handlers ---

func (s *Server) handleListAlertRules(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	rules, err := s.deps.Store.ListAlertRules(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list alert rules")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleCreateAlertRule(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var body struct {
		MonitorTemplateID  string   `json:"monitor_template_id"`
		TemplateVersion    int      `json:"template_version"`
		Name               string   `json:"name"`
		Description        string   `json:"description"`
		MonitorKinds       []string `json:"monitor_kinds"`
		MinSeverity        string   `json:"min_severity"`
		ChannelIDs         []string `json:"channel_ids"`
		EmailRecipientIDs  []string `json:"email_recipient_ids,omitempty"`
		QuietStartUTC      string   `json:"quiet_start_utc,omitempty"`
		QuietEndUTC        string   `json:"quiet_end_utc,omitempty"`
		AutoResolveMinutes int      `json:"auto_resolve_minutes,omitempty"`
		CooldownMinutes    int      `json:"cooldown_minutes,omitempty"`
		Enabled            bool     `json:"enabled"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid alert rule payload")
		return
	}

	if !isUUIDLiteral(body.MonitorTemplateID) {
		writeError(w, http.StatusBadRequest, "monitor_template_id must be a valid UUID")
		return
	}
	if body.TemplateVersion < 1 {
		writeError(w, http.StatusBadRequest, "template_version must be >= 1")
		return
	}

	name, err := validateStrictSingleLine("rule name", body.Name, 1, 128)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	description := clip(strings.TrimSpace(body.Description), 1000)

	validKinds := map[string]bool{
		"offline": true, "disk": true, "cpu": true, "memory": true,
		"service": true, "failed_signins": true, "defender": true,
	}
	if len(body.MonitorKinds) == 0 {
		writeError(w, http.StatusBadRequest, "at least one monitor_kind is required")
		return
	}
	for _, k := range body.MonitorKinds {
		if !validKinds[k] {
			writeError(w, http.StatusBadRequest, "invalid monitor_kind: "+k)
			return
		}
	}

	minSeverity := strings.ToLower(strings.TrimSpace(body.MinSeverity))
	if minSeverity == "" {
		minSeverity = "medium"
	}
	validSeverities := map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
	if !validSeverities[minSeverity] {
		writeError(w, http.StatusBadRequest, "min_severity must be low, medium, high, or critical")
		return
	}

	if len(body.ChannelIDs) == 0 {
		writeError(w, http.StatusBadRequest, "at least one channel_id is required")
		return
	}
	for _, id := range body.ChannelIDs {
		if !isUUIDLiteral(id) {
			writeError(w, http.StatusBadRequest, "channel_ids must be valid UUIDs")
			return
		}
	}

	for _, id := range body.EmailRecipientIDs {
		if !isUUIDLiteral(id) {
			writeError(w, http.StatusBadRequest, "email_recipient_ids must be valid UUIDs")
			return
		}
	}

	// Validate quiet hours
	if (body.QuietStartUTC != "") != (body.QuietEndUTC != "") {
		writeError(w, http.StatusBadRequest, "both quiet_start_utc and quiet_end_utc must be set together")
		return
	}
	if body.QuietStartUTC != "" && body.QuietEndUTC != "" {
		// Validate time format HH:MM:SS
		if _, err := time.Parse("15:04:05", body.QuietStartUTC); err != nil {
			writeError(w, http.StatusBadRequest, "quiet_start_utc must be in HH:MM:SS format")
			return
		}
		if _, err := time.Parse("15:04:05", body.QuietEndUTC); err != nil {
			writeError(w, http.StatusBadRequest, "quiet_end_utc must be in HH:MM:SS format")
			return
		}
	}

	if body.AutoResolveMinutes < 0 || body.AutoResolveMinutes > 10080 {
		writeError(w, http.StatusBadRequest, "auto_resolve_minutes must be between 0 and 10080")
		return
	}
	if body.CooldownMinutes < 0 || body.CooldownMinutes > 10080 {
		writeError(w, http.StatusBadRequest, "cooldown_minutes must be between 0 and 10080")
		return
	}

	created, err := s.deps.Store.CreateAlertRule(r.Context(), AlertRule{
		TenantID:           clientID,
		MonitorTemplateID:  body.MonitorTemplateID,
		TemplateVersion:    body.TemplateVersion,
		Name:               name,
		Description:        description,
		MonitorKinds:       body.MonitorKinds,
		MinSeverity:        minSeverity,
		ChannelIDs:         body.ChannelIDs,
		EmailRecipientIDs:  body.EmailRecipientIDs,
		QuietStartUTC:      nullableString(body.QuietStartUTC),
		QuietEndUTC:        nullableString(body.QuietEndUTC),
		AutoResolveMinutes: body.AutoResolveMinutes,
		CooldownMinutes:    body.CooldownMinutes,
		Enabled:            body.Enabled,
	}, adm.Email, adm.ID)
	if err != nil {
		if errors.Is(err, ErrConflict) {
			writeError(w, http.StatusConflict, "An alert rule with that name already exists.")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create alert rule")
		return
	}

	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateAlertRule(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	ruleID := strings.TrimSpace(r.PathValue("ruleID"))

	var body struct {
		Name               *string   `json:"name,omitempty"`
		Description        *string   `json:"description,omitempty"`
		MonitorTemplateID  *string   `json:"monitor_template_id,omitempty"`
		TemplateVersion    *int      `json:"template_version,omitempty"`
		MonitorKinds       *[]string `json:"monitor_kinds,omitempty"`
		MinSeverity        *string   `json:"min_severity,omitempty"`
		ChannelIDs         *[]string `json:"channel_ids,omitempty"`
		EmailRecipientIDs  *[]string `json:"email_recipient_ids,omitempty"`
		QuietStartUTC      *string   `json:"quiet_start_utc,omitempty"`
		QuietEndUTC        *string   `json:"quiet_end_utc,omitempty"`
		AutoResolveMinutes *int      `json:"auto_resolve_minutes,omitempty"`
		CooldownMinutes    *int      `json:"cooldown_minutes,omitempty"`
		Enabled            *bool     `json:"enabled,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid alert rule payload")
		return
	}

	existingList, err := s.deps.Store.ListAlertRules(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load alert rules")
		return
	}
	var existing *AlertRule
	for i := range existingList {
		if existingList[i].ID == ruleID {
			existing = &existingList[i]
			break
		}
	}
	if existing == nil {
		writeError(w, http.StatusNotFound, "alert rule not found")
		return
	}

	if body.Name != nil {
		name, err := validateStrictSingleLine("rule name", *body.Name, 1, 128)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		existing.Name = name
	}
	if body.Description != nil {
		existing.Description = clip(strings.TrimSpace(*body.Description), 1000)
	}
	if body.MonitorTemplateID != nil {
		if !isUUIDLiteral(*body.MonitorTemplateID) {
			writeError(w, http.StatusBadRequest, "monitor_template_id must be a valid UUID")
			return
		}
		existing.MonitorTemplateID = *body.MonitorTemplateID
	}
	if body.TemplateVersion != nil {
		if *body.TemplateVersion < 1 {
			writeError(w, http.StatusBadRequest, "template_version must be >= 1")
			return
		}
		existing.TemplateVersion = *body.TemplateVersion
	}
	if body.MonitorKinds != nil {
		validKinds := map[string]bool{
			"offline": true, "disk": true, "cpu": true, "memory": true,
			"service": true, "failed_signins": true, "defender": true,
		}
		if len(*body.MonitorKinds) == 0 {
			writeError(w, http.StatusBadRequest, "at least one monitor_kind is required")
			return
		}
		for _, k := range *body.MonitorKinds {
			if !validKinds[k] {
				writeError(w, http.StatusBadRequest, "invalid monitor_kind: "+k)
				return
			}
		}
		existing.MonitorKinds = *body.MonitorKinds
	}
	if body.MinSeverity != nil {
		minSeverity := strings.ToLower(strings.TrimSpace(*body.MinSeverity))
		validSeverities := map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
		if !validSeverities[minSeverity] {
			writeError(w, http.StatusBadRequest, "min_severity must be low, medium, high, or critical")
			return
		}
		existing.MinSeverity = minSeverity
	}
	if body.ChannelIDs != nil {
		if len(*body.ChannelIDs) == 0 {
			writeError(w, http.StatusBadRequest, "at least one channel_id is required")
			return
		}
		for _, id := range *body.ChannelIDs {
			if !isUUIDLiteral(id) {
				writeError(w, http.StatusBadRequest, "channel_ids must be valid UUIDs")
				return
			}
		}
		existing.ChannelIDs = *body.ChannelIDs
	}
	if body.EmailRecipientIDs != nil {
		for _, id := range *body.EmailRecipientIDs {
			if !isUUIDLiteral(id) {
				writeError(w, http.StatusBadRequest, "email_recipient_ids must be valid UUIDs")
				return
			}
		}
		existing.EmailRecipientIDs = *body.EmailRecipientIDs
	}
	if body.QuietStartUTC != nil || body.QuietEndUTC != nil {
		if (body.QuietStartUTC == nil) != (body.QuietEndUTC == nil) {
			writeError(w, http.StatusBadRequest, "both quiet_start_utc and quiet_end_utc must be set together")
			return
		}
		if body.QuietStartUTC != nil {
			if _, err := time.Parse("15:04:05", *body.QuietStartUTC); err != nil {
				writeError(w, http.StatusBadRequest, "quiet_start_utc must be in HH:MM:SS format")
				return
			}
			if _, err := time.Parse("15:04:05", *body.QuietEndUTC); err != nil {
				writeError(w, http.StatusBadRequest, "quiet_end_utc must be in HH:MM:SS format")
				return
			}
			existing.QuietStartUTC = nullableString(*body.QuietStartUTC)
			existing.QuietEndUTC = nullableString(*body.QuietEndUTC)
		} else {
			existing.QuietStartUTC = nil
			existing.QuietEndUTC = nil
		}
	}
	if body.AutoResolveMinutes != nil {
		if *body.AutoResolveMinutes < 0 || *body.AutoResolveMinutes > 10080 {
			writeError(w, http.StatusBadRequest, "auto_resolve_minutes must be between 0 and 10080")
			return
		}
		existing.AutoResolveMinutes = *body.AutoResolveMinutes
	}
	if body.CooldownMinutes != nil {
		if *body.CooldownMinutes < 0 || *body.CooldownMinutes > 10080 {
			writeError(w, http.StatusBadRequest, "cooldown_minutes must be between 0 and 10080")
			return
		}
		existing.CooldownMinutes = *body.CooldownMinutes
	}
	if body.Enabled != nil {
		existing.Enabled = *body.Enabled
	}

	updated, err := s.deps.Store.UpdateAlertRule(r.Context(), *existing, "")
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "alert rule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update alert rule")
		return
	}

	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteAlertRule(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	ruleID := strings.TrimSpace(r.PathValue("ruleID"))

	if err := s.deps.Store.DeleteAlertRule(r.Context(), clientID, ruleID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "alert rule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete alert rule")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": ruleID})
}

// --- Alert Rule Match HTTP handlers ---

func (s *Server) handleListAlertRuleMatches(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	status := strings.TrimSpace(r.URL.Query().Get("status"))
	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if v, err := strconv.Atoi(l); err == nil && v > 0 && v <= 1000 {
			limit = v
		}
	}

	matches, err := s.deps.Store.ListAlertRuleMatches(r.Context(), clientID, status, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list alert rule matches")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"matches": matches})
}

// --- Notification Delivery HTTP handlers ---

func (s *Server) handleListNotificationDeliveries(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if v, err := strconv.Atoi(l); err == nil && v > 0 && v <= 1000 {
			limit = v
		}
	}

	deliveries, err := s.deps.Store.ListNotificationDeliveries(r.Context(), clientID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list notification deliveries")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"deliveries": deliveries})
}

// checkTestNotificationRateLimit enforces a limit of 3 test sends per 10 minutes per client.
func (s *Server) checkTestNotificationRateLimit(ctx context.Context, clientID string) error {
	const limit = 3
	const window = 10 * time.Minute
	now := time.Now().UTC()
	windowStart := now.Add(-window)

	count, err := s.deps.Store.CountTestNotifications(ctx, clientID, windowStart)
	if err != nil {
		return fmt.Errorf("rate limit check failed: %w", err)
	}
	if count >= limit {
		return fmt.Errorf("rate limit exceeded: maximum %d test sends per %v", limit, window)
	}
	return nil
}

func (s *Server) sendTestEmail(ctx context.Context, clientID, userEmail string, channel *NotificationChannel) (string, error) {
	if s.deps.SMTPTester == nil {
		return "", errors.New("SMTP not configured")
	}
	smtpCfg, smtpPass, err := s.deps.Store.GetSMTPSettings(ctx)
	if err != nil || !smtpCfg.Configured {
		return "", errors.New("SMTP not configured")
	}
	installName, _, _, _, _ := s.deps.Store.GetInstallationMeta(ctx)
	if installName == "" {
		installName = "Ruru"
	}
	// Test email goes only to the verified email of the signed in user
	if err := s.deps.SMTPTester(ctx, smtpCfg, smtpPass, userEmail); err != nil {
		return "", fmt.Errorf("failed to send test email: %w", err)
	}
	return fmt.Sprintf("Test email sent to %s via channel %s", userEmail, channel.Name), nil
}

func (s *Server) sendTestWebhook(ctx context.Context, clientID string, channel *NotificationChannel) (string, error) {
	if s.deps.ExposureHTTPClient == nil {
		return "", errors.New("webhook sender not available")
	}
	if channel.WebhookURLEnc == "" {
		return "", errors.New("webhook URL not configured")
	}
	// Validate webhook URL against SSRF protection before creating request.
	// Parse and reconstruct URL to break taint chain for static analysis.
	webhookURL := channel.WebhookURLEnc
	u, err := url.Parse(strings.TrimSpace(webhookURL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil {
		return "", fmt.Errorf("%w: outbound URL must be https:// without credentials", exposure.ErrSSRFBlocked)
	}
	safeURL := u.String()
	// Test webhook only to the URL already saved on that channel
	payload := map[string]any{
		"test":      true,
		"channel":   channel.Name,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
	body, _ := json.Marshal(payload)
	// #nosec G704 -- safeURL is parsed and reconstructed from validated components, SSRF protection enforced by ExposureHTTPClient.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, safeURL, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("failed to create webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if channel.HMACSecretEnc != "" {
		// Add HMAC signature if configured
		h := hmac.New(sha256.New, []byte(channel.HMACSecretEnc))
		h.Write(body)
		req.Header.Set("X-Ruru-Signature", "sha256="+hex.EncodeToString(h.Sum(nil)))
	}
	resp, err := s.deps.ExposureHTTPClient.Do(ctx, req, false)
	if err != nil {
		if errors.Is(err, exposure.ErrSSRFBlocked) {
			return "", errors.New("webhook URL blocked by SSRF protection")
		}
		return "", fmt.Errorf("webhook request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return fmt.Sprintf("Test webhook sent to %s (status %d)", channel.Name, resp.StatusCode), nil
}
