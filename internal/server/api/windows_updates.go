// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

const kbFormatPattern = `^KB\d+$`

func isValidKBFormat(kb string) bool {
	matched, _ := regexp.MatchString(kbFormatPattern, kb)
	return matched
}

// sanitizeDetail truncates and sanitizes error/result detail strings for API responses.
func sanitizeDetail(s string) string {
	const maxLen = 512
	if s == "" {
		return ""
	}
	// Truncate to maxLen
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	// Remove potential control characters except newlines and tabs
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 32 || r == '\n' || r == '\t' || r == '\r' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// handleListUpdateApprovals returns all update approvals for a Client.
func (s *Server) handleListUpdateApprovals(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	approvals, err := s.deps.Store.ListUpdateApprovals(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list update approvals")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": approvals})
}

// handleSetUpdateApproval sets or updates an approval/decline decision for a KB.
func (s *Server) handleSetUpdateApproval(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var body struct {
		KB       string                  `json:"kb"`
		Title    string                  `json:"title,omitempty"`
		Severity string                  `json:"severity,omitempty"`
		Decision string                  `json:"decision"` // pending, approved, declined
		StepUp   *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	kb := strings.TrimSpace(strings.ToUpper(body.KB))
	if kb == "" || len(kb) > 32 {
		writeError(w, http.StatusBadRequest, "kb is required (max 32 chars)")
		return
	}
	if !isValidKBFormat(kb) {
		writeError(w, http.StatusBadRequest, "kb must match format KB followed by digits only (e.g., KB5048685)")
		return
	}
	decision := strings.TrimSpace(strings.ToLower(body.Decision))
	if decision != "pending" && decision != "approved" && decision != "declined" {
		writeError(w, http.StatusBadRequest, "decision must be pending, approved, or declined")
		return
	}

	severity := strings.TrimSpace(body.Severity)
	if severity == "" {
		severity = "Unspecified"
	}

	// Step-up required for approve/decline (weakens protection boundary)
	target := stepUpUpdateApprovalV1{
		ClientID: clientID,
		KB:       kb,
		Decision: decision,
	}
	if !s.requireActionStepUp(w, r, StepUpActionUpdateApproval, target, body.StepUp) {
		return
	}

	now := s.serverNow()
	rec := UpdateApprovalRecord{
		ClientID:  clientID,
		KB:        kb,
		Title:     strings.TrimSpace(body.Title),
		Severity:  severity,
		Decision:  decision,
		DecidedBy: adm.ID,
		DecidedAt: now,
	}

	created, err := s.deps.Store.SetUpdateApproval(r.Context(), rec)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to save update approval")
		return
	}

	// Audit
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	_ = s.deps.Store.AppendAudit(auditCtx, AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "update.approval_set",
		Target:   kb,
		Details: map[string]string{
			"decision":  decision,
			"severity":  severity,
			"source_ip": s.clientIPForAudit(r),
		},
		At: now,
	})

	writeJSON(w, http.StatusOK, created)
}

// stepUpUpdateApprovalV1 is the canonical target for update approval step-up.
type stepUpUpdateApprovalV1 struct {
	ClientID string `json:"client_id"`
	KB       string `json:"kb"`
	Decision string `json:"decision"`
}

const StepUpActionUpdateApproval = "update.approval"

// handleListUpdateRings returns all update rings for a Client.
func (s *Server) handleListUpdateRings(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	rings, err := s.deps.Store.ListUpdateRings(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list update rings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rings": rings})
}

// handleCreateUpdateRing creates a new update ring.
func (s *Server) handleCreateUpdateRing(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var body struct {
		Name        string                  `json:"name"`
		Description string                  `json:"description,omitempty"`
		OrderIndex  int                     `json:"order_index,omitempty"`
		SiteID      string                  `json:"site_id,omitempty"`
		Tags        []string                `json:"tags,omitempty"`
		DeviceIDs   []string                `json:"device_ids,omitempty"`
		StepUp      *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	name, err := validateStrictSingleLine("ring name", body.Name, 1, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Step-up required for ring creation (security-relevant configuration change)
	target := stepUpUpdateRingCreateV1{
		ClientID:    clientID,
		Name:        name,
		Description: clip(strings.TrimSpace(body.Description), 512),
		OrderIndex:  body.OrderIndex,
		SiteID:      strings.TrimSpace(body.SiteID),
		Tags:        body.Tags,
		DeviceIDs:   body.DeviceIDs,
	}
	if !s.requireActionStepUp(w, r, StepUpActionUpdateRingCreate, target, body.StepUp) {
		return
	}

	rec := UpdateRingRecord{
		ClientID:    clientID,
		Name:        name,
		Description: clip(strings.TrimSpace(body.Description), 512),
		OrderIndex:  body.OrderIndex,
		SiteID:      strings.TrimSpace(body.SiteID),
		Tags:        body.Tags,
		DeviceIDs:   body.DeviceIDs,
	}

	created, err := s.deps.Store.CreateUpdateRing(r.Context(), rec)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		if strings.Contains(err.Error(), "duplicate") {
			writeError(w, http.StatusConflict, "A ring with that name already exists for this Client.")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create update ring")
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

// handleUpdateUpdateRing updates an existing update ring.
func (s *Server) handleUpdateUpdateRing(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	ringID := strings.TrimSpace(r.PathValue("ringID"))

	var body struct {
		Name        string                  `json:"name,omitempty"`
		Description string                  `json:"description,omitempty"`
		OrderIndex  int                     `json:"order_index,omitempty"`
		SiteID      string                  `json:"site_id,omitempty"`
		Tags        []string                `json:"tags,omitempty"`
		DeviceIDs   []string                `json:"device_ids,omitempty"`
		StepUp      *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	name := strings.TrimSpace(body.Name)
	if name != "" {
		var err error
		name, err = validateStrictSingleLine("ring name", name, 1, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	// Step-up required for ring update (security-relevant configuration change)
	target := stepUpUpdateRingUpdateV1{
		ClientID:    clientID,
		RingID:      ringID,
		Name:        name,
		Description: clip(strings.TrimSpace(body.Description), 512),
		OrderIndex:  body.OrderIndex,
		SiteID:      strings.TrimSpace(body.SiteID),
		Tags:        body.Tags,
		DeviceIDs:   body.DeviceIDs,
	}
	if !s.requireActionStepUp(w, r, StepUpActionUpdateRingUpdate, target, body.StepUp) {
		return
	}

	rec := UpdateRingRecord{
		ClientID:    clientID,
		ID:          ringID,
		Name:        name,
		Description: clip(strings.TrimSpace(body.Description), 512),
		OrderIndex:  body.OrderIndex,
		SiteID:      strings.TrimSpace(body.SiteID),
		Tags:        body.Tags,
		DeviceIDs:   body.DeviceIDs,
	}

	updated, err := s.deps.Store.UpdateUpdateRing(r.Context(), rec)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "ring not found")
			return
		}
		if strings.Contains(err.Error(), "duplicate") {
			writeError(w, http.StatusConflict, "A ring with that name already exists for this Client.")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update update ring")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

// handleDeleteUpdateRing deletes an update ring.
func (s *Server) handleDeleteUpdateRing(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	ringID := strings.TrimSpace(r.PathValue("ringID"))

	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Step-up required for ring deletion (security-relevant configuration change)
	target := stepUpUpdateRingDeleteV1{
		ClientID: clientID,
		RingID:   ringID,
	}
	if !s.requireActionStepUp(w, r, StepUpActionUpdateRingDelete, target, body.StepUp) {
		return
	}

	if err := s.deps.Store.DeleteUpdateRing(r.Context(), clientID, ringID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "ring not found")
			return
		}
		if strings.Contains(err.Error(), "referenced by") {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete update ring")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": ringID})
}

// handleListMaintenanceWindows returns all maintenance windows for a Client.
func (s *Server) handleListMaintenanceWindows(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	windows, err := s.deps.Store.ListMaintenanceWindows(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list maintenance windows")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"windows": windows})
}

// handleCreateMaintenanceWindow creates a new maintenance window.
func (s *Server) handleCreateMaintenanceWindow(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var body struct {
		Name                    string                  `json:"name"`
		Description             string                  `json:"description,omitempty"`
		ScheduleType            string                  `json:"schedule_type"` // weekly, cron
		WeeklyDays              []int                   `json:"weekly_days,omitempty"`
		WindowStartUTC          string                  `json:"window_start_utc"`
		WindowEndUTC            string                  `json:"window_end_utc"`
		CronExpression          string                  `json:"cron_expression,omitempty"`
		RebootPolicy            string                  `json:"reboot_policy"` // never, if_required, always
		RebootNoticeMinutes     int                     `json:"reboot_notice_minutes"`
		RebootForceAfterMinutes int                     `json:"reboot_force_after_minutes"`
		DeadlineDays            int                     `json:"deadline_days"`
		RingID                  string                  `json:"ring_id,omitempty"`
		Enabled                 bool                    `json:"enabled"`
		StepUp                  *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	name, err := validateStrictSingleLine("window name", body.Name, 1, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if body.ScheduleType != "weekly" && body.ScheduleType != "cron" {
		writeError(w, http.StatusBadRequest, "schedule_type must be weekly or cron")
		return
	}
	if body.RebootPolicy != "never" && body.RebootPolicy != "if_required" && body.RebootPolicy != "always" {
		writeError(w, http.StatusBadRequest, "reboot_policy must be never, if_required, or always")
		return
	}

	// Step-up required for maintenance window creation (security-relevant configuration change)
	target := stepUpMaintenanceWindowCreateV1{
		ClientID:                clientID,
		Name:                    name,
		Description:             clip(strings.TrimSpace(body.Description), 512),
		ScheduleType:            body.ScheduleType,
		WeeklyDays:              body.WeeklyDays,
		WindowStartUTC:          strings.TrimSpace(body.WindowStartUTC),
		WindowEndUTC:            strings.TrimSpace(body.WindowEndUTC),
		CronExpression:          strings.TrimSpace(body.CronExpression),
		RebootPolicy:            body.RebootPolicy,
		RebootNoticeMinutes:     body.RebootNoticeMinutes,
		RebootForceAfterMinutes: body.RebootForceAfterMinutes,
		DeadlineDays:            body.DeadlineDays,
		RingID:                  strings.TrimSpace(body.RingID),
		Enabled:                 body.Enabled,
	}
	if !s.requireActionStepUp(w, r, StepUpActionMaintenanceWindowCreate, target, body.StepUp) {
		return
	}

	rec := MaintenanceWindowRecord{
		ClientID:                clientID,
		Name:                    name,
		Description:             clip(strings.TrimSpace(body.Description), 512),
		ScheduleType:            body.ScheduleType,
		WeeklyDays:              body.WeeklyDays,
		WindowStartUTC:          strings.TrimSpace(body.WindowStartUTC),
		WindowEndUTC:            strings.TrimSpace(body.WindowEndUTC),
		CronExpression:          strings.TrimSpace(body.CronExpression),
		RebootPolicy:            body.RebootPolicy,
		RebootNoticeMinutes:     body.RebootNoticeMinutes,
		RebootForceAfterMinutes: body.RebootForceAfterMinutes,
		DeadlineDays:            body.DeadlineDays,
		RingID:                  strings.TrimSpace(body.RingID),
		Enabled:                 body.Enabled,
	}

	created, err := s.deps.Store.CreateMaintenanceWindow(r.Context(), rec)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create maintenance window")
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

// handleUpdateMaintenanceWindow updates an existing maintenance window.
func (s *Server) handleUpdateMaintenanceWindow(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	windowID := strings.TrimSpace(r.PathValue("windowID"))

	var body struct {
		Name                    string                  `json:"name,omitempty"`
		Description             string                  `json:"description,omitempty"`
		ScheduleType            string                  `json:"schedule_type,omitempty"`
		WeeklyDays              []int                   `json:"weekly_days,omitempty"`
		WindowStartUTC          string                  `json:"window_start_utc,omitempty"`
		WindowEndUTC            string                  `json:"window_end_utc,omitempty"`
		CronExpression          string                  `json:"cron_expression,omitempty"`
		RebootPolicy            string                  `json:"reboot_policy,omitempty"`
		RebootNoticeMinutes     int                     `json:"reboot_notice_minutes,omitempty"`
		RebootForceAfterMinutes int                     `json:"reboot_force_after_minutes,omitempty"`
		DeadlineDays            int                     `json:"deadline_days,omitempty"`
		RingID                  string                  `json:"ring_id,omitempty"`
		Enabled                 *bool                   `json:"enabled,omitempty"`
		StepUp                  *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	name := strings.TrimSpace(body.Name)
	if name != "" {
		var err error
		name, err = validateStrictSingleLine("window name", name, 1, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	// Step-up required for maintenance window update (security-relevant configuration change)
	target := stepUpMaintenanceWindowUpdateV1{
		ClientID:                clientID,
		WindowID:                windowID,
		Name:                    name,
		Description:             clip(strings.TrimSpace(body.Description), 512),
		ScheduleType:            body.ScheduleType,
		WeeklyDays:              body.WeeklyDays,
		WindowStartUTC:          strings.TrimSpace(body.WindowStartUTC),
		WindowEndUTC:            strings.TrimSpace(body.WindowEndUTC),
		CronExpression:          strings.TrimSpace(body.CronExpression),
		RebootPolicy:            body.RebootPolicy,
		RebootNoticeMinutes:     body.RebootNoticeMinutes,
		RebootForceAfterMinutes: body.RebootForceAfterMinutes,
		DeadlineDays:            body.DeadlineDays,
		RingID:                  strings.TrimSpace(body.RingID),
		Enabled:                 body.Enabled,
	}
	if !s.requireActionStepUp(w, r, StepUpActionMaintenanceWindowUpdate, target, body.StepUp) {
		return
	}

	rec := MaintenanceWindowRecord{
		ClientID:                clientID,
		ID:                      windowID,
		Name:                    name,
		Description:             clip(strings.TrimSpace(body.Description), 512),
		ScheduleType:            body.ScheduleType,
		WeeklyDays:              body.WeeklyDays,
		WindowStartUTC:          strings.TrimSpace(body.WindowStartUTC),
		WindowEndUTC:            strings.TrimSpace(body.WindowEndUTC),
		CronExpression:          strings.TrimSpace(body.CronExpression),
		RebootPolicy:            body.RebootPolicy,
		RebootNoticeMinutes:     body.RebootNoticeMinutes,
		RebootForceAfterMinutes: body.RebootForceAfterMinutes,
		DeadlineDays:            body.DeadlineDays,
		RingID:                  strings.TrimSpace(body.RingID),
		Enabled:                 true,
	}
	if body.Enabled != nil {
		rec.Enabled = *body.Enabled
	}

	updated, err := s.deps.Store.UpdateMaintenanceWindow(r.Context(), rec)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "maintenance window not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update maintenance window")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

// handleDeleteMaintenanceWindow deletes a maintenance window.
func (s *Server) handleDeleteMaintenanceWindow(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	windowID := strings.TrimSpace(r.PathValue("windowID"))

	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Step-up required for maintenance window deletion (security-relevant configuration change)
	target := stepUpMaintenanceWindowDeleteV1{
		ClientID: clientID,
		WindowID: windowID,
	}
	if !s.requireActionStepUp(w, r, StepUpActionMaintenanceWindowDelete, target, body.StepUp) {
		return
	}

	if err := s.deps.Store.DeleteMaintenanceWindow(r.Context(), clientID, windowID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "maintenance window not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete maintenance window")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": windowID})
}

// handleListDeviceUpdateStatus returns the update installation status for devices in a Client.
func (s *Server) handleListDeviceUpdateStatus(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))

	kb := strings.TrimSpace(strings.ToUpper(r.URL.Query().Get("kb")))
	if kb != "" && !isValidKBFormat(kb) {
		writeError(w, http.StatusBadRequest, "kb must match format KB followed by digits only (e.g., KB5048685)")
		return
	}

	filter := DeviceUpdateStatusFilter{
		DeviceID: strings.TrimSpace(r.URL.Query().Get("device_id")),
		KB:       kb,
		Status:   strings.TrimSpace(r.URL.Query().Get("status")),
		RingID:   strings.TrimSpace(r.URL.Query().Get("ring_id")),
		Limit:    500,
		Offset:   0,
	}

	statuses, err := s.deps.Store.ListDeviceUpdateStatus(r.Context(), clientID, filter)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list device update status")
		return
	}

	// Enrich with device hostnames
	devices, _ := s.deps.Store.ListDevices(r.Context(), clientID)
	deviceNames := make(map[string]string, len(devices))
	for _, d := range devices {
		deviceNames[d.ID] = d.Hostname
	}

	type enrichedStatus struct {
		DeviceUpdateStatusRecord
		DeviceHostname string `json:"device_hostname,omitempty"`
	}
	enriched := make([]enrichedStatus, len(statuses))
	for i, s := range statuses {
		s.ErrorDetail = sanitizeDetail(s.ErrorDetail)
		s.ResultDetail = sanitizeDetail(s.ResultDetail)
		enriched[i] = enrichedStatus{
			DeviceUpdateStatusRecord: s,
			DeviceHostname:           deviceNames[s.DeviceID],
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"statuses": enriched})
}

// handleRecalculateRingAssignments recalculates ring assignments for all devices in a Client.
func (s *Server) handleRecalculateRingAssignments(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))

	updated, err := s.deps.Store.RecalculateDeviceRingAssignments(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to recalculate ring assignments")
		return
	}

	_, adm, _ := auth.PrincipalFromContext(r.Context())
	now := s.serverNow()
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "update.ring_assignments_recalculated",
		Details: map[string]string{
			"devices_updated": fmt.Sprintf("%d", updated),
			"source_ip":       s.clientIPForAudit(r),
		},
		At: now,
	})

	writeJSON(w, http.StatusOK, map[string]any{"devices_updated": updated})
}

// stepUpWindowsUpdateInstallV1 is the canonical step-up target for windows_update.install.
type stepUpWindowsUpdateInstallV1 struct {
	ClientID    string   `json:"client_id"`
	DeviceID    string   `json:"device_id"`
	KB          string   `json:"kb"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	TargetCount int      `json:"target_count"`
	TargetIDs   []string `json:"target_ids"`
}

const StepUpActionWindowsUpdateInstall = "windows_update.install"

// handleCreateWindowsUpdateInstallCommand creates a signed command to install a Windows Update KB on target devices.
func (s *Server) handleCreateWindowsUpdateInstallCommand(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var req struct {
		Targets      []string                `json:"targets"`
		KB           string                  `json:"kb"`
		Title        string                  `json:"title,omitempty"`
		Severity     string                  `json:"severity,omitempty"`
		RebootPolicy string                  `json:"reboot_policy,omitempty"`
		TTLSeconds   int                     `json:"ttl_seconds,omitempty"`
		StepUp       *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if len(req.Targets) == 0 || len(req.Targets) > 1000 {
		writeError(w, http.StatusBadRequest, "targets count must be between 1 and 1000")
		return
	}
	kb := strings.TrimSpace(strings.ToUpper(req.KB))
	if kb == "" || !isValidKBFormat(kb) {
		writeError(w, http.StatusBadRequest, "kb is required and must match format KB followed by digits only (e.g., KB5048685)")
		return
	}
	title := strings.TrimSpace(req.Title)
	if len(title) > 512 {
		writeError(w, http.StatusBadRequest, "title exceeds 512 characters")
		return
	}
	severity := strings.TrimSpace(req.Severity)
	if len(severity) > 64 {
		writeError(w, http.StatusBadRequest, "severity exceeds 64 characters")
		return
	}
	rebootPolicy := strings.TrimSpace(strings.ToLower(req.RebootPolicy))
	if rebootPolicy == "" {
		rebootPolicy = "if_required"
	}
	if rebootPolicy != "never" && rebootPolicy != "if_required" && rebootPolicy != "always" {
		writeError(w, http.StatusBadRequest, "reboot_policy must be never, if_required, or always")
		return
	}

	// Verify each target device belongs to this client
	for _, deviceID := range req.Targets {
		_, err := s.deps.Store.GetDevice(r.Context(), clientID, deviceID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("device %s not found in this client", deviceID))
				return
			}
			writeError(w, http.StatusInternalServerError, "could not verify target devices")
			return
		}
	}

	// Step-up required for windows_update.install (runs code on devices, can trigger reboot)
	targetIDs, err := normalizeStepUpTargets(req.Targets)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	target := stepUpWindowsUpdateInstallV1{
		ClientID:    clientID,
		DeviceID:    targetIDs[0], // primary device for step-up binding
		KB:          kb,
		Title:       title,
		Severity:    severity,
		TargetCount: len(targetIDs),
		TargetIDs:   targetIDs,
	}
	if !s.requireActionStepUp(w, r, StepUpActionWindowsUpdateInstall, target, req.StepUp) {
		return
	}

	ttl := 10 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if ttl > signedcmd.MaxActionTTL {
		ttl = signedcmd.MaxActionTTL
	}
	now := time.Now().UTC()
	cmdID, err := newRandomUUIDv4()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not generate command_id")
		return
	}
	nonce, err := newRandomNonceHex()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not generate nonce")
		return
	}

	params := map[string]any{
		"kb":            kb,
		"title":         title,
		"severity":      severity,
		"reboot_policy": rebootPolicy,
	}
	paramsJSON, _ := json.Marshal(params)

	env := signedcmd.Envelope{
		V:              signedcmd.EnvelopeVersion,
		CommandID:      cmdID,
		InstallationID: s.InstallationUUID(),
		ClientID:       clientID,
		Targets:        targetIDs,
		Action:         signedcmd.ActionWindowsUpdateInstall,
		Params:         paramsJSON,
		IssuedAt:       now.Format(time.RFC3339),
		NotBefore:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(ttl).Format(time.RFC3339),
		Nonce:          nonce,
	}
	reqSigs, polErr := s.applySignaturePolicy(r.Context(), &env, signedcmd.DeviceContext{ClientID: clientID})
	if polErr != nil {
		writePolicyError(w, polErr)
		return
	}
	if err := signedcmd.ValidateEnvelope(env); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	jcs, err := env.CanonicalSigningPayload()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	challenge, err := env.SigningChallenge()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	rec, err := s.deps.Store.CreateSignedCommand(r.Context(), SignedCommandRecord{
		CommandID:          cmdID,
		ClientID:           clientID,
		Action:             env.Action,
		Targets:            env.Targets,
		Envelope:           env,
		RequiredSignatures: reqSigs,
		CreatedBy:          adm.ID,
		CreatedAt:          now,
		ExpiresAt:          now.Add(ttl),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create signed command")
		return
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "command.created",
		Target:   cmdID,
		Details: map[string]string{
			"command_action":      env.Action,
			"target_count":        fmt.Sprintf("%d", len(env.Targets)),
			"required_signatures": fmt.Sprintf("%d", reqSigs),
			"kb":                  kb,
			"source_ip":           s.clientIPForAudit(r),
		},
		At: now,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"command":           rec,
		"canonical_payload": string(jcs),
		"challenge_b64url":  base64.RawURLEncoding.EncodeToString(challenge[:]),
	})
}
