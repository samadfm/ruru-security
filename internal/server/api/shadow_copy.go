// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

var volumePathRegex = regexp.MustCompile(`^[A-Za-z]:\\$`)

// scheduleCronRegex allows only digits, star, comma, dash, slash and spaces
// (between the five fields) in a shadow copy schedule cron expression.
var scheduleCronRegex = regexp.MustCompile(`^[0-9*,\-/ ]+$`)

// MaxScheduleCronLen is the maximum allowed length of a schedule cron expression.
const MaxScheduleCronLen = 64

// validateScheduleCron returns an error unless scheduleCron is a 5 field cron
// expression using only digits, star, comma, dash and slash characters.
func validateScheduleCron(scheduleCron string) error {
	if len(scheduleCron) > MaxScheduleCronLen {
		return errors.New("schedule_cron must be at most 64 characters")
	}
	if !scheduleCronRegex.MatchString(scheduleCron) {
		return errors.New("schedule_cron contains invalid characters")
	}
	if len(strings.Fields(scheduleCron)) != 5 {
		return errors.New("schedule_cron must be a 5 field cron expression")
	}
	return nil
}

// ShadowCopySchedule represents a Ruru-managed shadow copy schedule.
type ShadowCopySchedule struct {
	ID            string    `json:"id"`
	TenantID      string    `json:"tenant_id"`
	DeviceID      string    `json:"device_id"`
	VolumePath    string    `json:"volume_path"`
	ScheduleCron  string    `json:"schedule_cron"`
	Enabled       bool      `json:"enabled"`
	MaxStoragePct int       `json:"max_storage_pct"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ShadowCopy represents a VSS shadow copy snapshot.
type ShadowCopy struct {
	ID            string    `json:"id"`
	TenantID      string    `json:"tenant_id"`
	DeviceID      string    `json:"device_id"`
	ScheduleID    string    `json:"schedule_id"`
	VolumePath    string    `json:"volume_path"`
	VSSSnapshotID string    `json:"vss_snapshot_id"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	SizeBytes     int64     `json:"size_bytes"`
}

// FileToRestore represents a file that can be restored from a shadow copy.
type FileToRestore struct {
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at"`
}

// RansomwareRestoreRequest represents a request to restore files after ransomware detection.
type RansomwareRestoreRequest struct {
	ID             string          `json:"id"`
	TenantID       string          `json:"tenant_id"`
	DeviceID       string          `json:"device_id"`
	AlertID        string          `json:"alert_id"`
	ShadowCopyID   string          `json:"shadow_copy_id"`
	ProcessGUID    string          `json:"process_guid"`
	ProcessName    string          `json:"process_name"`
	FilesToRestore []FileToRestore `json:"files_to_restore"`
	Status         string          `json:"status"`
	RequestedBy    string          `json:"requested_by,omitempty"`
	ApprovedBy     string          `json:"approved_by,omitempty"`
	ApprovedAt     *time.Time      `json:"approved_at,omitempty"`
	StartedAt      *time.Time      `json:"started_at,omitempty"`
	CompletedAt    *time.Time      `json:"completed_at,omitempty"`
	ResultDetail   string          `json:"result_detail,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

// RansomwareRestoreResult represents the result of restoring a single file.
type RansomwareRestoreResult struct {
	RequestID    string     `json:"request_id"`
	TenantID     string     `json:"tenant_id"`
	FilePath     string     `json:"file_path"`
	OriginalSize int64      `json:"original_size"`
	RestoredSize int64      `json:"restored_size"`
	Status       string     `json:"status"`
	ErrorDetail  string     `json:"error_detail,omitempty"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
}

// ShadowCopyScheduleCreateRequest is the request body for creating a shadow copy schedule.
type ShadowCopyScheduleCreateRequest struct {
	DeviceID      string `json:"device_id"`
	VolumePath    string `json:"volume_path"`
	ScheduleCron  string `json:"schedule_cron"`
	MaxStoragePct int    `json:"max_storage_pct"`
}

// ShadowCopyScheduleUpdateRequest is the request body for updating a shadow copy schedule.
type ShadowCopyScheduleUpdateRequest struct {
	ScheduleCron  string `json:"schedule_cron,omitempty"`
	Enabled       *bool  `json:"enabled,omitempty"`
	MaxStoragePct int    `json:"max_storage_pct,omitempty"`
}

// RansomwareRestoreCreateRequest is the request body for creating a ransomware restore request.
type RansomwareRestoreCreateRequest struct {
	AlertID        string          `json:"alert_id"`
	ShadowCopyID   string          `json:"shadow_copy_id"`
	ProcessGUID    string          `json:"process_guid"`
	ProcessName    string          `json:"process_name"`
	FilesToRestore []FileToRestore `json:"files_to_restore"`
}

// RansomwareRestoreApproveRequest is the request body for approving a ransomware restore request.
type RansomwareRestoreApproveRequest struct {
	StepUp *auth.ActionStepUpProof `json:"stepup"`
}

// ShadowCopySchedulesResponse is the response for listing shadow copy schedules.
type ShadowCopySchedulesResponse struct {
	Schedules []ShadowCopySchedule `json:"schedules"`
}

// ShadowCopiesResponse is the response for listing shadow copies.
type ShadowCopiesResponse struct {
	ShadowCopies []ShadowCopy `json:"shadow_copies"`
}

// RansomwareRestoreRequestsResponse is the response for listing ransomware restore requests.
type RansomwareRestoreRequestsResponse struct {
	Requests []RansomwareRestoreRequest `json:"requests"`
}

// RansomwareRestoreResultsResponse is the response for listing restore results.
type RansomwareRestoreResultsResponse struct {
	Results []RansomwareRestoreResult `json:"results"`
}

// handleListShadowCopySchedules lists shadow copy schedules for a client.
func (s *Server) handleListShadowCopySchedules(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	if clientID == "" {
		writeError(w, http.StatusBadRequest, "missing client ID")
		return
	}

	recs, err := s.deps.Store.ListShadowCopySchedules(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list shadow copy schedules")
		return
	}

	schedules := make([]ShadowCopySchedule, len(recs))
	for i, rec := range recs {
		schedules[i] = toShadowCopySchedule(rec)
	}

	writeJSON(w, http.StatusOK, ShadowCopySchedulesResponse{Schedules: schedules})
}

// handleCreateShadowCopySchedule creates a new shadow copy schedule.
func (s *Server) handleCreateShadowCopySchedule(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	if clientID == "" {
		writeError(w, http.StatusBadRequest, "missing client ID")
		return
	}

	var req ShadowCopyScheduleCreateRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.VolumePath = strings.TrimSpace(req.VolumePath)
	req.ScheduleCron = strings.TrimSpace(req.ScheduleCron)

	if req.DeviceID == "" {
		writeError(w, http.StatusBadRequest, "device_id is required")
		return
	}
	if req.VolumePath == "" {
		writeError(w, http.StatusBadRequest, "volume_path is required")
		return
	}
	if !volumePathRegex.MatchString(req.VolumePath) {
		writeError(w, http.StatusBadRequest, "volume_path must be a Windows drive root (e.g., C:\\)")
		return
	}
	if req.ScheduleCron == "" {
		writeError(w, http.StatusBadRequest, "schedule_cron is required")
		return
	}
	if err := validateScheduleCron(req.ScheduleCron); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.MaxStoragePct <= 0 {
		req.MaxStoragePct = 10
	}
	if req.MaxStoragePct < 1 || req.MaxStoragePct > 50 {
		writeError(w, http.StatusBadRequest, "max_storage_pct must be between 1 and 50")
		return
	}

	schedule, err := s.deps.Store.CreateShadowCopySchedule(r.Context(), clientID, req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create shadow copy schedule")
		return
	}

	_, adm, _ := auth.PrincipalFromContext(r.Context())
	// #nosec G104 -- AppendAudit is best-effort, error is intentionally ignored.
	s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "shadow_copy_schedule_create",
		Target:   schedule.ID,
		Details:  map[string]string{"device_id": req.DeviceID, "volume_path": req.VolumePath, "cron": req.ScheduleCron},
	})

	writeJSON(w, http.StatusCreated, schedule)
}

// handleGetShadowCopySchedule gets a single shadow copy schedule.
func (s *Server) handleGetShadowCopySchedule(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	scheduleID := r.PathValue("scheduleID")
	if clientID == "" || scheduleID == "" {
		writeError(w, http.StatusBadRequest, "missing client ID or schedule ID")
		return
	}

	schedule, err := s.deps.Store.GetShadowCopySchedule(r.Context(), clientID, scheduleID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "shadow copy schedule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get shadow copy schedule")
		return
	}

	writeJSON(w, http.StatusOK, schedule)
}

// handleUpdateShadowCopySchedule updates a shadow copy schedule.
func (s *Server) handleUpdateShadowCopySchedule(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	scheduleID := r.PathValue("scheduleID")
	if clientID == "" || scheduleID == "" {
		writeError(w, http.StatusBadRequest, "missing client ID or schedule ID")
		return
	}

	var req ShadowCopyScheduleUpdateRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.ScheduleCron = strings.TrimSpace(req.ScheduleCron)

	if req.ScheduleCron != "" {
		if err := validateScheduleCron(req.ScheduleCron); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	schedule, err := s.deps.Store.UpdateShadowCopySchedule(r.Context(), clientID, scheduleID, req)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "shadow copy schedule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not update shadow copy schedule")
		return
	}

	_, adm, _ := auth.PrincipalFromContext(r.Context())
	// #nosec G104 -- AppendAudit is best-effort, error is intentionally ignored.
	s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "shadow_copy_schedule_update",
		Target:   scheduleID,
	})

	writeJSON(w, http.StatusOK, schedule)
}

// handleDeleteShadowCopySchedule deletes a shadow copy schedule.
func (s *Server) handleDeleteShadowCopySchedule(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	scheduleID := r.PathValue("scheduleID")
	if clientID == "" || scheduleID == "" {
		writeError(w, http.StatusBadRequest, "missing client ID or schedule ID")
		return
	}

	err := s.deps.Store.DeleteShadowCopySchedule(r.Context(), clientID, scheduleID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "shadow copy schedule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not delete shadow copy schedule")
		return
	}

	_, adm, _ := auth.PrincipalFromContext(r.Context())
	// #nosec G104 -- AppendAudit is best-effort, error is intentionally ignored.
	s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "shadow_copy_schedule_delete",
		Target:   scheduleID,
	})

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handleListShadowCopies lists shadow copies for a device.
func (s *Server) handleListShadowCopies(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	deviceID := r.PathValue("deviceID")
	if clientID == "" || deviceID == "" {
		writeError(w, http.StatusBadRequest, "missing client ID or device ID")
		return
	}

	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		if v, err := strconv.Atoi(l); err == nil && v > 0 && v <= 500 {
			limit = v
		}
	}

	recs, err := s.deps.Store.ListShadowCopies(r.Context(), clientID, deviceID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list shadow copies")
		return
	}

	copies := make([]ShadowCopy, len(recs))
	for i, rec := range recs {
		copies[i] = toShadowCopy(rec)
	}

	writeJSON(w, http.StatusOK, ShadowCopiesResponse{ShadowCopies: copies})
}

// handleGetShadowCopy gets a single shadow copy.
func (s *Server) handleGetShadowCopy(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	copyID := r.PathValue("copyID")
	if clientID == "" || copyID == "" {
		writeError(w, http.StatusBadRequest, "missing client ID or copy ID")
		return
	}

	rec, err := s.deps.Store.GetShadowCopy(r.Context(), clientID, copyID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "shadow copy not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get shadow copy")
		return
	}

	writeJSON(w, http.StatusOK, toShadowCopy(rec))
}

// handleCreateRansomwareRestoreRequest creates a new ransomware restore request.
func (s *Server) handleCreateRansomwareRestoreRequest(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	if clientID == "" {
		writeError(w, http.StatusBadRequest, "missing client ID")
		return
	}

	var req RansomwareRestoreCreateRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.ProcessGUID = strings.TrimSpace(req.ProcessGUID)
	req.ProcessName = strings.TrimSpace(req.ProcessName)
	req.ShadowCopyID = strings.TrimSpace(req.ShadowCopyID)
	req.AlertID = strings.TrimSpace(req.AlertID)

	if req.AlertID == "" {
		writeError(w, http.StatusBadRequest, "alert_id is required")
		return
	}
	if req.ShadowCopyID == "" {
		writeError(w, http.StatusBadRequest, "shadow_copy_id is required")
		return
	}
	if req.ProcessGUID == "" {
		writeError(w, http.StatusBadRequest, "process_guid is required")
		return
	}
	if req.ProcessName == "" {
		writeError(w, http.StatusBadRequest, "process_name is required")
		return
	}
	if len(req.FilesToRestore) == 0 {
		writeError(w, http.StatusBadRequest, "at least one file to restore is required")
		return
	}

	// For now, require device_id in the request since we don't have GetAlert on Store
	// In the future, this could be looked up from the alert
	deviceID := r.URL.Query().Get("device_id")
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, "device_id query parameter is required")
		return
	}

	_, adm, _ := auth.PrincipalFromContext(r.Context())
	requestedBy := ""
	if adm != nil {
		requestedBy = adm.ID
	}

	rec, err := s.deps.Store.CreateRansomwareRestoreRequest(r.Context(), clientID, req, deviceID, requestedBy)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create ransomware restore request")
		return
	}

	request, err := toRansomwareRestoreRequest(rec)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not parse created request")
		return
	}
	// #nosec G104 -- AppendAudit is best-effort, error is intentionally ignored.
	s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "ransomware_restore_request_create",
		Target:   request.ID,
		Details:  map[string]string{"alert_id": req.AlertID, "shadow_copy_id": req.ShadowCopyID, "file_count": strconv.Itoa(len(req.FilesToRestore))},
	})

	writeJSON(w, http.StatusCreated, request)
}

// handleListRansomwareRestoreRequests lists ransomware restore requests for a client.
func (s *Server) handleListRansomwareRestoreRequests(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	if clientID == "" {
		writeError(w, http.StatusBadRequest, "missing client ID")
		return
	}

	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		if v, err := strconv.Atoi(l); err == nil && v > 0 && v <= 500 {
			limit = v
		}
	}

	recs, err := s.deps.Store.ListRansomwareRestoreRequests(r.Context(), clientID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list ransomware restore requests")
		return
	}

	requests := make([]RansomwareRestoreRequest, len(recs))
	for i, rec := range recs {
		req, err := toRansomwareRestoreRequest(rec)
		if err != nil {
			continue
		}
		requests[i] = req
	}

	writeJSON(w, http.StatusOK, RansomwareRestoreRequestsResponse{Requests: requests})
}

// handleGetRansomwareRestoreRequest gets a single ransomware restore request.
func (s *Server) handleGetRansomwareRestoreRequest(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	requestID := r.PathValue("requestID")
	if clientID == "" || requestID == "" {
		writeError(w, http.StatusBadRequest, "missing client ID or request ID")
		return
	}

	rec, err := s.deps.Store.GetRansomwareRestoreRequest(r.Context(), clientID, requestID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "ransomware restore request not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get ransomware restore request")
		return
	}

	request, err := toRansomwareRestoreRequest(rec)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not parse request")
		return
	}

	writeJSON(w, http.StatusOK, request)
}

// handleApproveRansomwareRestoreRequest approves a ransomware restore request.
func (s *Server) handleApproveRansomwareRestoreRequest(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	requestID := r.PathValue("requestID")
	if clientID == "" || requestID == "" {
		writeError(w, http.StatusBadRequest, "missing client ID or request ID")
		return
	}

	var req RansomwareRestoreApproveRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	// Build canonical target for step-up verification
	target := stepUpShadowCopyRestoreV1{
		ClientID:  clientID,
		RequestID: requestID,
	}

	// Verify step-up using requireActionStepUp
	if !s.requireActionStepUp(w, r, StepUpActionShadowCopyRestore, target, req.StepUp) {
		return
	}

	request, err := s.deps.Store.ApproveRansomwareRestoreRequest(r.Context(), clientID, requestID, adm.ID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "ransomware restore request not found")
			return
		}
		if errors.Is(err, ErrInvalidState) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "could not approve ransomware restore request")
		return
	}

	// #nosec G104 -- AppendAudit is best-effort, error is intentionally ignored.
	s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "ransomware_restore_request_approve",
		Target:   requestID,
	})

	writeJSON(w, http.StatusOK, request)
}

// handleGetRansomwareRestoreResults gets restore results for a request.
func (s *Server) handleGetRansomwareRestoreResults(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	requestID := r.PathValue("requestID")
	if clientID == "" || requestID == "" {
		writeError(w, http.StatusBadRequest, "missing client ID or request ID")
		return
	}

	recs, err := s.deps.Store.ListRansomwareRestoreResults(r.Context(), clientID, requestID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list ransomware restore results")
		return
	}

	results := make([]RansomwareRestoreResult, len(recs))
	for i, rec := range recs {
		results[i] = toRansomwareRestoreResult(rec)
	}

	writeJSON(w, http.StatusOK, RansomwareRestoreResultsResponse{Results: results})
}

// ShadowCopyScheduleRecord is the database record for a shadow copy schedule.
type ShadowCopyScheduleRecord struct {
	ID            string
	TenantID      string
	DeviceID      string
	VolumePath    string
	ScheduleCron  string
	Enabled       bool
	MaxStoragePct int
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// ShadowCopyRecord is the database record for a shadow copy.
type ShadowCopyRecord struct {
	ID            string
	TenantID      string
	DeviceID      string
	ScheduleID    string
	VolumePath    string
	VSSSnapshotID string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	SizeBytes     int64
}

// RansomwareRestoreRequestRecord is the database record for a ransomware restore request.
type RansomwareRestoreRequestRecord struct {
	ID             string
	TenantID       string
	DeviceID       string
	AlertID        string
	ShadowCopyID   string
	ProcessGUID    string
	ProcessName    string
	FilesToRestore []byte // JSON
	Status         string
	RequestedBy    string
	ApprovedBy     string
	ApprovedAt     *time.Time
	StartedAt      *time.Time
	CompletedAt    *time.Time
	ResultDetail   string
	CreatedAt      time.Time
}

// RansomwareRestoreResultRecord is the database record for a restore result.
type RansomwareRestoreResultRecord struct {
	RequestID    string
	TenantID     string
	FilePath     string
	OriginalSize int64
	RestoredSize int64
	Status       string
	ErrorDetail  string
	CompletedAt  *time.Time
}

// toShadowCopySchedule converts a database record to API type.
func toShadowCopySchedule(rec ShadowCopyScheduleRecord) ShadowCopySchedule {
	return ShadowCopySchedule(rec)
}

// toShadowCopy converts a database record to API type.
func toShadowCopy(rec ShadowCopyRecord) ShadowCopy {
	return ShadowCopy(rec)
}

// toRansomwareRestoreRequest converts a database record to API type.
func toRansomwareRestoreRequest(rec RansomwareRestoreRequestRecord) (RansomwareRestoreRequest, error) {
	var files []FileToRestore
	if len(rec.FilesToRestore) > 0 {
		if err := json.Unmarshal(rec.FilesToRestore, &files); err != nil {
			files = nil
		}
	}
	return RansomwareRestoreRequest{
		ID:             rec.ID,
		TenantID:       rec.TenantID,
		DeviceID:       rec.DeviceID,
		AlertID:        rec.AlertID,
		ShadowCopyID:   rec.ShadowCopyID,
		ProcessGUID:    rec.ProcessGUID,
		ProcessName:    rec.ProcessName,
		FilesToRestore: files,
		Status:         rec.Status,
		RequestedBy:    rec.RequestedBy,
		ApprovedBy:     rec.ApprovedBy,
		ApprovedAt:     rec.ApprovedAt,
		StartedAt:      rec.StartedAt,
		CompletedAt:    rec.CompletedAt,
		ResultDetail:   rec.ResultDetail,
		CreatedAt:      rec.CreatedAt,
	}, nil
}

// toRansomwareRestoreResult converts a database record to API type.
func toRansomwareRestoreResult(rec RansomwareRestoreResultRecord) RansomwareRestoreResult {
	return RansomwareRestoreResult(rec)
}
