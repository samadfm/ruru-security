// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/server/api"
)

// diagBundleRateLimiter tracks upload times per device for rate limiting.
type diagBundleRateLimiter struct {
	mu         sync.Mutex
	uploads    map[string][]time.Time
	maxPerHour int
	window     time.Duration
}

func newDiagBundleRateLimiter(maxPerHour int, window time.Duration) *diagBundleRateLimiter {
	return &diagBundleRateLimiter{
		uploads:    make(map[string][]time.Time),
		maxPerHour: maxPerHour,
		window:     window,
	}
}

func (r *diagBundleRateLimiter) allow(deviceID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	cutoff := now.Add(-r.window)
	times := r.uploads[deviceID]
	var recent []time.Time
	for _, t := range times {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	if len(recent) >= r.maxPerHour {
		r.uploads[deviceID] = recent
		return false
	}
	recent = append(recent, now)
	r.uploads[deviceID] = recent
	return true
}

// MaxDiagBundleBytes is the maximum size of a diagnostic bundle upload (10 MiB).
const MaxDiagBundleBytes = 10 << 20

// maxDiagBundleEntries is the maximum number of entries allowed in a ZIP bundle.
const maxDiagBundleEntries = 100

// maxDiagBundleUncompressedSize is the maximum total uncompressed size (50 MiB).
const maxDiagBundleUncompressedSize = 50 << 20

// diagErrorResponse writes a JSON error response.
func diagErrorResponse(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// CommandResultReport is posted by an agent to POST /agent/v1/commands/{id}/result.
type CommandResultReport struct {
	Status      string `json:"status"` // "executed", "refused", "failed"
	Detail      string `json:"detail,omitempty"`
	TamperStage string `json:"tamper_stage,omitempty"`
}

func (h *Handler) serveCRL(w http.ResponseWriter, r *http.Request) {
	c, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	if c.status == "pending" {
		http.Error(w, `{"error":"device pending approval"}`, http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if h.GetLatestCRL != nil {
		if rec := h.GetLatestCRL(r.Context()); rec != nil {
			_ = json.NewEncoder(w).Encode(rec.CRL)
			return
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"crl_version": 0})
}

func (h *Handler) commandResult(w http.ResponseWriter, r *http.Request) {
	c, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	if c.status == "pending" {
		http.Error(w, `{"error":"device pending approval"}`, http.StatusForbidden)
		return
	}
	commandID := strings.TrimSpace(r.PathValue("id"))
	if len(commandID) != 36 {
		http.Error(w, `{"error":"invalid command id"}`, http.StatusBadRequest)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	if err != nil {
		http.Error(w, `{"error":"read error"}`, http.StatusBadRequest)
		return
	}
	var rep CommandResultReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
		return
	}
	rep.Status = strings.ToLower(strings.TrimSpace(rep.Status))
	if rep.Status != "executed" && rep.Status != "refused" && rep.Status != "failed" {
		http.Error(w, `{"error":"status must be executed, refused, or failed"}`, http.StatusBadRequest)
		return
	}
	rep.Detail = clean(rep.Detail, 4000)
	rep.TamperStage = clean(rep.TamperStage, 64)

	if h.OnCommandResult != nil {
		if err := h.OnCommandResult(r.Context(), c.id.TenantID, c.id.DeviceID, commandID, rep); err != nil {
			http.Error(w, `{"error":"could not record result"}`, http.StatusInternalServerError)
			return
		}
	}
	if rep.TamperStage != "" && h.Store != nil {
		_, _ = h.Store.AddAgentAlert(api.WithAgentTenant(r.Context(), c.id.TenantID), api.Alert{
			TenantID: c.id.TenantID,
			DeviceID: c.id.DeviceID,
			Severity: "high",
			Category: "command_tamper",
			Title:    "Signed command refused (" + rep.TamperStage + ")",
			Detail:   rep.Detail,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

// legacyGone returns 410 Gone for routes that existed in older releases
// but have been removed. This lets old agents back off cleanly.
func (h *Handler) legacyGone(w http.ResponseWriter, r *http.Request) {
	_, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	http.Error(w, `{"error":"route removed in this release"}`, http.StatusGone)
}

func (h *Handler) diagBundleUpload(w http.ResponseWriter, r *http.Request) {
	c, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	if c.status == "pending" {
		diagErrorResponse(w, http.StatusForbidden, "device pending approval")
		return
	}
	deviceID := strings.TrimSpace(r.PathValue("deviceID"))
	if deviceID != c.id.DeviceID {
		diagErrorResponse(w, http.StatusForbidden, "device mismatch")
		return
	}

	data, err := io.ReadAll(io.LimitReader(r.Body, MaxDiagBundleBytes+1))
	if err != nil || len(data) > MaxDiagBundleBytes {
		diagErrorResponse(w, http.StatusRequestEntityTooLarge, "bundle too large")
		return
	}

	// Validate ZIP structure, entry count, and uncompressed size.
	if err := validateDiagBundleZIP(data); err != nil {
		diagErrorResponse(w, http.StatusBadRequest, "invalid diagnostic bundle")
		return
	}

	// Rate limit: max 10 uploads per hour per device.
	h.mu.Lock()
	if h.diagRateLimiter == nil {
		h.diagRateLimiter = newDiagBundleRateLimiter(10, time.Hour)
	}
	limiter := h.diagRateLimiter
	h.mu.Unlock()
	if !limiter.allow(deviceID) {
		diagErrorResponse(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}

	if h.OnDiagBundleUpload != nil {
		if err := h.OnDiagBundleUpload(r.Context(), c.id.TenantID, c.id.DeviceID, data); err != nil {
			diagErrorResponse(w, http.StatusInternalServerError, "could not store bundle")
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"ok": "true"})
}

func validateDiagBundleZIP(data []byte) error {
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("not a valid zip archive: %w", err)
	}
	if len(r.File) > maxDiagBundleEntries {
		return fmt.Errorf("too many entries (%d, max %d)", len(r.File), maxDiagBundleEntries)
	}
	var totalUncompressed int64
	for _, f := range r.File {
		if f.Name == "" {
			return fmt.Errorf("invalid entry path: empty name")
		}
		if strings.HasPrefix(f.Name, "/") || strings.HasPrefix(f.Name, "\\") {
			return fmt.Errorf("invalid entry path: %s", f.Name)
		}
		if strings.Contains(f.Name, "\\") || strings.Contains(f.Name, ":") {
			return fmt.Errorf("invalid entry path: %s", f.Name)
		}
		if filepath.IsAbs(f.Name) {
			return fmt.Errorf("invalid entry path: %s", f.Name)
		}
		// Check each path segment for ".." or "." (zip slip protection for forward-slash paths)
		segments := strings.Split(f.Name, "/")
		for _, seg := range segments {
			if seg == ".." || seg == "." {
				return fmt.Errorf("invalid entry path: %s", f.Name)
			}
		}
		if f.UncompressedSize64 > uint64(maxDiagBundleUncompressedSize) {
			return fmt.Errorf("uncompressed size exceeds %d bytes", maxDiagBundleUncompressedSize)
		}
		totalUncompressed += int64(f.UncompressedSize64)
		if totalUncompressed > maxDiagBundleUncompressedSize {
			return fmt.Errorf("uncompressed size exceeds %d bytes", maxDiagBundleUncompressedSize)
		}
	}
	return nil
}
