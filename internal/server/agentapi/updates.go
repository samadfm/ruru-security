// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/release"
)

const (
	// MaxRollbacksPerDevicePerHour caps POST /agent/v1/rollback per device.
	MaxRollbacksPerDevicePerHour = 3
)

// RollbackEvent is posted by an authenticated agent/updater to POST /agent/v1/rollback
// after a post-swap health check failure so the server can record the rollback,
// alert admins, and apply the B-047 R2.6 pause rule.
type RollbackEvent struct {
	ReleaseID      string `json:"release_id"`
	KeyID          string `json:"key_id"`
	ReleaseCounter uint64 `json:"release_counter"`
	Version        string `json:"version"`
	Reason         string `json:"reason"`
}

func (h *Handler) allowRollback(deviceID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rollbackTimes == nil {
		h.rollbackTimes = make(map[string][]time.Time)
	}
	now := h.now()
	cutoff := now.Add(-time.Hour)
	recent := h.rollbackTimes[deviceID][:0]
	for _, ts := range h.rollbackTimes[deviceID] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	if len(recent) >= MaxRollbacksPerDevicePerHour {
		h.rollbackTimes[deviceID] = recent
		return false
	}
	recent = append(recent, now)
	h.rollbackTimes[deviceID] = recent
	return true
}

func (h *Handler) rollback(w http.ResponseWriter, r *http.Request) {
	c, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	if c.status == "pending" {
		http.Error(w, `{"error":"device pending approval"}`, http.StatusForbidden)
		return
	}
	if !h.allowRollback(c.id.DeviceID) {
		http.Error(w, `{"error":"rollback rate limit exceeded"}`, http.StatusTooManyRequests)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<10+1))
	if err != nil || len(body) > 16<<10 {
		http.Error(w, `{"error":"too large"}`, http.StatusRequestEntityTooLarge)
		return
	}
	var ev RollbackEvent
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil || dec.More() {
		http.Error(w, `{"error":"bad rollback payload"}`, http.StatusBadRequest)
		return
	}
	ev.ReleaseID = clean(ev.ReleaseID, 64)
	ev.KeyID = clean(ev.KeyID, 64)
	ev.Version = clean(ev.Version, 64)
	ev.Reason = clean(ev.Reason, 512)
	if ev.ReleaseID == "" || ev.ReleaseCounter == 0 {
		http.Error(w, `{"error":"release_id and release_counter required"}`, http.StatusBadRequest)
		return
	}

	paused := false
	if h.OnRollback != nil {
		paused = h.OnRollback(r.Context(), c.id.TenantID, c.id.DeviceID, ev)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":             true,
		"release_paused": paused,
	})
}

// serveReleaseFile serves stored verified release files for mTLS-authenticated
// active agents at GET /agent/v1/releases/{id}/{file...} using os.OpenRoot and
// strictly allowing only manifest.json, manifest.sig, or files/<artifact> listed
// in that release's verified manifest (B-047 4d1).
func (h *Handler) serveReleaseFile(w http.ResponseWriter, r *http.Request) {
	c, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	if c.status == "pending" {
		http.Error(w, `{"error":"device pending approval"}`, http.StatusForbidden)
		return
	}
	if h.LookupRelease == nil {
		http.Error(w, `{"error":"releases not configured"}`, http.StatusNotFound)
		return
	}
	relID := strings.TrimSpace(r.PathValue("id"))
	fileParam := strings.TrimSpace(r.PathValue("file"))
	if relID == "" || fileParam == "" {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}

	storageDir, allowed, found := h.LookupRelease(r.Context(), relID)
	if !found || strings.TrimSpace(storageDir) == "" {
		http.Error(w, `{"error":"release not found"}`, http.StatusNotFound)
		return
	}

	var openRel string
	switch fileParam {
	case "manifest.json", "manifest.sig":
		openRel = fileParam
	default:
		if !strings.HasPrefix(fileParam, "files/") {
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
			return
		}
		candidate := strings.TrimPrefix(fileParam, "files/")
		if !release.IsSafeBundleFilename(candidate) {
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
			return
		}
		matched := false
		for _, a := range allowed {
			if a == candidate {
				matched = true
				break
			}
		}
		if !matched {
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
			return
		}
		openRel = candidate
	}

	root, err := os.OpenRoot(storageDir)
	if err != nil {
		http.Error(w, `{"error":"release storage unavailable"}`, http.StatusNotFound)
		return
	}
	defer func() { _ = root.Close() }()

	f, err := root.Open(openRel)
	if err != nil {
		http.Error(w, `{"error":"file not found"}`, http.StatusNotFound)
		return
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil || info.IsDir() {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, openRel, info.ModTime(), f)
}
