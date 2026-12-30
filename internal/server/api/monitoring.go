// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

const (
	metricsLiveDuration        = 5 * time.Minute
	metricsLiveIntervalSeconds = 5
	metricsLiveRateLimit       = 6
	metricsLiveMaxConcurrent   = 5
	metricsLiveRateWindow      = 10 * time.Minute
)

// metricsLiveRateLimiter bounds how often an admin can trigger 5-second live
// metrics sampling on a device.
type metricsLiveRateLimiter struct {
	mu      sync.Mutex
	buckets map[string][]time.Time
	window  time.Duration
	maxReqs int
	active  map[string]map[string]time.Time
}

func newMetricsLiveRateLimiter() *metricsLiveRateLimiter {
	return &metricsLiveRateLimiter{
		buckets: make(map[string][]time.Time),
		active:  make(map[string]map[string]time.Time),
		window:  metricsLiveRateWindow,
		maxReqs: metricsLiveRateLimit,
	}
}

func (rl *metricsLiveRateLimiter) Allow(key string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	cutoff := now.Add(-rl.window)
	prev := rl.buckets[key]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= rl.maxReqs {
		rl.buckets[key] = kept
		return false
	}
	kept = append(kept, now)
	rl.buckets[key] = kept
	// Bound map size under churn.
	if len(rl.buckets) > 10000 {
		for k, v := range rl.buckets {
			if len(v) == 0 || !v[len(v)-1].After(cutoff) {
				delete(rl.buckets, k)
			}
		}
	}
	return true
}

// ReserveLive records that adminID has live monitoring running on deviceID until
// the given time. It refuses when the admin already has metricsLiveMaxConcurrent
// other devices in live mode, so 1 admin or script cannot wake a whole fleet.
func (rl *metricsLiveRateLimiter) ReserveLive(adminID, deviceID string, until, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	devs := rl.active[adminID]
	if devs == nil {
		devs = make(map[string]time.Time)
		rl.active[adminID] = devs
	}
	for id, exp := range devs {
		if !exp.After(now) {
			delete(devs, id)
		}
	}
	if _, running := devs[deviceID]; !running && len(devs) >= metricsLiveMaxConcurrent {
		return false
	}
	devs[deviceID] = until
	return true
}

// resolveMonitoringTenantIDs returns the exact list of tenant IDs that admin is
// permitted to read. When admin.TenantIDs is explicitly populated, only those
// tenants are returned; otherwise accessible clients are resolved from the store.
func (s *Server) resolveMonitoringTenantIDs(ctx context.Context, admin *auth.Admin) ([]string, error) {
	if admin == nil {
		return nil, nil
	}
	if len(admin.TenantIDs) > 0 {
		out := make([]string, 0, len(admin.TenantIDs))
		for _, tid := range admin.TenantIDs {
			if tid != "" && admin.CanAccessTenant(tid) {
				out = append(out, tid)
			}
		}
		return out, nil
	}
	clients, err := s.deps.Store.ListClients(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(clients))
	for _, c := range clients {
		if admin.CanAccessTenant(c.ID) {
			out = append(out, c.ID)
		}
	}
	return out, nil
}

// handleGetDeviceMetrics handles GET /api/v1/devices/{id}/metrics?range=1h|24h|7d.
func (s *Server) handleGetDeviceMetrics(w http.ResponseWriter, r *http.Request) {
	_, admin, ok := auth.PrincipalFromContext(r.Context())
	if !ok || admin == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	deviceID := strings.TrimSpace(r.PathValue("id"))
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, "missing device id")
		return
	}
	rangeParam := strings.TrimSpace(r.URL.Query().Get("range"))
	if rangeParam == "" {
		rangeParam = "1h"
	}
	now := s.nowUTC()
	var since time.Time
	resolution := MetricResolution30s
	limit := 1000
	switch rangeParam {
	case "1h":
		since = now.Add(-1 * time.Hour)
		resolution = MetricResolution30s
		limit = 1000
	case "24h":
		since = now.Add(-24 * time.Hour)
		resolution = MetricResolution30s
		limit = 3000
	case "7d":
		since = now.Add(-7 * 24 * time.Hour)
		resolution = MetricResolution5m
		limit = 2500
	default:
		writeError(w, http.StatusBadRequest, "range must be 1h, 24h, or 7d")
		return
	}

	tenantIDs, err := s.resolveMonitoringTenantIDs(r.Context(), admin)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to resolve tenant scope")
		return
	}
	tenantID, err := s.deps.Store.FindDeviceTenant(r.Context(), tenantIDs, deviceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to look up device")
		return
	}

	samples, err := s.deps.Store.ListDeviceMetrics(r.Context(), tenantID, deviceID, resolution, since, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load device metrics")
		return
	}
	// For 7d view on freshly enrolled devices before the first 5-minute rollup completes,
	// fall back to 30-second samples so charts are not blank.
	if rangeParam == "7d" && len(samples) == 0 {
		if raw, err := s.deps.Store.ListDeviceMetrics(r.Context(), tenantID, deviceID, MetricResolution30s, since, limit); err == nil {
			samples = raw
		}
	}

	var liveUntilStr string
	if lu, err := s.deps.Store.GetDeviceMetricsLiveUntil(r.Context(), tenantID, deviceID); err == nil && lu.After(now) {
		liveUntilStr = lu.UTC().Format(time.RFC3339)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"device_id":  deviceID,
		"range":      rangeParam,
		"live_until": liveUntilStr,
		"samples":    samples,
	})
}

// handleGetFleetMonitoring handles GET /api/v1/monitoring/fleet?site_id=...&group_id=...
func (s *Server) handleGetFleetMonitoring(w http.ResponseWriter, r *http.Request) {
	_, admin, ok := auth.PrincipalFromContext(r.Context())
	if !ok || admin == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	tenantIDs, err := s.resolveMonitoringTenantIDs(r.Context(), admin)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to resolve tenant scope")
		return
	}
	siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
	groupID := strings.TrimSpace(r.URL.Query().Get("group_id"))

	resp, err := s.deps.Store.ListFleetLatestMetrics(r.Context(), tenantIDs, siteID, groupID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load fleet monitoring")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleStartDeviceMetricsLive handles POST /api/v1/devices/{id}/metrics/live.
// Starts 5-second live sampling on the target device for 5 minutes (audited, rate limited).
func (s *Server) handleStartDeviceMetricsLive(w http.ResponseWriter, r *http.Request) {
	_, admin, ok := auth.PrincipalFromContext(r.Context())
	if !ok || admin == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	deviceID := strings.TrimSpace(r.PathValue("id"))
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, "missing device id")
		return
	}

	// Accept an empty body or optional JSON payload with duration_seconds (capped at 300 s).
	var body struct {
		DurationSeconds int `json:"duration_seconds,omitempty"`
	}
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil {
			writeError(w, http.StatusBadRequest, "failed to read request body")
			return
		}
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &body); err != nil {
				writeError(w, http.StatusBadRequest, "invalid request payload")
				return
			}
		}
	}
	dur := metricsLiveDuration
	if body.DurationSeconds > 0 && body.DurationSeconds < 300 {
		dur = time.Duration(body.DurationSeconds) * time.Second
	}

	tenantIDs, err := s.resolveMonitoringTenantIDs(r.Context(), admin)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to resolve tenant scope")
		return
	}
	tenantID, err := s.deps.Store.FindDeviceTenant(r.Context(), tenantIDs, deviceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to look up device")
		return
	}
	if !admin.CanWriteTenant(tenantID) {
		writeError(w, http.StatusForbidden, "write permission is required to start live monitoring")
		return
	}

	now := s.nowUTC()
	if s.metricsLiveLimiter != nil {
		if !s.metricsLiveLimiter.Allow(admin.ID+":"+deviceID, now) {
			writeError(w, http.StatusTooManyRequests, "too many live monitoring requests; try again later")
			return
		}
	}

	liveUntil := now.Add(dur)
	if s.metricsLiveLimiter != nil && !s.metricsLiveLimiter.ReserveLive(admin.ID, deviceID, liveUntil, now) {
		writeError(w, http.StatusTooManyRequests, "live monitoring is already running on 5 devices; wait for one to finish")
		return
	}
	if err := s.deps.Store.SetDeviceMetricsLiveUntil(r.Context(), tenantID, deviceID, liveUntil); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to start live monitoring")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		At:       now,
		ClientID: tenantID,
		Actor:    admin.Email,
		Action:   "device.metrics.live_start",
		Target:   deviceID,
		Details: map[string]string{
			"actor_id":                 admin.ID,
			"device_id":                deviceID,
			"metrics_interval_seconds": "5",
			"live_until":               liveUntil.Format(time.RFC3339),
		},
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"device_id":                deviceID,
		"metrics_interval_seconds": metricsLiveIntervalSeconds,
		"live_until":               liveUntil.Format(time.RFC3339),
	})
}
