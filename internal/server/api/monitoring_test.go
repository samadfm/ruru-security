// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/setup"
)

func setupMonitoringTestEnv(t *testing.T, now time.Time) (*Server, *MemStore, *auth.Service, string, *auth.Session, string, string) {
	t.Helper()
	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := NewMemStore()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		InstallMode:     InstallModeProvider,
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ownerKey := newAPITestKey(t, "mon-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4400")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4400")
	cookieTok, sess, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4400")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}

	client, err := store.CreateClient(ctx, Client{Name: "Acme NZ", Country: "NZ"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	site, err := store.CreateClientSite(ctx, client.ID, "Auckland HQ")
	if err != nil {
		t.Fatalf("CreateClientSite: %v", err)
	}
	deviceID := "22222222-2222-4222-8222-222222222222"
	if err := store.UpsertDevice(ctx, Device{
		ID:       deviceID,
		TenantID: client.ID,
		SiteID:   site.ID,
		SiteName: site.Name,
		Hostname: "WS-AKL-01",
		OSName:   "Windows 11",
		Status:   "active",
		Online:   true,
		LastSeen: now,
	}); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}
	return srv, store, authSvc, cookieTok, sess, client.ID, deviceID
}

func makeAuthedJSONReq(method, path string, body any, cookieTok string, sess *auth.Session) *http.Request {
	var rdr *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Header.Set("Origin", "https://localhost:9443")
	req.Header.Set("X-Ruru-Request", "1")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	if cookieTok != "" {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookieTok})
	}
	if sess != nil {
		req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(sess))
	}
	return req
}

func TestMonitoringEndpointsAndLiveMode(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
	srv, store, _, cookieTok, sess, clientID, deviceID := setupMonitoringTestEnv(t, now)
	ctx := context.Background()

	// Seed 2 metrics samples.
	if err := store.InsertDeviceMetrics(ctx, clientID, deviceID, []DeviceMetricSample{
		{
			SampledAt:     now.Add(-2 * time.Minute),
			Resolution:    MetricResolution30s,
			CPUPct:        42.5,
			RAMUsedBytes:  8 << 30,
			RAMTotalBytes: 16 << 30,
			Disks: []DeviceMetricDisk{
				{Mount: "C:", UsedBytes: 180 << 30, TotalBytes: 256 << 30},
			},
			DiskReadBPS:   102400,
			DiskWriteBPS:  204800,
			NetInBPS:      50000,
			NetOutBPS:     25000,
			UptimeSeconds: 86400,
			TopCPUProcesses: []DeviceMetricProcess{
				{Name: "chrome.exe", PID: 1234},
			},
		},
		{
			SampledAt:     now.Add(-1 * time.Minute),
			Resolution:    MetricResolution30s,
			CPUPct:        67.2,
			RAMUsedBytes:  12 << 30,
			RAMTotalBytes: 16 << 30,
			Disks: []DeviceMetricDisk{
				{Mount: "C:", UsedBytes: 190 << 30, TotalBytes: 256 << 30},
			},
			UptimeSeconds: 86460,
		},
	}); err != nil {
		t.Fatalf("InsertDeviceMetrics: %v", err)
	}

	// 1. GET /api/v1/monitoring/fleet returns latest metric and site options.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, makeAuthedJSONReq(http.MethodGet, "/api/v1/monitoring/fleet", nil, cookieTok, sess))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/monitoring/fleet status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var fleetResp FleetMonitoringResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &fleetResp); err != nil {
		t.Fatalf("unmarshal fleet: %v", err)
	}
	if len(fleetResp.Devices) != 1 {
		t.Fatalf("fleet devices = %d, want 1", len(fleetResp.Devices))
	}
	if fleetResp.Devices[0].Latest == nil || fleetResp.Devices[0].Latest.CPUPct != 67.2 {
		t.Fatalf("unexpected latest metric: %+v", fleetResp.Devices[0].Latest)
	}
	if len(fleetResp.Sites) != 1 || fleetResp.Sites[0].Name != "Auckland HQ" {
		t.Fatalf("unexpected sites: %+v", fleetResp.Sites)
	}

	// 2. GET /api/v1/devices/{id}/metrics?range=1h returns both samples.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, makeAuthedJSONReq(http.MethodGet, "/api/v1/devices/"+deviceID+"/metrics?range=1h", nil, cookieTok, sess))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET metrics 1h status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var devMetrics struct {
		DeviceID  string               `json:"device_id"`
		Range     string               `json:"range"`
		LiveUntil string               `json:"live_until"`
		Samples   []DeviceMetricSample `json:"samples"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &devMetrics); err != nil {
		t.Fatalf("unmarshal device metrics: %v", err)
	}
	if len(devMetrics.Samples) != 2 {
		t.Fatalf("samples len = %d, want 2", len(devMetrics.Samples))
	}

	// Invalid range returns 400.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, makeAuthedJSONReq(http.MethodGet, "/api/v1/devices/"+deviceID+"/metrics?range=99y", nil, cookieTok, sess))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid range status = %d, want 400", rec.Code)
	}

	// 3. POST /api/v1/devices/{id}/metrics/live starts 5m live mode, writes audit, and rate-limits after 6 calls.
	for i := 0; i < metricsLiveRateLimit; i++ {
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, makeAuthedJSONReq(http.MethodPost, "/api/v1/devices/"+deviceID+"/metrics/live", map[string]any{"duration_seconds": 300}, cookieTok, sess))
		if rec.Code != http.StatusOK {
			t.Fatalf("live start #%d status = %d, body = %s", i+1, rec.Code, rec.Body.String())
		}
	}
	// 7th call within 10 minutes must be rate limited (429).
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, makeAuthedJSONReq(http.MethodPost, "/api/v1/devices/"+deviceID+"/metrics/live", map[string]any{"duration_seconds": 300}, cookieTok, sess))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("7th live start status = %d, want 429", rec.Code)
	}

	// Confirm audit log recorded device.metrics.live_start.
	audits, err := store.ListAudit(ctx, AuditQuery{ClientID: clientID, Limit: 20})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	foundAudit := false
	for _, a := range audits {
		if a.Action == "device.metrics.live_start" && a.Target == deviceID {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("expected device.metrics.live_start audit entry")
	}

	// Confirm live_until is now stored and returned on GET metrics.
	lu, err := store.GetDeviceMetricsLiveUntil(ctx, clientID, deviceID)
	if err != nil || !lu.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("liveUntil = %v (err %v), want %v", lu, err, now.Add(5*time.Minute))
	}
}
