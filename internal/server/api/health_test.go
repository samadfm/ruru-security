// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/posture/rules"
	"github.com/ruru-security/ruru/internal/server/auth"
)

func TestHealthHandlersRoleScopeAndTenantIsolation(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	clientA, err := store.CreateClient(ctx, Client{ID: "health-client-a", Name: "A"})
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := store.CreateClient(ctx, Client{ID: "health-client-b", Name: "B"})
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range []Device{
		{ID: "device-a", TenantID: clientA.ID, OSName: "Windows 11", LastSeen: time.Now().UTC()},
		{ID: "device-b", TenantID: clientB.ID, OSName: "Windows 11", LastSeen: time.Now().UTC()},
	} {
		if err := store.UpsertDevice(ctx, device); err != nil {
			t.Fatal(err)
		}
	}
	healthRules, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{deps: Dependencies{Store: store}, healthRules: healthRules}
	viewer := &auth.Admin{ID: "viewer", Role: auth.RoleViewer, TenantIDs: []string{clientA.ID}}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleFleetHealth(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer health status = %d: %s", rec.Code, rec.Body.String())
	}
	var fleet healthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &fleet); err != nil {
		t.Fatal(err)
	}
	if fleet.Coverage.DevicesTotal != 1 {
		t.Fatalf("viewer saw %d devices, want only Client A", fleet.Coverage.DevicesTotal)
	}
	for _, rule := range fleet.Rules {
		if rule.ID == "RURU-HR-0001" && rule.ManualFromCheck != "RURU-POS-0001" {
			t.Fatalf("health rule manual check = %q, want RURU-POS-0001", rule.ManualFromCheck)
		}
	}

	clientHandler := auth.RequireClientScope(func(r *http.Request) string { return r.PathValue("clientID") })(http.HandlerFunc(srv.handleClientHealth))
	allowedReq := httptest.NewRequest(http.MethodGet, "/api/v1/clients/health-client-a/health", nil)
	allowedReq.SetPathValue("clientID", clientA.ID)
	allowedReq = allowedReq.WithContext(auth.WithPrincipal(allowedReq.Context(), &auth.Session{}, viewer))
	allowedRec := httptest.NewRecorder()
	clientHandler.ServeHTTP(allowedRec, allowedReq)
	if allowedRec.Code != http.StatusOK {
		t.Fatalf("viewer Client health status = %d: %s", allowedRec.Code, allowedRec.Body.String())
	}

	clientReq := httptest.NewRequest(http.MethodGet, "/api/v1/clients/health-client-b/health", nil)
	clientReq.SetPathValue("clientID", clientB.ID)
	clientReq = clientReq.WithContext(auth.WithPrincipal(clientReq.Context(), &auth.Session{}, viewer))
	clientRec := httptest.NewRecorder()
	clientHandler.ServeHTTP(clientRec, clientReq)
	if clientRec.Code != http.StatusForbidden && clientRec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant health status = %d, want 403 or 404", clientRec.Code)
	}

	unauthenticated := httptest.NewRecorder()
	srv.handleFleetHealth(unauthenticated, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated health status = %d", unauthenticated.Code)
	}
}

func TestHealthExcludesLinuxFromWindowsRulesAndMarksStaleDeviceFailing(t *testing.T) {
	healthRules, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	srv := &Server{deps: Dependencies{Now: func() time.Time { return now }}, healthRules: healthRules}

	linux := srv.buildHealthResponse([]Device{{ID: "linux-device", OSName: "Ubuntu Linux", LastSeen: now, PostureChecks: []PostureCheckSummary{{ID: "RURU-POS-0001", State: "pass"}}}})
	for _, result := range linux.Rules {
		if result.ID == "RURU-HR-0001" && (result.Status != "not_measured" || result.Counts.InScope != 0) {
			t.Fatalf("Linux device affected Windows-only rule: %+v", result)
		}
	}

	stale := srv.buildHealthResponse([]Device{{ID: "stale-device", OSName: "Windows 11", LastSeen: now.Add(-25 * time.Hour), PostureChecks: []PostureCheckSummary{{ID: "RURU-POS-0001", State: "pass"}}}})
	for _, result := range stale.Rules {
		if result.ID == "RURU-HR-0001" {
			if result.Status != "failing" || result.Counts.Stale != 1 || len(result.AffectedDeviceIDs) != 1 || result.AffectedDeviceIDs[0] != "stale-device" {
				t.Fatalf("stale device was not reported as failing: %+v", result)
			}
			return
		}
	}
	t.Fatal("health response did not include RURU-HR-0001")
}

func TestHealthDoesNotMeasureNotApplicablePostureCheck(t *testing.T) {
	healthRules, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	srv := &Server{deps: Dependencies{Now: func() time.Time { return now }}, healthRules: healthRules}
	got := srv.buildHealthResponse([]Device{{ID: "device", OSName: "Windows 11", LastSeen: now, PostureChecks: []PostureCheckSummary{{ID: "RURU-POS-0001", State: "not_applicable"}}}})
	for _, result := range got.Rules {
		if result.ID == "RURU-HR-0001" && (result.Status != "not_measured" || result.Counts.Measured != 0) {
			t.Fatalf("not applicable check was measured: %+v", result)
		}
	}
}
